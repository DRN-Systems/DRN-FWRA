#include "drn_fwra_tuf.h"
#include "drn_fwra.h"

#define JT_OBJECT 1u
#define JT_ARRAY  2u
#define JT_STRING 3u
#define JT_NUMBER 4u
#define JT_TRUE   5u
#define JT_FALSE  6u
#define JT_NULL   7u
#define TUF_MAX_OBJECT_MEMBERS 256u

typedef struct json_tok {
    uint32_t start;
    uint32_t end;
    int32_t first_child;
    int32_t next_sibling;
    uint16_t child_count;
    uint8_t type;
    uint8_t reserved;
} json_tok_t;

typedef struct tuf_ws_impl {
    json_tok_t tokens[DRN_FWRA_TUF_MAX_TOKENS];
    uint32_t token_count;
    const uint8_t *source;
    size_t source_size;
    size_t pos;
    uint32_t depth;
    uint8_t canonical[DRN_FWRA_TUF_MAX_CANONICAL];
    size_t canonical_size;
    uint8_t signature[DRN_FWRA_TUF_MAX_SIGNATURE];
    uint8_t decoded[DRN_FWRA_TUF_MAX_SIGNATURE * 2u + 1u];
    drn_fwra_tuf_delegation_trust_t delegated_trust;
} tuf_ws_impl_t;

_Static_assert(sizeof(tuf_ws_impl_t) <= sizeof(drn_fwra_tuf_workspace_t),
               "TUF workspace opaque storage too small");

static void *ws_cast(drn_fwra_tuf_workspace_t *ws) { return (void *)ws->opaque; }
static void ws_reset(tuf_ws_impl_t *w, const uint8_t *src, size_t size) {
    w->token_count = 0u; w->source = src; w->source_size = size;
    w->pos = 0u; w->depth = 0u; w->canonical_size = 0u;
}
static void skip_ws(tuf_ws_impl_t *w) {
    while (w->pos < w->source_size) {
        uint8_t c = w->source[w->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') w->pos++;
        else break;
    }
}
static int hexval(uint8_t c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}
static int cstr_equal(const char *a, const char *b) {
    size_t i = 0u;
    if (a == NULL || b == NULL) return 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) return 0;
        ++i;
    }
    return a[i] == b[i];
}
static void byte_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    size_t i;
    for (i = 0u; i < n; ++i) d[i] = s[i];
}
static size_t cstr_length(const char *s) {
    size_t n = 0u;
    if (s == NULL) return 0u;
    while (s[n] != '\0') ++n;
    return n;
}
static int valid_utf8(const uint8_t *s, size_t n) {
    size_t i = 0u;
    while (i < n) {
        uint8_t c = s[i++];
        if (c <= 0x7fu) continue;
        if (c >= 0xc2u && c <= 0xdfu) {
            if (i >= n || (s[i++] & 0xc0u) != 0x80u) return 0;
        } else if (c >= 0xe0u && c <= 0xefu) {
            uint8_t c1, c2;
            if (i + 1u >= n) return 0;
            c1 = s[i++]; c2 = s[i++];
            if ((c1 & 0xc0u) != 0x80u || (c2 & 0xc0u) != 0x80u) return 0;
            if ((c == 0xe0u && c1 < 0xa0u) || (c == 0xedu && c1 >= 0xa0u)) return 0;
        } else if (c >= 0xf0u && c <= 0xf4u) {
            uint8_t c1, c2, c3;
            if (i + 2u >= n) return 0;
            c1 = s[i++]; c2 = s[i++]; c3 = s[i++];
            if ((c1 & 0xc0u) != 0x80u || (c2 & 0xc0u) != 0x80u || (c3 & 0xc0u) != 0x80u) return 0;
            if ((c == 0xf0u && c1 < 0x90u) || (c == 0xf4u && c1 >= 0x90u)) return 0;
        } else return 0;
    }
    return 1;
}
static int parse_u16_hex(const uint8_t *p, uint32_t *out) {
    uint32_t v = 0u; size_t i;
    for (i = 0u; i < 4u; ++i) { int h = hexval(p[i]); if (h < 0) return 0; v = (v << 4) | (uint32_t)h; }
    *out = v; return 1;
}
static int utf8_emit(uint32_t cp, uint8_t *out, size_t cap, size_t *n) {
    if (cp <= 0x7fu) { if (*n + 1u > cap) return 0; out[(*n)++] = (uint8_t)cp; }
    else if (cp <= 0x7ffu) {
        if (*n + 2u > cap) return 0;
        out[(*n)++] = (uint8_t)(0xc0u | (cp >> 6)); out[(*n)++] = (uint8_t)(0x80u | (cp & 0x3fu));
    } else if (cp <= 0xffffu) {
        if (cp >= 0xd800u && cp <= 0xdfffu) return 0;
        if (*n + 3u > cap) return 0;
        out[(*n)++] = (uint8_t)(0xe0u | (cp >> 12)); out[(*n)++] = (uint8_t)(0x80u | ((cp >> 6) & 0x3fu)); out[(*n)++] = (uint8_t)(0x80u | (cp & 0x3fu));
    } else if (cp <= 0x10ffffu) {
        if (*n + 4u > cap) return 0;
        out[(*n)++] = (uint8_t)(0xf0u | (cp >> 18)); out[(*n)++] = (uint8_t)(0x80u | ((cp >> 12) & 0x3fu)); out[(*n)++] = (uint8_t)(0x80u | ((cp >> 6) & 0x3fu)); out[(*n)++] = (uint8_t)(0x80u | (cp & 0x3fu));
    } else return 0;
    return 1;
}
static int decode_string(const tuf_ws_impl_t *w, const json_tok_t *t,
                         uint8_t *out, size_t cap, size_t *out_n) {
    size_t p = t->start, n = 0u;
    while (p < t->end) {
        uint8_t c = w->source[p++];
        if (c != '\\') { if (n >= cap) return 0; out[n++] = c; continue; }
        if (p >= t->end) return 0;
        c = w->source[p++];
        if (c == '"' || c == '\\' || c == '/') { if (n >= cap) return 0; out[n++] = c; }
        else if (c == 'b' || c == 'f' || c == 'n' || c == 'r' || c == 't') {
            uint8_t v = c == 'b' ? 8u : c == 'f' ? 12u : c == 'n' ? 10u : c == 'r' ? 13u : 9u;
            if (n >= cap) return 0;
            out[n++] = v;
        } else if (c == 'u') {
            uint32_t cp;
            if (p + 4u > t->end || !parse_u16_hex(w->source + p, &cp)) return 0;
            p += 4u;
            if (cp >= 0xd800u && cp <= 0xdbffu) {
                uint32_t low;
                if (p + 6u > t->end || w->source[p] != '\\' || w->source[p + 1u] != 'u' ||
                    !parse_u16_hex(w->source + p + 2u, &low) || low < 0xdc00u || low > 0xdfffu) return 0;
                p += 6u; cp = 0x10000u + ((cp - 0xd800u) << 10) + (low - 0xdc00u);
            }
            if (!utf8_emit(cp, out, cap, &n)) return 0;
        } else return 0;
    }
    if (!valid_utf8(out, n)) return 0;
    *out_n = n; return 1;
}
static int new_token(tuf_ws_impl_t *w, uint8_t type, size_t start, size_t end) {
    json_tok_t *t; uint32_t i;
    if (w->token_count >= DRN_FWRA_TUF_MAX_TOKENS || start > UINT32_MAX || end > UINT32_MAX) return -1;
    i = w->token_count++; t = &w->tokens[i];
    t->type = type; t->start = (uint32_t)start; t->end = (uint32_t)end;
    t->first_child = -1; t->next_sibling = -1; t->child_count = 0u; t->reserved = 0u;
    return (int)i;
}
static int attach_child(tuf_ws_impl_t *w, int parent, int child) {
    json_tok_t *p;
    int cur;
    if (parent < 0 || child < 0) return 0;
    p = &w->tokens[parent];
    if (p->child_count == UINT16_MAX) return 0;
    if (p->first_child < 0) p->first_child = child;
    else { cur = p->first_child; while (w->tokens[cur].next_sibling >= 0) cur = w->tokens[cur].next_sibling; w->tokens[cur].next_sibling = child; }
    p->child_count++;
    return 1;
}
static int parse_value(tuf_ws_impl_t *w, uint32_t depth);
static int parse_string_token(tuf_ws_impl_t *w) {
    size_t start;
    if (w->pos >= w->source_size || w->source[w->pos] != '"') return -1;
    w->pos++; start = w->pos;
    while (w->pos < w->source_size) {
        uint8_t c = w->source[w->pos++];
        if (c == '"') return new_token(w, JT_STRING, start, w->pos - 1u);
        if (c < 0x20u) return -1;
        if (c == '\\') {
            uint8_t e; uint32_t u;
            if (w->pos >= w->source_size) return -1;
            e = w->source[w->pos++];
            if (e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') continue;
            if (e != 'u' || w->pos + 4u > w->source_size || !parse_u16_hex(w->source + w->pos, &u)) return -1;
            w->pos += 4u;
            if (u >= 0xd800u && u <= 0xdbffu) {
                uint32_t lo;
                if (w->pos + 6u > w->source_size || w->source[w->pos] != '\\' || w->source[w->pos + 1u] != 'u' ||
                    !parse_u16_hex(w->source + w->pos + 2u, &lo) || lo < 0xdc00u || lo > 0xdfffu) return -1;
                w->pos += 6u;
            } else if (u >= 0xdc00u && u <= 0xdfffu) return -1;
        }
    }
    return -1;
}
static int parse_number(tuf_ws_impl_t *w) {
    size_t s = w->pos;
    if (w->source[w->pos] == '-') w->pos++;
    if (w->pos >= w->source_size) return -1;
    if (w->source[w->pos] == '0') w->pos++;
    else {
        if (w->source[w->pos] < '1' || w->source[w->pos] > '9') return -1;
        while (w->pos < w->source_size && w->source[w->pos] >= '0' && w->source[w->pos] <= '9') w->pos++;
    }
    if (w->pos < w->source_size && (w->source[w->pos] == '.' || w->source[w->pos] == 'e' || w->source[w->pos] == 'E')) return -1;
    return new_token(w, JT_NUMBER, s, w->pos);
}
static int parse_value(tuf_ws_impl_t *w, uint32_t depth) {
    int idx; uint8_t c;
    if (depth > 32u) return -1;
    skip_ws(w); if (w->pos >= w->source_size) return -1;
    c = w->source[w->pos];
    if (c == '{') {
        w->pos++; idx = new_token(w, JT_OBJECT, w->pos - 1u, 0u); if (idx < 0) return -1;
        skip_ws(w);
        if (w->pos < w->source_size && w->source[w->pos] == '}') { w->pos++; w->tokens[idx].end = (uint32_t)w->pos; return idx; }
        for (;;) {
            int key, val; uint8_t decoded[4096]; size_t dn; int prev;
            skip_ws(w); key = parse_string_token(w); if (key < 0) return -1;
            if (!decode_string(w, &w->tokens[key], decoded, sizeof(decoded), &dn)) return -1;
            /* Duplicate object keys are rejected: parsers must not disagree about the effective value. */
            prev = w->tokens[idx].first_child;
            while (prev >= 0) {
                uint8_t old[4096]; size_t on; int old_value;
                if (!decode_string(w, &w->tokens[prev], old, sizeof(old), &on)) return -1;
                if (on == dn) {
                    size_t z; int same = 1;
                    for (z = 0u; z < dn; ++z) if (old[z] != decoded[z]) same = 0;
                    if (same) return -1;
                }
                old_value = w->tokens[prev].next_sibling;
                if (old_value < 0) break;
                prev = w->tokens[old_value].next_sibling;
            }
            if (!attach_child(w, idx, key)) return -1;
            skip_ws(w); if (w->pos >= w->source_size || w->source[w->pos++] != ':') return -1;
            val = parse_value(w, depth + 1u); if (val < 0 || !attach_child(w, idx, val)) return -1;
            skip_ws(w); if (w->pos >= w->source_size) return -1;
            c = w->source[w->pos++]; if (c == '}') break; if (c != ',') return -1;
        }
        w->tokens[idx].end = (uint32_t)w->pos; return idx;
    }
    if (c == '[') {
        w->pos++; idx = new_token(w, JT_ARRAY, w->pos - 1u, 0u); if (idx < 0) return -1;
        skip_ws(w);
        if (w->pos < w->source_size && w->source[w->pos] == ']') { w->pos++; w->tokens[idx].end = (uint32_t)w->pos; return idx; }
        for (;;) {
            int val = parse_value(w, depth + 1u); if (val < 0 || !attach_child(w, idx, val)) return -1;
            skip_ws(w); if (w->pos >= w->source_size) return -1;
            c = w->source[w->pos++]; if (c == ']') break; if (c != ',') return -1;
        }
        w->tokens[idx].end = (uint32_t)w->pos; return idx;
    }
    if (c == '"') return parse_string_token(w);
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(w);
    if (w->source_size - w->pos >= 4u && w->source[w->pos] == 't' && w->source[w->pos+1u] == 'r' && w->source[w->pos+2u] == 'u' && w->source[w->pos+3u] == 'e') {
        size_t s=w->pos; w->pos+=4u; return new_token(w,JT_TRUE,s,w->pos);
    }
    if (w->source_size - w->pos >= 5u && w->source[w->pos] == 'f' && w->source[w->pos+1u] == 'a' && w->source[w->pos+2u] == 'l' && w->source[w->pos+3u] == 's' && w->source[w->pos+4u] == 'e') {
        size_t s=w->pos; w->pos+=5u; return new_token(w,JT_FALSE,s,w->pos);
    }
    if (w->source_size - w->pos >= 4u && w->source[w->pos] == 'n' && w->source[w->pos+1u] == 'u' && w->source[w->pos+2u] == 'l' && w->source[w->pos+3u] == 'l') {
        size_t s=w->pos; w->pos+=4u; return new_token(w,JT_NULL,s,w->pos);
    }
    return -1;
}
static int parse_json(tuf_ws_impl_t *w, const uint8_t *src, size_t size) {
    int root;
    if (!src || size == 0u || size > UINT32_MAX) return 0;
    ws_reset(w, src, size); root = parse_value(w, 0u); if (root < 0) return 0;
    skip_ws(w); return (w->pos == size && root == 0) ? 1 : 0;
}
static int string_eq(const tuf_ws_impl_t *w, int idx, const char *literal) {
    uint8_t buf[4096]; size_t n=0u, i=0u;
    if (idx < 0 || w->tokens[idx].type != JT_STRING || !decode_string(w,&w->tokens[idx],buf,sizeof(buf),&n)) return 0;
    while (literal[i] != '\0') { if (i >= n || buf[i] != (uint8_t)literal[i]) return 0; i++; }
    return i == n;
}
static int copy_string(const tuf_ws_impl_t *w, int idx, char *out, size_t cap, size_t *n_out) {
    size_t n=0u;
    if (idx < 0 || w->tokens[idx].type != JT_STRING || !decode_string(w,&w->tokens[idx],(uint8_t *)out,cap ? cap-1u : 0u,&n)) return 0;
    if (cap == 0u) return 0;
    { size_t z; for (z = 0u; z < n; ++z) if ((uint8_t)out[z] == 0u) return 0; }
    out[n]='\0';
    if (n_out) *n_out=n;
    return 1;
}
static int object_get(const tuf_ws_impl_t *w, int obj, const char *key) {
    int k, v;
    if (obj < 0 || w->tokens[obj].type != JT_OBJECT) return -1;
    k = w->tokens[obj].first_child;
    while (k >= 0) {
        v = w->tokens[k].next_sibling; if (v < 0) return -1;
        if (string_eq(w,k,key)) return v;
        k = w->tokens[v].next_sibling;
    }
    return -1;
}
static int number_u64(const tuf_ws_impl_t *w, int idx, uint64_t *out) {
    uint64_t v=0u; size_t p;
    if (idx < 0 || w->tokens[idx].type != JT_NUMBER || w->source[w->tokens[idx].start]=='-') return 0;
    for (p=w->tokens[idx].start;p<w->tokens[idx].end;++p) {
        uint8_t c=w->source[p]; uint32_t d=(uint32_t)(c-'0');
        if (v > (UINT64_MAX-d)/10u) return 0;
        v=v*10u+d;
    }
    *out=v; return 1;
}
static int out_byte(tuf_ws_impl_t *w, uint8_t c) {
    if (w->canonical_size >= sizeof(w->canonical)) return 0;
    w->canonical[w->canonical_size++]=c; return 1;
}
static int out_data(tuf_ws_impl_t *w, const uint8_t *p, size_t n) {
    if (n > sizeof(w->canonical)-w->canonical_size) return 0;
    for (size_t i=0u;i<n;++i) w->canonical[w->canonical_size++]=p[i];
    return 1;
}
static int key_cmp(const tuf_ws_impl_t *w, int a, int b) {
    uint8_t aa[4096],bb[4096]; size_t an=0u,bn=0u,i,n;
    if (!decode_string(w,&w->tokens[a],aa,sizeof(aa),&an) || !decode_string(w,&w->tokens[b],bb,sizeof(bb),&bn)) return 0;
    n=an<bn?an:bn; for(i=0u;i<n;++i) if(aa[i]!=bb[i]) return aa[i]<bb[i]?-1:1;
    return an<bn?-1:an>bn?1:0;
}
static int canonical_string(tuf_ws_impl_t *w, const uint8_t *s, size_t n) {
    size_t i;
    static const char hex[] = "0123456789abcdef";
    if (!out_byte(w, '"')) return 0;
    for (i = 0u; i < n; ++i) {
        uint8_t c = s[i];
        if (c == '"' || c == '\\') {
            if (!out_byte(w, '\\') || !out_byte(w, c)) return 0;
        } else if (c == '\b') {
            if (!out_data(w, (const uint8_t *)"\\b", 2u)) return 0;
        } else if (c == '\f') {
            if (!out_data(w, (const uint8_t *)"\\f", 2u)) return 0;
        } else if (c == '\n') {
            if (!out_data(w, (const uint8_t *)"\\n", 2u)) return 0;
        } else if (c == '\r') {
            if (!out_data(w, (const uint8_t *)"\\r", 2u)) return 0;
        } else if (c == '\t') {
            if (!out_data(w, (const uint8_t *)"\\t", 2u)) return 0;
        } else if (c < 0x20u) {
            if (!out_data(w, (const uint8_t *)"\\u00", 4u) ||
                !out_byte(w, (uint8_t)hex[c >> 4]) ||
                !out_byte(w, (uint8_t)hex[c & 15u])) return 0;
        } else if (!out_byte(w, c)) return 0;
    }
    return out_byte(w, '"');
}

static int canonical_emit(tuf_ws_impl_t *w, int idx, uint32_t depth) {
    const json_tok_t *t; size_t p;
    if (idx<0 || depth>32u) return 0;
    t=&w->tokens[idx];
    if (t->type==JT_OBJECT) {
        uint16_t order[TUF_MAX_OBJECT_MEMBERS]; size_t count=0u,i,j; int k;
        k=t->first_child;
        while(k>=0) {
            if(count>=TUF_MAX_OBJECT_MEMBERS) return 0;
            order[count++]=(uint16_t)k;
            { int v=w->tokens[k].next_sibling; if(v<0) return 0; k=w->tokens[v].next_sibling; }
        }
        for(i=1u;i<count;++i) { uint16_t v=order[i]; j=i; while(j>0u && key_cmp(w,order[j-1u],v)>0) {order[j]=order[j-1u];--j;} order[j]=v; }
        if(!out_byte(w,'{'))return 0;
        for(i=0u;i<count;++i) {
            int key=order[i], val=w->tokens[key].next_sibling; uint8_t dec[4096]; size_t dn=0u;
            if(i && !out_byte(w,','))return 0;
            if(!decode_string(w,&w->tokens[key],dec,sizeof(dec),&dn) ||
               !canonical_string(w,dec,dn) || !out_byte(w,':') ||
               !canonical_emit(w,val,depth+1u))return 0;
        }
        return out_byte(w,'}');
    }
    if(t->type==JT_ARRAY) {
        int c=t->first_child; int first=1; if(!out_byte(w,'['))return 0;
        while(c>=0) { if(!first&&!out_byte(w,','))return 0; if(!canonical_emit(w,c,depth+1u))return 0; first=0; c=w->tokens[c].next_sibling; }
        return out_byte(w,']');
    }
    if(t->type==JT_STRING) {
        uint8_t dec[4096]; size_t dn=0u;
        if(!decode_string(w,t,dec,sizeof(dec),&dn)) return 0;
        return canonical_string(w,dec,dn);
    }
    if(t->type==JT_NUMBER) {
        if (t->end - t->start == 2u && w->source[t->start] == '-' && w->source[t->start + 1u] == '0')
            return out_byte(w, '0');
        for(p=t->start;p<t->end;++p) if(!out_byte(w,w->source[p])) return 0;
        return 1;
    }
    return out_data(w,w->source+t->start,(size_t)t->end-t->start);
}
static int canonicalize(tuf_ws_impl_t *w,int idx) {w->canonical_size=0u;return canonical_emit(w,idx,0u);}
static int hex_decode(const uint8_t *s,size_t n,uint8_t *out,size_t cap,size_t *outn) {
    size_t i; if((n&1u)!=0u||n/2u>cap)return 0;
    for(i=0u;i<n/2u;++i){int a=hexval(s[2u*i]),b=hexval(s[2u*i+1u]);if(a<0||b<0)return 0;out[i]=(uint8_t)((a<<4)|b);}*outn=n/2u;return 1;
}
static void hex_encode(const uint8_t *s,size_t n,char *out) {
    static const char h[]="0123456789abcdef"; size_t i;
    for(i=0u;i<n;++i){out[2u*i]=h[s[i]>>4];out[2u*i+1u]=h[s[i]&15u];}out[2u*n]='\0';
}
static int leap(uint32_t y) {return (y%4u==0u && y%100u!=0u)||y%400u==0u;}
static uint64_t days_before_year(uint32_t y) {uint64_t a=(uint64_t)y-1u;return 365u*a+a/4u-a/100u+a/400u;}
static int parse_expiry(const tuf_ws_impl_t *w,int idx,uint64_t *epoch) {
    char s[32]; size_t n; uint32_t y,mo,d,hh,mm,ss,mdays; static const uint8_t mday[12]={31,28,31,30,31,30,31,31,30,31,30,31}; uint64_t days=0u; uint32_t m;
    if(!copy_string(w,idx,s,sizeof(s),&n)||n!=20u||s[4]!='-'||s[7]!='-'||s[10]!='T'||s[13]!=':'||s[16]!=':'||s[19]!='Z')return 0;
    #define DIG2(pos) ((uint32_t)(s[(pos)]-'0')*10u+(uint32_t)(s[(pos)+1u]-'0'))
    for(size_t i=0u;i<n;++i) if(i!=4u&&i!=7u&&i!=10u&&i!=13u&&i!=16u&&i!=19u&&(s[i]<'0'||s[i]>'9'))return 0;
    y=(uint32_t)(s[0]-'0')*1000u+(uint32_t)(s[1]-'0')*100u+(uint32_t)(s[2]-'0')*10u+(uint32_t)(s[3]-'0');
    mo=DIG2(5);d=DIG2(8);hh=DIG2(11);mm=DIG2(14);ss=DIG2(17);
    #undef DIG2
    if(y<1970u||mo<1u||mo>12u||hh>23u||mm>59u||ss>59u)return 0;
    mdays=mday[mo-1u]+((mo==2u&&leap(y))?1u:0u);if(d<1u||d>mdays)return 0;
    days=days_before_year(y)-days_before_year(1970u);
    for(m=1u;m<mo;++m)days+=(uint64_t)mday[m-1u]+((m==2u&&leap(y))?1u:0u);
    days+=(uint64_t)d-1u;
    if(days>UINT64_MAX/86400u)return 0;
    *epoch=days*86400u+(uint64_t)hh*3600u+(uint64_t)mm*60u+ss;return 1;
}
static int find_key(const drn_fwra_tuf_root_t *r,const char *id) {uint32_t i;for(i=0u;i<r->key_count;++i)if(cstr_equal(r->keys[i].keyid,id))return (int)i;return -1;}
static int find_role(const drn_fwra_tuf_root_t *r,const char *name) {uint32_t i;for(i=0u;i<r->role_count;++i)if(cstr_equal(r->roles[i].name,name))return (int)i;return -1;}
static int role_has_key(const drn_fwra_tuf_role_t *r,const char *id) {uint32_t i;for(i=0u;i<r->key_count;++i)if(cstr_equal(r->keyids[i],id))return 1;return 0;}
static int valid_hex_id(const char *s) {size_t i;if(cstr_length(s)!=64u)return 0;for(i=0u;i<64u;++i)if(hexval((uint8_t)s[i])<0 || (s[i]>='A'&&s[i]<='F'))return 0;return 1;}
static int path_has_dotdot_segment(const char *path) {
    size_t start = 0u, i = 0u;
    if (path == NULL || path[0] == '\0' || path[0] == '/' || path[0] == '\\') return 1;
    while (1) {
        char c = path[i];
        if (c == '\\' || c == '%') return 1; /* avoid URL/path decoding ambiguity */
        if (c == '/' || c == '\0') {
            size_t len = i - start;
            if (len == 0u || (len == 1u && path[start] == '.') ||
                (len == 2u && path[start] == '.' && path[start + 1u] == '.')) return 1;
            if (c == '\0') break;
            start = i + 1u;
        }
        ++i;
    }
    return 0;
}
static int validate_hashes_object(const tuf_ws_impl_t *w, int hashes) {
    int key, value; uint32_t found = 0u;
    if (hashes < 0 || w->tokens[hashes].type != JT_OBJECT) return 0;
    key = w->tokens[hashes].first_child;
    while (key >= 0) {
        char name[32], hex[129]; size_t hn = 0u; size_t expected = 0u; size_t i;
        value = w->tokens[key].next_sibling;
        if (value < 0 || !copy_string(w, key, name, sizeof(name), NULL) ||
            !copy_string(w, value, hex, sizeof(hex), &hn)) return 0;
        if (cstr_equal(name, "sha256")) expected = 64u;
        else if (cstr_equal(name, "sha512")) expected = 128u;
        else return 0; /* Unknown digest algorithms are not silently accepted. */
        if (hn != expected) return 0;
        for (i = 0u; i < hn; ++i) if (hexval((uint8_t)hex[i]) < 0) return 0;
        found++;
        key = w->tokens[value].next_sibling;
    }
    return found != 0u;
}
static int validate_meta_entries(const tuf_ws_impl_t *w, int meta) {
    int key, value; uint32_t found = 0u;
    if (meta < 0 || w->tokens[meta].type != JT_OBJECT) return 0;
    key = w->tokens[meta].first_child;
    while (key >= 0) {
        uint64_t version, length;
        value = w->tokens[key].next_sibling;
        if (value < 0 || w->tokens[value].type != JT_OBJECT ||
            !number_u64(w, object_get(w, value, "version"), &version) || version == 0u ||
            !number_u64(w, object_get(w, value, "length"), &length) ||
            !validate_hashes_object(w, object_get(w, value, "hashes"))) return 0;
        found++;
        key = w->tokens[value].next_sibling;
    }
    return found != 0u;
}

static int validate_role_schema(const tuf_ws_impl_t *w,int signed_obj,const char *role) {
    int meta,entry,targets; uint64_t n; int k;
    if(cstr_equal(role,"root")) return object_get(w,signed_obj,"keys")>=0 && object_get(w,signed_obj,"roles")>=0;
    if(cstr_equal(role,"timestamp")) {
        meta=object_get(w,signed_obj,"meta");
        entry=object_get(w,meta,"snapshot.json");
        return entry>=0 && number_u64(w,object_get(w,entry,"version"),&n) && n>0u &&
               number_u64(w,object_get(w,entry,"length"),&n) &&
               validate_hashes_object(w,object_get(w,entry,"hashes")) &&
               validate_meta_entries(w, meta);
    }
    if(cstr_equal(role,"snapshot")) {
        meta=object_get(w,signed_obj,"meta");
        entry=object_get(w,meta,"targets.json");
        return entry>=0 && number_u64(w,object_get(w,entry,"version"),&n) && n>0u &&
               number_u64(w,object_get(w,entry,"length"),&n) &&
               validate_hashes_object(w,object_get(w,entry,"hashes")) &&
               validate_meta_entries(w, meta);
    }
    if(cstr_equal(role,"targets")) {
        targets=object_get(w,signed_obj,"targets");if(targets<0||w->tokens[targets].type!=JT_OBJECT)return 0;
        for(k=w->tokens[targets].first_child;k>=0;) {
            int val=w->tokens[k].next_sibling; char path[4096]; uint64_t length;
            if(val<0||!copy_string(w,k,path,sizeof(path),NULL)||path_has_dotdot_segment(path)||
               w->tokens[val].type!=JT_OBJECT||
               !number_u64(w,object_get(w,val,"length"),&length)||
               !validate_hashes_object(w,object_get(w,val,"hashes"))) return 0;
            k=w->tokens[val].next_sibling;
        }
        return 1;
    }
    return 0;
}

/* Load trusted root metadata and verify every key ID against canonical key JSON. */
drn_fwra_tuf_status_t drn_fwra_tuf_root_load(const uint8_t *json,size_t json_size,
    drn_fwra_tuf_root_t *root,drn_fwra_tuf_workspace_t *workspace)
{
    tuf_ws_impl_t *w; int top,signed_obj,keys,roles,k; uint64_t version,expires;
    static const char *required_roles[]={"root","targets","snapshot","timestamp"};
    uint32_t i;
    if(!json||!root||!workspace)return DRN_FWRA_TUF_E_ARGUMENT;
    w=(tuf_ws_impl_t *)ws_cast(workspace);
    if(!parse_json(w,json,json_size))return DRN_FWRA_TUF_E_JSON;
    top=0;signed_obj=object_get(w,top,"signed");
    if(signed_obj<0||!string_eq(w,object_get(w,signed_obj,"_type"),"root")||
       !number_u64(w,object_get(w,signed_obj,"version"),&version)||version==0u||
       !parse_expiry(w,object_get(w,signed_obj,"expires"),&expires))return DRN_FWRA_TUF_E_SCHEMA;
    keys=object_get(w,signed_obj,"keys");roles=object_get(w,signed_obj,"roles");
    if(keys<0||roles<0||w->tokens[keys].type!=JT_OBJECT||w->tokens[roles].type!=JT_OBJECT)return DRN_FWRA_TUF_E_SCHEMA;
    for(i=0u;i<sizeof(*root);++i)((uint8_t *)root)[i]=0u;
    root->version=version;root->expires_epoch=expires;
    for(k=w->tokens[keys].first_child;k>=0;) {
        int v=w->tokens[k].next_sibling,kv,pub; drn_fwra_tuf_key_t *key; char id[DRN_FWRA_TUF_ID_SIZE]; size_t z; uint8_t digest[32]; char computed[65];
        if(v<0||root->key_count>=DRN_FWRA_TUF_MAX_KEYS||!copy_string(w,k,id,sizeof(id),NULL)||!valid_hex_id(id))return DRN_FWRA_TUF_E_SCHEMA;
        if(w->tokens[v].type!=JT_OBJECT)return DRN_FWRA_TUF_E_SCHEMA;
        key=&root->keys[root->key_count];
        if(!copy_string(w,object_get(w,v,"keytype"),key->keytype,sizeof(key->keytype),NULL)||
           !copy_string(w,object_get(w,v,"scheme"),key->scheme,sizeof(key->scheme),NULL))return DRN_FWRA_TUF_E_SCHEMA;
        kv=object_get(w,v,"keyval");pub=object_get(w,kv,"public");
        if(!copy_string(w,pub,key->public_key,sizeof(key->public_key),&z))return DRN_FWRA_TUF_E_SCHEMA;
        key->public_key_size=z;
        if(!canonicalize(w,v))return DRN_FWRA_TUF_E_LIMIT;
        drn_fwra_sha256(w->canonical,w->canonical_size,digest);hex_encode(digest,32u,computed);
        if(!cstr_equal(computed,id))return DRN_FWRA_TUF_E_KEY_ID;
        byte_copy(key->keyid,id,sizeof(key->keyid));
        root->key_count++;
        k=w->tokens[v].next_sibling;
    }
    if(root->key_count==0u)return DRN_FWRA_TUF_E_SCHEMA;
    for(k=w->tokens[roles].first_child;k>=0;) {
        int v=w->tokens[k].next_sibling,arr,entry; drn_fwra_tuf_role_t *role; uint64_t threshold; uint32_t j;
        if(v<0||root->role_count>=DRN_FWRA_TUF_MAX_ROLES)return DRN_FWRA_TUF_E_LIMIT;
        role=&root->roles[root->role_count];
        if(!copy_string(w,k,role->name,sizeof(role->name),NULL)||w->tokens[v].type!=JT_OBJECT)return DRN_FWRA_TUF_E_SCHEMA;
        arr=object_get(w,v,"keyids");entry=object_get(w,v,"threshold");
        if(arr<0||w->tokens[arr].type!=JT_ARRAY||!number_u64(w,entry,&threshold)||threshold==0u||threshold>DRN_FWRA_TUF_MAX_KEYS_PER_ROLE)return DRN_FWRA_TUF_E_SCHEMA;
        for(j=0u,entry=w->tokens[arr].first_child;entry>=0;entry=w->tokens[entry].next_sibling) {
            char id[DRN_FWRA_TUF_ID_SIZE];uint32_t x;
            if(j>=DRN_FWRA_TUF_MAX_KEYS_PER_ROLE||!copy_string(w,entry,id,sizeof(id),NULL)||!valid_hex_id(id)||find_key(root,id)<0)return DRN_FWRA_TUF_E_SCHEMA;
            for(x=0u;x<j;++x)if(cstr_equal(role->keyids[x],id))return DRN_FWRA_TUF_E_SCHEMA;
            byte_copy(role->keyids[j],id,sizeof(role->keyids[j]));j++;
        }
        if(threshold>j||j==0u)return DRN_FWRA_TUF_E_SCHEMA;
        role->key_count=j;role->threshold=(uint32_t)threshold;root->role_count++;
        k=w->tokens[v].next_sibling;
    }
    for(i=0u;i<4u;++i)if(find_role(root,required_roles[i])<0)return DRN_FWRA_TUF_E_SCHEMA;
    return DRN_FWRA_TUF_OK;
}

drn_fwra_tuf_status_t drn_fwra_tuf_rotate_root(
    const uint8_t *candidate_json, size_t candidate_json_size,
    const drn_fwra_tuf_root_t *current_root, uint64_t now_epoch,
    drn_fwra_tuf_verify_fn verify, void *verify_context,
    drn_fwra_tuf_workspace_t *workspace, drn_fwra_tuf_root_t *candidate_root)
{
    drn_fwra_tuf_status_t st;
    drn_fwra_tuf_report_t old_report, new_report;
    if (candidate_json == NULL || current_root == NULL || verify == NULL ||
        workspace == NULL || candidate_root == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (current_root->version == UINT64_MAX) return DRN_FWRA_TUF_E_VERSION;

    st = drn_fwra_tuf_root_load(candidate_json, candidate_json_size,
                                candidate_root, workspace);
    if (st != DRN_FWRA_TUF_OK) return st;
    if (candidate_root->version != current_root->version + 1u)
        return DRN_FWRA_TUF_E_VERSION;

    /* TUF root rotation requires authorization by both trust domains. */
    st = drn_fwra_tuf_verify_metadata(candidate_json, candidate_json_size,
            "root", current_root, now_epoch, current_root->version + 1u,
            verify, verify_context, workspace, &old_report);
    if (st != DRN_FWRA_TUF_OK) return st;
    st = drn_fwra_tuf_verify_metadata(candidate_json, candidate_json_size,
            "root", candidate_root, now_epoch, current_root->version + 1u,
            verify, verify_context, workspace, &new_report);
    if (st != DRN_FWRA_TUF_OK) return st;
    return DRN_FWRA_TUF_OK;
}

drn_fwra_tuf_status_t drn_fwra_tuf_verify_metadata(
    const uint8_t *json,size_t json_size,const char *expected_role,
    const drn_fwra_tuf_root_t *trusted_root,uint64_t now_epoch,uint64_t minimum_version,
    drn_fwra_tuf_verify_fn verify,void *verify_context,
    drn_fwra_tuf_workspace_t *workspace,drn_fwra_tuf_report_t *report)
{
    tuf_ws_impl_t *w; int top,signed_obj,sigs,role_idx,sig; const drn_fwra_tuf_role_t *trust_role;
    uint64_t version,expires; uint32_t good=0u,entries=0u; char role_name[DRN_FWRA_TUF_ROLE_NAME_SIZE];
    char seen[DRN_FWRA_TUF_MAX_KEYS_PER_ROLE][DRN_FWRA_TUF_ID_SIZE]; uint32_t seen_n=0u;
    if(!json||!expected_role||!trusted_root||!verify||!workspace||!report)return DRN_FWRA_TUF_E_ARGUMENT;
    for(size_t z=0u;z<sizeof(*report);++z)((uint8_t *)report)[z]=0u;
    w=(tuf_ws_impl_t *)ws_cast(workspace);
    if(!parse_json(w,json,json_size))return DRN_FWRA_TUF_E_JSON;
    top=0;signed_obj=object_get(w,top,"signed");sigs=object_get(w,top,"signatures");
    if(signed_obj<0||sigs<0||w->tokens[sigs].type!=JT_ARRAY||
       !copy_string(w,object_get(w,signed_obj,"_type"),role_name,sizeof(role_name),NULL)||
       !cstr_equal(role_name,expected_role)||
       !number_u64(w,object_get(w,signed_obj,"version"),&version)||version==0u||
       !parse_expiry(w,object_get(w,signed_obj,"expires"),&expires))return DRN_FWRA_TUF_E_SCHEMA;
    byte_copy(report->role,role_name,sizeof(report->role));report->version=version;report->expires_epoch=expires;
    if(version<minimum_version)return DRN_FWRA_TUF_E_VERSION;
    if(now_epoch==0u)report->flags|=DRN_FWRA_TUF_F_EXPIRY_NOT_CHECKED;
    else if(expires<=now_epoch)return DRN_FWRA_TUF_E_EXPIRED;
    if(!validate_role_schema(w,signed_obj,expected_role))return DRN_FWRA_TUF_E_SCHEMA;
    role_idx=find_role(trusted_root,expected_role);if(role_idx<0)return DRN_FWRA_TUF_E_SCHEMA;
    trust_role=&trusted_root->roles[role_idx];report->threshold=trust_role->threshold;
    if(!canonicalize(w,signed_obj))return DRN_FWRA_TUF_E_LIMIT;
    for(sig=w->tokens[sigs].first_child;sig>=0;sig=w->tokens[sig].next_sibling) {
        char id[DRN_FWRA_TUF_ID_SIZE]; int key_idx, kid, sigv; size_t sn; uint8_t *sigbuf=w->signature;
        entries++; if(w->tokens[sig].type!=JT_OBJECT)continue;
        kid=object_get(w,sig,"keyid");sigv=object_get(w,sig,"sig");
        if(!copy_string(w,kid,id,sizeof(id),NULL)||!valid_hex_id(id)||!copy_string(w,sigv,(char *)w->decoded,sizeof(w->decoded),&sn))continue;
        for(uint32_t z=0u;z<seen_n;++z)if(cstr_equal(seen[z],id)){report->flags|=DRN_FWRA_TUF_F_SIGNATURE_DUPLICATE;goto next_signature;}
        if(seen_n<DRN_FWRA_TUF_MAX_KEYS_PER_ROLE)byte_copy(seen[seen_n++],id,sizeof(seen[0]));
        if(!role_has_key(trust_role,id)){report->flags|=DRN_FWRA_TUF_F_SIGNATURE_UNAUTHORIZED;goto next_signature;}
        key_idx=find_key(trusted_root,id);if(key_idx<0)goto next_signature;
        if(!hex_decode(w->decoded,sn,sigbuf,DRN_FWRA_TUF_MAX_SIGNATURE,&sn))goto next_signature;
        if(verify(verify_context,trusted_root->keys[key_idx].keytype,trusted_root->keys[key_idx].scheme,
                  (const uint8_t *)trusted_root->keys[key_idx].public_key,trusted_root->keys[key_idx].public_key_size,
                  sigbuf,sn,w->canonical,w->canonical_size))good++;
next_signature: ;
    }
    report->signature_entries=entries;report->valid_signatures=good;
    if(good<trust_role->threshold)return DRN_FWRA_TUF_E_THRESHOLD;
    return DRN_FWRA_TUF_OK;
}

typedef struct tuf_expected_hash {
    char algorithm[16];
    uint8_t digest[64];
    size_t digest_size;
} tuf_expected_hash_t;

static int parse_expected_hashes(const tuf_ws_impl_t *w, int hashes,
                                 tuf_expected_hash_t out[2], size_t *out_count)
{
    int key, value;
    size_t count = 0u;
    if (hashes < 0 || w->tokens[hashes].type != JT_OBJECT || out_count == NULL) return 0;
    key = w->tokens[hashes].first_child;
    while (key >= 0) {
        char algorithm[16];
        char encoded[129];
        size_t encoded_size = 0u;
        value = w->tokens[key].next_sibling;
        if (value < 0 || count >= 2u ||
            !copy_string(w, key, algorithm, sizeof(algorithm), NULL) ||
            !copy_string(w, value, encoded, sizeof(encoded), &encoded_size)) return 0;
        if (cstr_equal(algorithm, "sha256")) {
            if (encoded_size != 64u) return 0;
            out[count].digest_size = 32u;
        } else if (cstr_equal(algorithm, "sha512")) {
            if (encoded_size != 128u) return 0;
            out[count].digest_size = 64u;
        } else {
            return 0;
        }
        if (!hex_decode((const uint8_t *)encoded, encoded_size,
                        out[count].digest, sizeof(out[count].digest),
                        &out[count].digest_size)) return 0;
        {
            size_t i;
            for (i = 0u; algorithm[i] != '\0'; ++i) out[count].algorithm[i] = algorithm[i];
            out[count].algorithm[i] = '\0';
        }
        count++;
        key = w->tokens[value].next_sibling;
    }
    if (count == 0u) return 0;
    *out_count = count;
    return 1;
}

static int verify_expected_hashes(const tuf_expected_hash_t *hashes,
                                  size_t hash_count,
                                  const uint8_t *data, size_t data_size,
                                  drn_fwra_tuf_hash_fn hash, void *hash_context)
{
    size_t i;
    for (i = 0u; i < hash_count; ++i) {
        uint8_t actual[64];
        size_t actual_size = 0u;
        size_t j;
        uint8_t diff = 0u;
        if (hash != NULL) {
            if (!hash(hash_context, hashes[i].algorithm, data, data_size,
                      actual, sizeof(actual), &actual_size)) return 0;
        } else {
            if (!cstr_equal(hashes[i].algorithm, "sha256")) return -1;
            drn_fwra_sha256(data, data_size, actual);
            actual_size = 32u;
        }
        if (actual_size != hashes[i].digest_size) return -1;
        for (j = 0u; j < actual_size; ++j) diff |= (uint8_t)(actual[j] ^ hashes[i].digest[j]);
        if (diff != 0u) return 0;
    }
    return 1;
}

static int safe_role_name(const char *s);

drn_fwra_tuf_status_t drn_fwra_tuf_verify_metadata_link(
    const uint8_t *parent_json, size_t parent_json_size,
    const char *child_name, const uint8_t *child_json, size_t child_json_size,
    drn_fwra_tuf_hash_fn hash, void *hash_context,
    drn_fwra_tuf_workspace_t *workspace)
{
    tuf_ws_impl_t *w;
    int signed_obj, meta, entry, child_signed;
    uint64_t expected_version, expected_length, child_version;
    tuf_expected_hash_t expected_hashes[2];
    size_t hash_count = 0u;
    int hash_result;
    if (parent_json == NULL || child_name == NULL || child_json == NULL || workspace == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    w = (tuf_ws_impl_t *)ws_cast(workspace);
    if (!parse_json(w, parent_json, parent_json_size)) return DRN_FWRA_TUF_E_JSON;
    signed_obj = object_get(w, 0, "signed");
    if (cstr_equal(child_name, "snapshot.json")) {
        if (!string_eq(w, object_get(w, signed_obj, "_type"), "timestamp"))
            return DRN_FWRA_TUF_E_SCHEMA;
    } else {
        size_t child_len = cstr_length(child_name);
        char logical_role[DRN_FWRA_TUF_ROLE_NAME_SIZE];
        if (!string_eq(w, object_get(w, signed_obj, "_type"), "snapshot") ||
            child_len <= 5u || child_len >= sizeof(logical_role) + 5u ||
            child_name[child_len - 5u] != '.' ||
            child_name[child_len - 4u] != 'j' ||
            child_name[child_len - 3u] != 's' ||
            child_name[child_len - 2u] != 'o' ||
            child_name[child_len - 1u] != 'n')
            return DRN_FWRA_TUF_E_PATH;
        { size_t i; for (i = 0u; i < child_len - 5u; ++i) logical_role[i] = child_name[i];
          logical_role[child_len - 5u] = '\0'; }
        if (!safe_role_name(logical_role)) return DRN_FWRA_TUF_E_PATH;
    }
    meta = object_get(w, signed_obj, "meta");
    entry = object_get(w, meta, child_name);
    if (entry < 0 || w->tokens[entry].type != JT_OBJECT ||
        !number_u64(w, object_get(w, entry, "version"), &expected_version) ||
        !number_u64(w, object_get(w, entry, "length"), &expected_length) ||
        !parse_expected_hashes(w, object_get(w, entry, "hashes"), expected_hashes, &hash_count))
        return DRN_FWRA_TUF_E_SCHEMA;
    if (expected_length != (uint64_t)child_json_size) return DRN_FWRA_TUF_E_LENGTH;
    hash_result = verify_expected_hashes(expected_hashes, hash_count, child_json,
                                         child_json_size, hash, hash_context);
    if (hash_result == 0) return DRN_FWRA_TUF_E_HASH;
    if (hash_result < 0) return DRN_FWRA_TUF_E_UNSUPPORTED;
    if (!parse_json(w, child_json, child_json_size)) return DRN_FWRA_TUF_E_JSON;
    child_signed = object_get(w, 0, "signed");
    if (cstr_equal(child_name, "snapshot.json")) {
        if (!string_eq(w, object_get(w, child_signed, "_type"), "snapshot"))
            return DRN_FWRA_TUF_E_SCHEMA;
    } else if (!string_eq(w, object_get(w, child_signed, "_type"), "targets")) {
        return DRN_FWRA_TUF_E_SCHEMA;
    }
    if (!number_u64(w, object_get(w, child_signed, "version"), &child_version) ||
        child_version != expected_version) return DRN_FWRA_TUF_E_VERSION;
    return DRN_FWRA_TUF_OK;
}

drn_fwra_tuf_status_t drn_fwra_tuf_verify_target(
    const uint8_t *targets_json, size_t targets_json_size,
    const char *target_path, const uint8_t *target_data, size_t target_data_size,
    drn_fwra_tuf_hash_fn hash, void *hash_context,
    drn_fwra_tuf_workspace_t *workspace)
{
    tuf_ws_impl_t *w;
    int signed_obj, targets, key, entry = -1;
    char key_path[4096];
    uint64_t expected_length;
    tuf_expected_hash_t expected_hashes[2];
    size_t hash_count = 0u;
    int hash_result;
    if (targets_json == NULL || target_path == NULL || target_data == NULL || workspace == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (path_has_dotdot_segment(target_path)) return DRN_FWRA_TUF_E_PATH;
    w = (tuf_ws_impl_t *)ws_cast(workspace);
    if (!parse_json(w, targets_json, targets_json_size)) return DRN_FWRA_TUF_E_JSON;
    signed_obj = object_get(w, 0, "signed");
    if (!string_eq(w, object_get(w, signed_obj, "_type"), "targets")) return DRN_FWRA_TUF_E_SCHEMA;
    targets = object_get(w, signed_obj, "targets");
    if (targets < 0 || w->tokens[targets].type != JT_OBJECT) return DRN_FWRA_TUF_E_SCHEMA;
    key = w->tokens[targets].first_child;
    while (key >= 0) {
        int value = w->tokens[key].next_sibling;
        if (value < 0 || !copy_string(w, key, key_path, sizeof(key_path), NULL))
            return DRN_FWRA_TUF_E_SCHEMA;
        if (cstr_equal(key_path, target_path)) { entry = value; break; }
        key = w->tokens[value].next_sibling;
    }
    if (entry < 0 || w->tokens[entry].type != JT_OBJECT ||
        !number_u64(w, object_get(w, entry, "length"), &expected_length) ||
        !parse_expected_hashes(w, object_get(w, entry, "hashes"), expected_hashes, &hash_count))
        return DRN_FWRA_TUF_E_SCHEMA;
    if (expected_length != (uint64_t)target_data_size) return DRN_FWRA_TUF_E_LENGTH;
    hash_result = verify_expected_hashes(expected_hashes, hash_count, target_data,
                                         target_data_size, hash, hash_context);
    if (hash_result == 0) return DRN_FWRA_TUF_E_HASH;
    if (hash_result < 0) return DRN_FWRA_TUF_E_UNSUPPORTED;
    return DRN_FWRA_TUF_OK;
}

/* TUF PATHPATTERN matching: '*' and '?' never cross '/'. Bracket expressions
 * are deliberately unsupported rather than interpreted inconsistently. */
static int tuf_glob_match(const char *pat, const char *str) {
    const char *star = NULL, *retry = NULL;
    while (*str != '\0') {
        if (*pat == '?' && *str != '/') { ++pat; ++str; continue; }
        if (*pat == '*' && pat[1] != '[') { star = pat++; retry = str; continue; }
        if (*pat == *str && *pat != '[') { ++pat; ++str; continue; }
        if (star != NULL && *retry != '/' && *retry != '\0') {
            pat = star + 1; str = ++retry; continue;
        }
        return 0;
    }
    while (*pat == '*') ++pat;
    return *pat == '\0';
}
static int safe_role_name(const char *s) {
    size_t n;
    if (s == NULL) return 0;
    n = cstr_length(s);
    /* TUF role names are logical identifiers, not filesystem paths. Keep a
     * bounded UTF-8 representation; the fetch-name helper percent-encodes it
     * as one URL component. Callers must not decode it and join it to a local
     * path. Names such as "a/b", "../x", spaces and UTF-8 are valid here. */
    if (n == 0u || n >= DRN_FWRA_TUF_ROLE_NAME_SIZE) return 0;
    return valid_utf8((const uint8_t *)s, n);
}
static int delegation_has_key(const tuf_ws_impl_t *w, int keys, const char *id) {
    int k;
    if (keys < 0 || w->tokens[keys].type != JT_OBJECT) return 0;
    k = w->tokens[keys].first_child;
    while (k >= 0) {
        if (string_eq(w, k, id)) return 1;
        { int v = w->tokens[k].next_sibling; if (v < 0) return 0; k = w->tokens[v].next_sibling; }
    }
    return 0;
}
static int hex_prefix_valid(const char *s) {
    size_t i, n = cstr_length(s);
    if (n == 0u || n > 64u || (n & 1u) != 0u) return 0;
    for (i = 0u; i < n; ++i) if (hexval((uint8_t)s[i]) < 0 || (s[i] >= 'A' && s[i] <= 'F')) return 0;
    return 1;
}

drn_fwra_tuf_status_t drn_fwra_tuf_delegation_authorize(
    const uint8_t *json, size_t json_size, const char *role_name,
    const char *target_path, drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_delegation_t *out) {
    tuf_ws_impl_t *w; int signed_obj, delegations, keys, roles, role, k;
    uint32_t role_seen = 0u; uint64_t threshold; uint8_t digest[32]; char digest_hex[65];
    uint32_t i; int authorized = 0;
    if (json == NULL || role_name == NULL || target_path == NULL || workspace == NULL || out == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (!safe_role_name(role_name) || path_has_dotdot_segment(target_path)) return DRN_FWRA_TUF_E_PATH;
    w = (tuf_ws_impl_t *)ws_cast(workspace);
    if (!parse_json(w, json, json_size)) return DRN_FWRA_TUF_E_JSON;
    signed_obj = object_get(w, 0, "signed");
    if (signed_obj < 0 || !string_eq(w, object_get(w, signed_obj, "_type"), "targets"))
        return DRN_FWRA_TUF_E_SCHEMA;
    delegations = object_get(w, signed_obj, "delegations");
    if (delegations < 0 || w->tokens[delegations].type != JT_OBJECT) return DRN_FWRA_TUF_E_SCHEMA;
    keys = object_get(w, delegations, "keys"); roles = object_get(w, delegations, "roles");
    if (keys < 0 || w->tokens[keys].type != JT_OBJECT || roles < 0 || w->tokens[roles].type != JT_ARRAY)
        return DRN_FWRA_TUF_E_SCHEMA;
    /* Delegated key IDs are content identifiers too; reject a key map whose
     * IDs do not equal SHA-256(canonical key object). */
    for (k = w->tokens[keys].first_child; k >= 0;) {
        int value = w->tokens[k].next_sibling; char supplied[65], calculated[65]; uint8_t key_digest[32];
        if (value < 0 || !copy_string(w, k, supplied, sizeof(supplied), NULL) ||
            !valid_hex_id(supplied) || w->tokens[value].type != JT_OBJECT || !canonicalize(w, value))
            return DRN_FWRA_TUF_E_SCHEMA;
        drn_fwra_sha256(w->canonical, w->canonical_size, key_digest);
        hex_encode(key_digest, sizeof(key_digest), calculated);
        if (!cstr_equal(supplied, calculated)) return DRN_FWRA_TUF_E_KEY_ID;
        k = w->tokens[value].next_sibling;
    }
    role = -1;
    for (k = w->tokens[roles].first_child; k >= 0; k = w->tokens[k].next_sibling) {
        int name_idx = object_get(w, k, "name"); char candidate[DRN_FWRA_TUF_ROLE_NAME_SIZE];
        if (!copy_string(w, name_idx, candidate, sizeof(candidate), NULL) || !safe_role_name(candidate))
            return DRN_FWRA_TUF_E_SCHEMA;
        /* Role names are unique, including entries unrelated to the request. */
        { int prior = w->tokens[roles].first_child; while (prior != k && prior >= 0) {
            char prior_name[DRN_FWRA_TUF_ROLE_NAME_SIZE];
            if (!copy_string(w, object_get(w, prior, "name"), prior_name, sizeof(prior_name), NULL) ||
                cstr_equal(prior_name, candidate)) return DRN_FWRA_TUF_E_SCHEMA;
            prior = w->tokens[prior].next_sibling;
        }}
        if (cstr_equal(candidate, role_name)) { role = k; role_seen++; }
    }
    if (role < 0 || role_seen != 1u) return DRN_FWRA_TUF_E_SCHEMA;
    {
        int ids = object_get(w, role, "keyids"), paths = object_get(w, role, "paths");
        int prefixes = object_get(w, role, "path_hash_prefixes"), term = object_get(w, role, "terminating");
        uint32_t count = 0u; int id;
        for (i = 0u; i < sizeof(*out); ++i) ((uint8_t *)out)[i] = 0u;
        if (!copy_string(w, object_get(w, role, "name"), out->name, sizeof(out->name), NULL) ||
            !number_u64(w, object_get(w, role, "threshold"), &threshold) || threshold == 0u ||
            ids < 0 || w->tokens[ids].type != JT_ARRAY ||
            (term >= 0 && w->tokens[term].type != JT_TRUE && w->tokens[term].type != JT_FALSE) ||
            (paths >= 0 && prefixes >= 0)) return DRN_FWRA_TUF_E_SCHEMA;
        /* Omitted terminating is interpreted as false, matching the default
         * boolean value used by common TUF metadata implementations. */
        out->terminating = (uint8_t)(term >= 0 && w->tokens[term].type == JT_TRUE);
        if (paths >= 0) {
            if (w->tokens[paths].type != JT_ARRAY) return DRN_FWRA_TUF_E_SCHEMA;
            for (id = w->tokens[paths].first_child; id >= 0; id = w->tokens[id].next_sibling) {
                if (count >= DRN_FWRA_TUF_MAX_DELEGATION_PATHS ||
                    !copy_string(w, id, out->paths[count], sizeof(out->paths[count]), NULL) ||
                    out->paths[count][0] == '/' || out->paths[count][0] == '\\' ||
                    out->paths[count][0] == '\0') return DRN_FWRA_TUF_E_SCHEMA;
                { size_t z; for (z = 0u; out->paths[count][z] != '\0'; ++z)
                    if (out->paths[count][z] == '\\' || out->paths[count][z] == '[' || out->paths[count][z] == ']')
                        return DRN_FWRA_TUF_E_SCHEMA; }
                if (tuf_glob_match(out->paths[count], target_path)) authorized = 1;
                count++;
            }
            out->path_count = count;
        } else if (prefixes >= 0) {
            if (w->tokens[prefixes].type != JT_ARRAY) return DRN_FWRA_TUF_E_SCHEMA;
            out->uses_hash_prefixes = 1u;
            for (id = w->tokens[prefixes].first_child; id >= 0; id = w->tokens[id].next_sibling) {
                if (count >= DRN_FWRA_TUF_MAX_DELEGATION_PATHS ||
                    !copy_string(w, id, out->hash_prefixes[count], sizeof(out->hash_prefixes[count]), NULL) ||
                    !hex_prefix_valid(out->hash_prefixes[count])) return DRN_FWRA_TUF_E_SCHEMA;
                count++;
            }
            out->hash_prefix_count = count;
            drn_fwra_sha256((const uint8_t *)target_path, cstr_length(target_path), digest);
            hex_encode(digest, sizeof(digest), digest_hex);
            for (i = 0u; i < count; ++i) {
                size_t n = cstr_length(out->hash_prefixes[i]), z; int same = 1;
                for (z = 0u; z < n; ++z) if (out->hash_prefixes[i][z] != digest_hex[z]) same = 0;
                if (same) authorized = 1;
            }
        } else {
            /* TUF permits delegations without path restrictions. */
            authorized = 1;
        }
        count = 0u;
        for (id = w->tokens[ids].first_child; id >= 0; id = w->tokens[id].next_sibling) {
            char keyid[DRN_FWRA_TUF_ID_SIZE]; uint32_t z;
            if (count >= DRN_FWRA_TUF_MAX_KEYS_PER_ROLE ||
                !copy_string(w, id, keyid, sizeof(keyid), NULL) || !valid_hex_id(keyid) ||
                !delegation_has_key(w, keys, keyid)) return DRN_FWRA_TUF_E_SCHEMA;
            for (z = 0u; z < count; ++z) if (cstr_equal(out->keyids[z], keyid)) return DRN_FWRA_TUF_E_SCHEMA;
            byte_copy(out->keyids[count], keyid, cstr_length(keyid) + 1u); count++;
        }
        out->key_count = count;
        if (threshold > count || count == 0u) return DRN_FWRA_TUF_E_THRESHOLD;
        out->threshold = (uint32_t)threshold;
    }
    return authorized ? DRN_FWRA_TUF_OK : DRN_FWRA_TUF_E_PATH;
}

drn_fwra_tuf_status_t drn_fwra_tuf_delegation_trust_load(
    const uint8_t *parent_json, size_t parent_json_size, const char *role_name,
    const char *target_path, drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_delegation_trust_t *trust)
{
    tuf_ws_impl_t *w;
    int signed_obj, delegations, keys;
    uint32_t i;
    drn_fwra_tuf_status_t status;
    if (parent_json == NULL || role_name == NULL || target_path == NULL ||
        workspace == NULL || trust == NULL) return DRN_FWRA_TUF_E_ARGUMENT;
    for (i = 0u; i < sizeof(*trust); ++i) ((uint8_t *)trust)[i] = 0u;
    status = drn_fwra_tuf_delegation_authorize(parent_json, parent_json_size,
        role_name, target_path, workspace, &trust->policy);
    if (status != DRN_FWRA_TUF_OK) return status;
    w = (tuf_ws_impl_t *)ws_cast(workspace);
    if (!parse_json(w, parent_json, parent_json_size)) return DRN_FWRA_TUF_E_JSON;
    signed_obj = object_get(w, 0, "signed");
    delegations = object_get(w, signed_obj, "delegations");
    keys = object_get(w, delegations, "keys");
    if (keys < 0 || w->tokens[keys].type != JT_OBJECT) return DRN_FWRA_TUF_E_SCHEMA;
    for (i = 0u; i < trust->policy.key_count; ++i) {
        int value = object_get(w, keys, trust->policy.keyids[i]);
        int keyval;
        drn_fwra_tuf_key_t *dst = &trust->keys[i];
        size_t public_size = 0u;
        if (value < 0 || w->tokens[value].type != JT_OBJECT ||
            !copy_string(w, object_get(w, value, "keytype"), dst->keytype,
                         sizeof(dst->keytype), NULL) ||
            !copy_string(w, object_get(w, value, "scheme"), dst->scheme,
                         sizeof(dst->scheme), NULL)) return DRN_FWRA_TUF_E_SCHEMA;
        keyval = object_get(w, value, "keyval");
        if (!copy_string(w, object_get(w, keyval, "public"), dst->public_key,
                         sizeof(dst->public_key), &public_size)) return DRN_FWRA_TUF_E_SCHEMA;
        dst->public_key_size = public_size;
        byte_copy(dst->keyid, trust->policy.keyids[i], sizeof(dst->keyid));
    }
    trust->key_count = trust->policy.key_count;
    return DRN_FWRA_TUF_OK;
}

drn_fwra_tuf_status_t drn_fwra_tuf_verify_delegated_metadata(
    const uint8_t *json, size_t json_size,
    const drn_fwra_tuf_delegation_trust_t *trust,
    uint64_t now_epoch, uint64_t minimum_version,
    drn_fwra_tuf_verify_fn verify, void *verify_context,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_report_t *report)
{
    tuf_ws_impl_t *w;
    int signed_obj, sigs, sig;
    uint64_t version, expires;
    uint32_t good = 0u, entries = 0u, seen_count = 0u;
    char seen[DRN_FWRA_TUF_MAX_KEYS_PER_ROLE][DRN_FWRA_TUF_ID_SIZE];
    uint32_t i;
    if (json == NULL || trust == NULL || verify == NULL || workspace == NULL || report == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (trust->key_count == 0u || trust->key_count > DRN_FWRA_TUF_MAX_KEYS_PER_ROLE ||
        trust->policy.key_count != trust->key_count || trust->policy.threshold == 0u ||
        trust->policy.threshold > trust->key_count) return DRN_FWRA_TUF_E_SCHEMA;
    for (i = 0u; i < sizeof(*report); ++i) ((uint8_t *)report)[i] = 0u;
    w = (tuf_ws_impl_t *)ws_cast(workspace);
    if (!parse_json(w, json, json_size)) return DRN_FWRA_TUF_E_JSON;
    signed_obj = object_get(w, 0, "signed");
    sigs = object_get(w, 0, "signatures");
    if (signed_obj < 0 || sigs < 0 || w->tokens[sigs].type != JT_ARRAY ||
        !string_eq(w, object_get(w, signed_obj, "_type"), "targets") ||
        !number_u64(w, object_get(w, signed_obj, "version"), &version) || version == 0u ||
        !parse_expiry(w, object_get(w, signed_obj, "expires"), &expires))
        return DRN_FWRA_TUF_E_SCHEMA;
    if (version < minimum_version) return DRN_FWRA_TUF_E_VERSION;
    if (now_epoch != 0u && expires <= now_epoch) return DRN_FWRA_TUF_E_EXPIRED;
    if (!validate_role_schema(w, signed_obj, "targets")) return DRN_FWRA_TUF_E_SCHEMA;
    byte_copy(report->role, trust->policy.name, sizeof(report->role));
    report->version = version;
    report->expires_epoch = expires;
    report->threshold = trust->policy.threshold;
    if (!canonicalize(w, signed_obj)) return DRN_FWRA_TUF_E_LIMIT;
    for (sig = w->tokens[sigs].first_child; sig >= 0; sig = w->tokens[sig].next_sibling) {
        char id[DRN_FWRA_TUF_ID_SIZE];
        int kid, sig_value, key_index = -1;
        size_t encoded_size = 0u, signature_size = 0u;
        uint32_t z;
        entries++;
        if (w->tokens[sig].type != JT_OBJECT) continue;
        kid = object_get(w, sig, "keyid");
        sig_value = object_get(w, sig, "sig");
        if (!copy_string(w, kid, id, sizeof(id), NULL) || !valid_hex_id(id) ||
            !copy_string(w, sig_value, (char *)w->decoded, sizeof(w->decoded), &encoded_size)) continue;
        for (z = 0u; z < seen_count; ++z) {
            if (cstr_equal(seen[z], id)) {
                report->flags |= DRN_FWRA_TUF_F_SIGNATURE_DUPLICATE;
                goto next_delegated_signature;
            }
        }
        if (seen_count < DRN_FWRA_TUF_MAX_KEYS_PER_ROLE)
            byte_copy(seen[seen_count++], id, sizeof(seen[0]));
        for (z = 0u; z < trust->key_count; ++z) {
            if (cstr_equal(trust->keys[z].keyid, id)) { key_index = (int)z; break; }
        }
        if (key_index < 0) {
            report->flags |= DRN_FWRA_TUF_F_SIGNATURE_UNAUTHORIZED;
            goto next_delegated_signature;
        }
        if (!hex_decode(w->decoded, encoded_size, w->signature,
                        sizeof(w->signature), &signature_size)) goto next_delegated_signature;
        if (verify(verify_context, trust->keys[key_index].keytype,
                   trust->keys[key_index].scheme,
                   (const uint8_t *)trust->keys[key_index].public_key,
                   trust->keys[key_index].public_key_size,
                   w->signature, signature_size, w->canonical, w->canonical_size)) good++;
next_delegated_signature:
        ;
    }
    report->signature_entries = entries;
    report->valid_signatures = good;
    return good >= trust->policy.threshold ? DRN_FWRA_TUF_OK : DRN_FWRA_TUF_E_THRESHOLD;
}

static int safe_metadata_role_filename(const char *role, char *filename, size_t capacity)
{
    size_t n = cstr_length(role), i;
    /* This is the logical snapshot METAPATH, not a local filesystem path.
     * Preserve the raw TUF role name exactly; URL/local-path mapping is done by
     * drn_fwra_tuf_metadata_filename() using percent encoding. */
    if (!safe_role_name(role) || capacity < n + 6u) return 0;
    for (i = 0u; i < n; ++i) filename[i] = role[i];
    filename[n] = '.'; filename[n + 1u] = 'j'; filename[n + 2u] = 's';
    filename[n + 3u] = 'o'; filename[n + 4u] = 'n'; filename[n + 5u] = '\0';
    return 1;
}

drn_fwra_tuf_status_t drn_fwra_tuf_verify_repository(
    const drn_fwra_tuf_root_t *trusted_root,
    const uint8_t *timestamp_json, size_t timestamp_json_size,
    uint64_t minimum_timestamp_version,
    const uint8_t *snapshot_json, size_t snapshot_json_size,
    uint64_t minimum_snapshot_version,
    const uint8_t *targets_json, size_t targets_json_size,
    uint64_t minimum_targets_version,
    const drn_fwra_tuf_delegated_metadata_t *delegated,
    size_t delegated_count,
    const char *target_path, const uint8_t *target_data, size_t target_data_size,
    uint64_t now_epoch,
    drn_fwra_tuf_verify_fn verify, void *verify_context,
    drn_fwra_tuf_hash_fn hash, void *hash_context,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_repository_report_t *report)
{
    drn_fwra_tuf_status_t status;
    const uint8_t *parent_json;
    size_t parent_json_size;
    size_t i, j;
    drn_fwra_tuf_delegation_trust_t *trust;
    tuf_ws_impl_t *w;
    char metadata_name[DRN_FWRA_TUF_METADATA_FILENAME_SIZE];
    if (trusted_root == NULL || timestamp_json == NULL || snapshot_json == NULL ||
        targets_json == NULL || target_path == NULL || target_data == NULL ||
        verify == NULL || workspace == NULL || report == NULL ||
        (delegated_count != 0u && delegated == NULL)) return DRN_FWRA_TUF_E_ARGUMENT;
    if (delegated_count > DRN_FWRA_TUF_MAX_DELEGATION_DEPTH) return DRN_FWRA_TUF_E_LIMIT;
    if (now_epoch != 0u && trusted_root->expires_epoch <= now_epoch) return DRN_FWRA_TUF_E_EXPIRED;
    for (i = 0u; i < sizeof(*report); ++i) ((uint8_t *)report)[i] = 0u;

    status = drn_fwra_tuf_verify_metadata(timestamp_json, timestamp_json_size,
        "timestamp", trusted_root, now_epoch, minimum_timestamp_version,
        verify, verify_context, workspace, &report->timestamp);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = drn_fwra_tuf_verify_metadata_link(timestamp_json, timestamp_json_size,
        "snapshot.json", snapshot_json, snapshot_json_size, hash, hash_context, workspace);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = drn_fwra_tuf_verify_metadata(snapshot_json, snapshot_json_size,
        "snapshot", trusted_root, now_epoch, minimum_snapshot_version,
        verify, verify_context, workspace, &report->snapshot);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = drn_fwra_tuf_verify_metadata_link(snapshot_json, snapshot_json_size,
        "targets.json", targets_json, targets_json_size, hash, hash_context, workspace);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = drn_fwra_tuf_verify_metadata(targets_json, targets_json_size,
        "targets", trusted_root, now_epoch, minimum_targets_version,
        verify, verify_context, workspace, &report->targets);
    if (status != DRN_FWRA_TUF_OK) return status;

    parent_json = targets_json;
    parent_json_size = targets_json_size;
    w = (tuf_ws_impl_t *)ws_cast(workspace);
    trust = &w->delegated_trust;
    for (i = 0u; i < delegated_count; ++i) {
            if (delegated[i].role_name == NULL || delegated[i].json == NULL ||
                delegated[i].json_size == 0u ||
                !safe_metadata_role_filename(delegated[i].role_name, metadata_name,
                                             sizeof(metadata_name)))
                return DRN_FWRA_TUF_E_ARGUMENT;
            for (j = 0u; j < i; ++j)
                if (cstr_equal(delegated[i].role_name, delegated[j].role_name))
                    return DRN_FWRA_TUF_E_SCHEMA;
            status = drn_fwra_tuf_verify_metadata_link(snapshot_json, snapshot_json_size,
                metadata_name, delegated[i].json, delegated[i].json_size,
                hash, hash_context, workspace);
            if (status != DRN_FWRA_TUF_OK) return status;
            status = drn_fwra_tuf_delegation_trust_load(parent_json, parent_json_size,
                delegated[i].role_name, target_path, workspace, trust);
            if (status != DRN_FWRA_TUF_OK) return status;
            status = drn_fwra_tuf_verify_delegated_metadata(delegated[i].json,
                delegated[i].json_size, trust, now_epoch,
                delegated[i].minimum_version, verify, verify_context,
                workspace, &report->leaf_delegated);
            if (status != DRN_FWRA_TUF_OK) return status;
            parent_json = delegated[i].json;
            parent_json_size = delegated[i].json_size;
            report->delegated_roles_verified++;
    }
    return drn_fwra_tuf_verify_target(parent_json, parent_json_size, target_path,
        target_data, target_data_size, hash, hash_context, workspace);
}

typedef struct tuf_resolve_context {
    const drn_fwra_tuf_delegated_metadata_t *catalog;
    size_t catalog_count;
    const uint8_t *snapshot_json;
    size_t snapshot_json_size;
    const char *target_path;
    const uint8_t *target_data;
    size_t target_data_size;
    uint64_t now_epoch;
    size_t max_roles_visited;
    drn_fwra_tuf_verify_fn verify;
    void *verify_context;
    drn_fwra_tuf_hash_fn hash;
    void *hash_context;
    drn_fwra_tuf_workspace_t *workspace;
    drn_fwra_tuf_repository_report_t *report;
    char active_path[DRN_FWRA_TUF_MAX_DELEGATION_DEPTH + 1u][DRN_FWRA_TUF_ROLE_NAME_SIZE];
    uint32_t terminating_cut_depth;
    uint8_t has_terminating_cut;
} tuf_resolve_context_t;

/* Returns 1 when the role contains the requested target, 0 when it does not,
 * and -1 when its signed.targets structure is malformed. */
static int tuf_role_contains_target(const uint8_t *json, size_t json_size,
                                    const char *target_path,
                                    drn_fwra_tuf_workspace_t *workspace)
{
    tuf_ws_impl_t *w = (tuf_ws_impl_t *)ws_cast(workspace);
    int signed_obj, targets, key;
    char candidate[4096];
    if (!parse_json(w, json, json_size)) return -1;
    signed_obj = object_get(w, 0, "signed");
    if (!string_eq(w, object_get(w, signed_obj, "_type"), "targets")) return -1;
    targets = object_get(w, signed_obj, "targets");
    if (targets < 0 || w->tokens[targets].type != JT_OBJECT) return -1;
    for (key = w->tokens[targets].first_child; key >= 0;) {
        int value = w->tokens[key].next_sibling;
        if (value < 0 || !copy_string(w, key, candidate, sizeof(candidate), NULL)) return -1;
        if (cstr_equal(candidate, target_path)) return 1;
        key = w->tokens[value].next_sibling;
    }
    return 0;
}

/* Copy role names in the parent's array order before another parser operation
 * can reuse the caller-owned workspace. */
static drn_fwra_tuf_status_t tuf_collect_delegation_names(
    const uint8_t *json, size_t json_size,
    drn_fwra_tuf_workspace_t *workspace,
    char names[DRN_FWRA_TUF_MAX_DELEGATIONS][DRN_FWRA_TUF_ROLE_NAME_SIZE], uint32_t *count)
{
    tuf_ws_impl_t *w = (tuf_ws_impl_t *)ws_cast(workspace);
    int signed_obj, delegations, roles, item;
    uint32_t n = 0u, i;
    if (!parse_json(w, json, json_size)) return DRN_FWRA_TUF_E_JSON;
    signed_obj = object_get(w, 0, "signed");
    if (!string_eq(w, object_get(w, signed_obj, "_type"), "targets"))
        return DRN_FWRA_TUF_E_SCHEMA;
    delegations = object_get(w, signed_obj, "delegations");
    if (delegations < 0) { *count = 0u; return DRN_FWRA_TUF_OK; }
    if (w->tokens[delegations].type != JT_OBJECT) return DRN_FWRA_TUF_E_SCHEMA;
    if (object_get(w, delegations, "keys") < 0 ||
        w->tokens[object_get(w, delegations, "keys")].type != JT_OBJECT)
        return DRN_FWRA_TUF_E_SCHEMA;
    roles = object_get(w, delegations, "roles");
    if (roles < 0 || w->tokens[roles].type != JT_ARRAY) return DRN_FWRA_TUF_E_SCHEMA;
    for (item = w->tokens[roles].first_child; item >= 0; item = w->tokens[item].next_sibling) {
        if (n >= DRN_FWRA_TUF_MAX_DELEGATIONS ||
            !copy_string(w, object_get(w, item, "name"), names[n], sizeof(names[n]), NULL) ||
            !safe_role_name(names[n])) return DRN_FWRA_TUF_E_SCHEMA;
        for (i = 0u; i < n; ++i)
            if (cstr_equal(names[i], names[n])) return DRN_FWRA_TUF_E_SCHEMA;
        n++;
    }
    *count = n;
    return DRN_FWRA_TUF_OK;
}

static const drn_fwra_tuf_delegated_metadata_t *tuf_find_catalog_entry(
    const tuf_resolve_context_t *ctx, const char *role_name)
{
    size_t i;
    for (i = 0u; i < ctx->catalog_count; ++i)
        if (cstr_equal(ctx->catalog[i].role_name, role_name)) return &ctx->catalog[i];
    return NULL;
}

static int tuf_role_in_active_path(const tuf_resolve_context_t *ctx,
                                   uint32_t depth, const char *role_name)
{
    uint32_t i;
    for (i = 0u; i <= depth; ++i)
        if (cstr_equal(ctx->active_path[i], role_name)) return 1;
    return 0;
}

static void tuf_report_resolved_path(tuf_resolve_context_t *ctx,
                                     const char *role_name, uint32_t depth)
{
    uint32_t i;
    byte_copy(ctx->report->resolved_role, role_name, cstr_length(role_name) + 1u);
    ctx->report->delegation_depth = depth;
    for (i = 0u; i <= depth; ++i)
        byte_copy(ctx->report->delegation_path[i], ctx->active_path[i],
                  cstr_length(ctx->active_path[i]) + 1u);
}

static drn_fwra_tuf_status_t tuf_resolve_role(
    tuf_resolve_context_t *ctx,
    const uint8_t *role_json, size_t role_json_size,
    const char *role_name, uint32_t depth)
{
    char names[DRN_FWRA_TUF_MAX_DELEGATIONS][DRN_FWRA_TUF_ROLE_NAME_SIZE];
    uint32_t name_count = 0u, i;
    drn_fwra_tuf_status_t status;
    int contains;

    contains = tuf_role_contains_target(role_json, role_json_size,
                                        ctx->target_path, ctx->workspace);
    if (contains < 0) return DRN_FWRA_TUF_E_SCHEMA;
    if (contains != 0) {
        status = drn_fwra_tuf_verify_target(role_json, role_json_size,
            ctx->target_path, ctx->target_data, ctx->target_data_size,
            ctx->hash, ctx->hash_context, ctx->workspace);
        if (status == DRN_FWRA_TUF_OK)
            tuf_report_resolved_path(ctx, role_name, depth);
        return status;
    }

    status = tuf_collect_delegation_names(role_json, role_json_size,
                                          ctx->workspace, names, &name_count);
    if (status != DRN_FWRA_TUF_OK) return status;

    for (i = 0u; i < name_count; ++i) {
        drn_fwra_tuf_delegation_trust_t *trust;
        const drn_fwra_tuf_delegated_metadata_t *entry;
        char metadata_name[DRN_FWRA_TUF_METADATA_FILENAME_SIZE];
        uint8_t terminating;

        ctx->report->roles_considered++;

        trust = &((tuf_ws_impl_t *)ws_cast(ctx->workspace))->delegated_trust;
        status = drn_fwra_tuf_delegation_authorize(role_json, role_json_size,
            names[i], ctx->target_path, ctx->workspace, &trust->policy);
        if (status == DRN_FWRA_TUF_E_PATH) continue;
        if (status != DRN_FWRA_TUF_OK) return status;
        terminating = trust->policy.terminating;
        /* TUF's terminating rule prunes all pending DFS work outside this
         * matching delegation subtree, not merely siblings in this frame. */
        if (terminating != 0u &&
            (ctx->has_terminating_cut == 0u || depth > ctx->terminating_cut_depth)) {
            ctx->terminating_cut_depth = depth;
            ctx->has_terminating_cut = 1u;
        }

        if (tuf_role_in_active_path(ctx, depth, names[i])) {
            ctx->report->roles_skipped_cycles++;
            if (terminating != 0u) {
                ctx->report->terminating_stops++;
                return DRN_FWRA_TUF_E_NOT_FOUND;
            }
            continue;
        }
        if (depth >= DRN_FWRA_TUF_MAX_DELEGATION_DEPTH)
            return DRN_FWRA_TUF_E_LIMIT;
        if (ctx->report->roles_visited >= ctx->max_roles_visited)
            return DRN_FWRA_TUF_E_LIMIT;

        entry = tuf_find_catalog_entry(ctx, names[i]);
        if (entry == NULL) return DRN_FWRA_TUF_E_METADATA;
        if (!safe_metadata_role_filename(names[i], metadata_name,
                                          sizeof(metadata_name)))
            return DRN_FWRA_TUF_E_PATH;
        status = drn_fwra_tuf_verify_metadata_link(ctx->snapshot_json,
            ctx->snapshot_json_size, metadata_name, entry->json, entry->json_size,
            ctx->hash, ctx->hash_context, ctx->workspace);
        if (status != DRN_FWRA_TUF_OK) return status;

        status = drn_fwra_tuf_delegation_trust_load(role_json, role_json_size,
            names[i], ctx->target_path, ctx->workspace, trust);
        if (status != DRN_FWRA_TUF_OK) return status;
        status = drn_fwra_tuf_verify_delegated_metadata(entry->json,
            entry->json_size, trust, ctx->now_epoch, entry->minimum_version,
            ctx->verify, ctx->verify_context, ctx->workspace,
            &ctx->report->leaf_delegated);
        if (status != DRN_FWRA_TUF_OK) return status;

        ctx->report->delegated_roles_verified++;
        ctx->report->roles_visited++;
        byte_copy(ctx->active_path[depth + 1u], names[i], cstr_length(names[i]) + 1u);
        status = tuf_resolve_role(ctx, entry->json, entry->json_size,
                                  names[i], depth + 1u);
        if (status == DRN_FWRA_TUF_OK) return status;
        if (status != DRN_FWRA_TUF_E_NOT_FOUND) return status;
        if (terminating != 0u) ctx->report->terminating_stops++;
        ctx->active_path[depth + 1u][0] = '\0';
        /* A terminating edge encountered deeper in the tree also prunes
         * pending siblings in every ancestor frame at or above its parent. */
        if (ctx->has_terminating_cut != 0u &&
            ctx->terminating_cut_depth >= depth)
            return DRN_FWRA_TUF_E_NOT_FOUND;
    }
    return DRN_FWRA_TUF_E_NOT_FOUND;
}

drn_fwra_tuf_status_t drn_fwra_tuf_verify_repository_resolved(
    const drn_fwra_tuf_root_t *trusted_root,
    const uint8_t *timestamp_json, size_t timestamp_json_size,
    uint64_t minimum_timestamp_version,
    const uint8_t *snapshot_json, size_t snapshot_json_size,
    uint64_t minimum_snapshot_version,
    const uint8_t *targets_json, size_t targets_json_size,
    uint64_t minimum_targets_version,
    const drn_fwra_tuf_delegated_metadata_t *metadata_catalog,
    size_t metadata_catalog_count,
    const char *target_path,
    const uint8_t *target_data, size_t target_data_size,
    uint64_t now_epoch,
    size_t max_roles_visited,
    drn_fwra_tuf_verify_fn verify, void *verify_context,
    drn_fwra_tuf_hash_fn hash, void *hash_context,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_repository_report_t *report)
{
    drn_fwra_tuf_status_t status;
    tuf_resolve_context_t ctx;
    size_t i, j;
    if (trusted_root == NULL || timestamp_json == NULL || snapshot_json == NULL ||
        targets_json == NULL || target_path == NULL || target_data == NULL ||
        verify == NULL || workspace == NULL || report == NULL ||
        (metadata_catalog_count != 0u && metadata_catalog == NULL))
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (metadata_catalog_count > DRN_FWRA_TUF_MAX_VISITED_ROLES)
        return DRN_FWRA_TUF_E_LIMIT;
    if (max_roles_visited == 0u) max_roles_visited = DRN_FWRA_TUF_MAX_VISITED_ROLES;
    if (max_roles_visited > DRN_FWRA_TUF_MAX_VISITED_ROLES)
        return DRN_FWRA_TUF_E_LIMIT;
    if (path_has_dotdot_segment(target_path)) return DRN_FWRA_TUF_E_PATH;
    if (now_epoch != 0u && trusted_root->expires_epoch <= now_epoch)
        return DRN_FWRA_TUF_E_EXPIRED;
    for (i = 0u; i < metadata_catalog_count; ++i) {
        if (metadata_catalog[i].role_name == NULL || metadata_catalog[i].json == NULL ||
            metadata_catalog[i].json_size == 0u ||
            !safe_role_name(metadata_catalog[i].role_name)) return DRN_FWRA_TUF_E_ARGUMENT;
        for (j = 0u; j < i; ++j)
            if (cstr_equal(metadata_catalog[i].role_name, metadata_catalog[j].role_name))
                return DRN_FWRA_TUF_E_SCHEMA;
    }
    for (i = 0u; i < sizeof(*report); ++i) ((uint8_t *)report)[i] = 0u;

    status = drn_fwra_tuf_verify_metadata(timestamp_json, timestamp_json_size,
        "timestamp", trusted_root, now_epoch, minimum_timestamp_version,
        verify, verify_context, workspace, &report->timestamp);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = drn_fwra_tuf_verify_metadata_link(timestamp_json, timestamp_json_size,
        "snapshot.json", snapshot_json, snapshot_json_size, hash, hash_context, workspace);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = drn_fwra_tuf_verify_metadata(snapshot_json, snapshot_json_size,
        "snapshot", trusted_root, now_epoch, minimum_snapshot_version,
        verify, verify_context, workspace, &report->snapshot);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = drn_fwra_tuf_verify_metadata_link(snapshot_json, snapshot_json_size,
        "targets.json", targets_json, targets_json_size, hash, hash_context, workspace);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = drn_fwra_tuf_verify_metadata(targets_json, targets_json_size,
        "targets", trusted_root, now_epoch, minimum_targets_version,
        verify, verify_context, workspace, &report->targets);
    if (status != DRN_FWRA_TUF_OK) return status;

    for (i = 0u; i < sizeof(ctx); ++i) ((uint8_t *)&ctx)[i] = 0u;
    ctx.catalog = metadata_catalog;
    ctx.catalog_count = metadata_catalog_count;
    ctx.snapshot_json = snapshot_json;
    ctx.snapshot_json_size = snapshot_json_size;
    ctx.target_path = target_path;
    ctx.target_data = target_data;
    ctx.target_data_size = target_data_size;
    ctx.now_epoch = now_epoch;
    ctx.max_roles_visited = max_roles_visited;
    ctx.verify = verify;
    ctx.verify_context = verify_context;
    ctx.hash = hash;
    ctx.hash_context = hash_context;
    ctx.workspace = workspace;
    ctx.report = report;
    byte_copy(ctx.active_path[0], "targets", sizeof("targets"));
    report->roles_visited = 1u;
    return tuf_resolve_role(&ctx, targets_json, targets_json_size, "targets", 0u);
}

drn_fwra_tuf_status_t drn_fwra_tuf_metadata_filename(
    const char *role_name, uint64_t version, int consistent_snapshot,
    char *output, size_t output_capacity) {
    static const char hex[] = "0123456789ABCDEF";
    char digits[21];
    size_t digit_count = 0u, role_len, encoded_len = 0u, needed, i;
    uint64_t v = version;
    if (role_name == NULL || output == NULL || output_capacity == 0u ||
        (consistent_snapshot != 0 && consistent_snapshot != 1))
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (!safe_role_name(role_name)) return DRN_FWRA_TUF_E_PATH;
    if (consistent_snapshot && version == 0u) return DRN_FWRA_TUF_E_VERSION;
    do { digits[digit_count++] = (char)('0' + (v % 10u)); v /= 10u; }
    while (v != 0u);
    role_len = cstr_length(role_name);
    for (i = 0u; i < role_len; ++i) {
        uint8_t c = (uint8_t)role_name[i];
        int unreserved = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                         (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '~';
        encoded_len += unreserved ? 1u : 3u;
    }
    needed = encoded_len + 5u + (consistent_snapshot ? digit_count + 1u : 0u);
    if (needed + 1u > output_capacity) return DRN_FWRA_TUF_E_LIMIT;
    i = 0u;
    if (consistent_snapshot) {
        while (digit_count > 0u) output[i++] = digits[--digit_count];
        output[i++] = '.';
    }
    {
        size_t j;
        for (j = 0u; j < role_len; ++j) {
            uint8_t c = (uint8_t)role_name[j];
            int unreserved = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                             (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '~';
            if (unreserved) output[i++] = (char)c;
            else {
                output[i++] = '%';
                output[i++] = hex[c >> 4];
                output[i++] = hex[c & 0x0fu];
            }
        }
    }
    output[i++] = '.'; output[i++] = 'j'; output[i++] = 's';
    output[i++] = 'o'; output[i++] = 'n'; output[i] = '\0';
    return DRN_FWRA_TUF_OK;
}

/* ---------------- Persistent rollback/freeze state (0.10.0) ---------------- */

#define TUF_STATE_MAGIC 0x44524653u /* DRFS */
#define TUF_STATE_WIRE_BASE 196u
#define TUF_STATE_ENTRY_WIRE (DRN_FWRA_TUF_STATE_NAME_SIZE + 40u)
#define TUF_STATE_V1_NAME_SIZE 64u
#define TUF_STATE_V1_ENTRY_WIRE 104u

static int state_name_valid(const char *name)
{
    size_t n = cstr_length(name);
    char role[DRN_FWRA_TUF_STATE_NAME_SIZE];
    size_t i;
    if (n <= 5u || n >= sizeof(role) ||
        name[n - 5u] != '.' || name[n - 4u] != 'j' ||
        name[n - 3u] != 's' || name[n - 2u] != 'o' ||
        name[n - 1u] != 'n') return 0;
    for (i = 0u; i < n - 5u; ++i) role[i] = name[i];
    role[n - 5u] = '\0';
    return safe_role_name(role);
}

static int state_valid(const drn_fwra_tuf_state_t *state)
{
    uint32_t i, j;
    if (state == NULL || state->magic != TUF_STATE_MAGIC ||
        state->format_version != DRN_FWRA_TUF_STATE_FORMAT_VERSION ||
        state->metadata_count > DRN_FWRA_TUF_STATE_MAX_METADATA ||
        state->root_version == 0u) return 0;
    for (i = 0u; i < state->metadata_count; ++i) {
        size_t n = 0u, k;
        while (n < DRN_FWRA_TUF_STATE_NAME_SIZE &&
               state->metadata[i].filename[n] != '\0') ++n;
        if (n == DRN_FWRA_TUF_STATE_NAME_SIZE ||
            !state_name_valid(state->metadata[i].filename) ||
            state->metadata[i].version == 0u) return 0;
        for (k = n + 1u; k < DRN_FWRA_TUF_STATE_NAME_SIZE; ++k)
            if (state->metadata[i].filename[k] != '\0') return 0;
        for (j = 0u; j < i; ++j)
            if (cstr_equal(state->metadata[i].filename,
                           state->metadata[j].filename)) return 0;
    }
    return 1;
}

static void state_hash_role_trust(const drn_fwra_tuf_root_t *root,
                                  const char *role_name, uint8_t digest[32])
{
    uint8_t material[4u + 4u + DRN_FWRA_TUF_MAX_KEYS_PER_ROLE * DRN_FWRA_TUF_ID_SIZE];
    char sorted[DRN_FWRA_TUF_MAX_KEYS_PER_ROLE][DRN_FWRA_TUF_ID_SIZE];
    const drn_fwra_tuf_role_t *role = NULL;
    size_t used = 0u;
    uint32_t i, j;
    for (i = 0u; i < root->role_count; ++i) {
        if (cstr_equal(root->roles[i].name, role_name)) {
            role = &root->roles[i];
            break;
        }
    }
    if (role == NULL || role->key_count == 0u ||
        role->key_count > DRN_FWRA_TUF_MAX_KEYS_PER_ROLE) {
        for (i = 0u; i < sizeof(material); ++i) material[i] = 0u;
        drn_fwra_sha256(material, sizeof(material), digest);
        return;
    }
    /* Sort key IDs so semantically identical key sets hash identically. */
    for (i = 0u; i < role->key_count; ++i)
        byte_copy(sorted[i], role->keyids[i], sizeof(sorted[i]));
    for (i = 1u; i < role->key_count; ++i) {
        char tmp[DRN_FWRA_TUF_ID_SIZE];
        j = i;
        byte_copy(tmp, sorted[i], sizeof(tmp));
        while (j > 0u) {
            size_t k = 0u;
            int greater = 0;
            while (k < DRN_FWRA_TUF_ID_SIZE && sorted[j - 1u][k] == tmp[k]) ++k;
            if (k < DRN_FWRA_TUF_ID_SIZE &&
                (uint8_t)sorted[j - 1u][k] > (uint8_t)tmp[k]) greater = 1;
            if (!greater) break;
            byte_copy(sorted[j], sorted[j - 1u], sizeof(sorted[j]));
            --j;
        }
        byte_copy(sorted[j], tmp, sizeof(sorted[j]));
    }
    material[used++] = (uint8_t)(role->threshold >> 24);
    material[used++] = (uint8_t)(role->threshold >> 16);
    material[used++] = (uint8_t)(role->threshold >> 8);
    material[used++] = (uint8_t)role->threshold;
    material[used++] = (uint8_t)(role->key_count >> 24);
    material[used++] = (uint8_t)(role->key_count >> 16);
    material[used++] = (uint8_t)(role->key_count >> 8);
    material[used++] = (uint8_t)role->key_count;
    for (i = 0u; i < role->key_count; ++i) {
        byte_copy(material + used, sorted[i], DRN_FWRA_TUF_ID_SIZE);
        used += DRN_FWRA_TUF_ID_SIZE;
    }
    drn_fwra_sha256(material, used, digest);
}

static drn_fwra_tuf_status_t state_read_signed_role(
    tuf_ws_impl_t *w, const uint8_t *json, size_t json_size,
    const char *expected_type, uint64_t *version, uint64_t *expires,
    int *signed_object)
{
    int signed_idx;
    if (!parse_json(w, json, json_size)) return DRN_FWRA_TUF_E_JSON;
    signed_idx = object_get(w, 0, "signed");
    if (signed_idx < 0 ||
        !string_eq(w, object_get(w, signed_idx, "_type"), expected_type) ||
        !number_u64(w, object_get(w, signed_idx, "version"), version) ||
        *version == 0u ||
        !parse_expiry(w, object_get(w, signed_idx, "expires"), expires) ||
        !validate_role_schema(w, signed_idx, expected_type))
        return DRN_FWRA_TUF_E_SCHEMA;
    *signed_object = signed_idx;
    return DRN_FWRA_TUF_OK;
}

static int state_entry_find(const drn_fwra_tuf_state_t *state,
                            const char *filename)
{
    uint32_t i;
    for (i = 0u; i < state->metadata_count; ++i)
        if (cstr_equal(state->metadata[i].filename, filename)) return (int)i;
    return -1;
}

static int state_digest_equal(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t diff = 0u;
    size_t i;
    for (i = 0u; i < 32u; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

drn_fwra_tuf_status_t drn_fwra_tuf_state_init(
    const drn_fwra_tuf_root_t *trusted_root, drn_fwra_tuf_state_t *state)
{
    uint32_t i;
    if (trusted_root == NULL || state == NULL || trusted_root->version == 0u ||
        find_role(trusted_root, "timestamp") < 0 ||
        find_role(trusted_root, "snapshot") < 0) return DRN_FWRA_TUF_E_ARGUMENT;
    for (i = 0u; i < sizeof(*state); ++i) ((uint8_t *)state)[i] = 0u;
    state->magic = TUF_STATE_MAGIC;
    state->format_version = DRN_FWRA_TUF_STATE_FORMAT_VERSION;
    state->root_version = trusted_root->version;
    state_hash_role_trust(trusted_root, "timestamp", state->timestamp_role_trust_sha256);
    state_hash_role_trust(trusted_root, "snapshot", state->snapshot_role_trust_sha256);
    return DRN_FWRA_TUF_OK;
}

drn_fwra_tuf_status_t drn_fwra_tuf_state_advance(
    const drn_fwra_tuf_state_t *trusted_state,
    const drn_fwra_tuf_root_t *trusted_root,
    const uint8_t *timestamp_json, size_t timestamp_json_size,
    const uint8_t *snapshot_json, size_t snapshot_json_size,
    uint64_t fixed_update_start_epoch,
    drn_fwra_tuf_hash_fn hash, void *hash_context,
    drn_fwra_tuf_workspace_t *workspace,
    drn_fwra_tuf_state_t *candidate_state)
{
    tuf_ws_impl_t *w;
    drn_fwra_tuf_state_t *next = candidate_state;
    drn_fwra_tuf_status_t status;
    uint64_t timestamp_version, timestamp_expires, snapshot_version, snapshot_expires;
    int signed_idx, meta_idx, key, value;
    uint8_t timestamp_hash[32], snapshot_hash[32];
    uint8_t timestamp_trust_hash[32], snapshot_trust_hash[32];
    uint8_t rotated = 0u, has_targets = 0u;
    uint32_t count = 0u, i;
    if (trusted_state == NULL || trusted_root == NULL || timestamp_json == NULL ||
        snapshot_json == NULL || workspace == NULL || candidate_state == NULL ||
        candidate_state == trusted_state || fixed_update_start_epoch == 0u)
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (!state_valid(trusted_state)) return DRN_FWRA_TUF_E_SCHEMA;
    if (trusted_root->version < trusted_state->root_version) return DRN_FWRA_TUF_E_VERSION;
    if (trusted_root->expires_epoch <= fixed_update_start_epoch) return DRN_FWRA_TUF_E_EXPIRED;

    w = (tuf_ws_impl_t *)ws_cast(workspace);
    status = state_read_signed_role(w, timestamp_json, timestamp_json_size,
                                    "timestamp", &timestamp_version,
                                    &timestamp_expires, &signed_idx);
    if (status != DRN_FWRA_TUF_OK) return status;
    if (timestamp_expires <= fixed_update_start_epoch) return DRN_FWRA_TUF_E_EXPIRED;

    status = drn_fwra_tuf_verify_metadata_link(timestamp_json, timestamp_json_size,
        "snapshot.json", snapshot_json, snapshot_json_size, hash, hash_context, workspace);
    if (status != DRN_FWRA_TUF_OK) return status;

    status = state_read_signed_role(w, snapshot_json, snapshot_json_size,
                                    "snapshot", &snapshot_version,
                                    &snapshot_expires, &signed_idx);
    if (status != DRN_FWRA_TUF_OK) return status;
    if (snapshot_expires <= fixed_update_start_epoch) return DRN_FWRA_TUF_E_EXPIRED;

    drn_fwra_sha256(timestamp_json, timestamp_json_size, timestamp_hash);
    drn_fwra_sha256(snapshot_json, snapshot_json_size, snapshot_hash);
    state_hash_role_trust(trusted_root, "timestamp", timestamp_trust_hash);
    state_hash_role_trust(trusted_root, "snapshot", snapshot_trust_hash);

    byte_copy(next, trusted_state, sizeof(*next));
    if (!state_digest_equal(timestamp_trust_hash,
                            trusted_state->timestamp_role_trust_sha256) ||
        !state_digest_equal(snapshot_trust_hash,
                            trusted_state->snapshot_role_trust_sha256)) {
        /* TUF requires cached timestamp/snapshot state to be discarded after
         * either role's key set changes; this also clears prior fast-forward
         * assumptions about targets metadata. */
        next->timestamp_version = 0u;
        next->snapshot_version = 0u;
        next->metadata_count = 0u;
        for (i = 0u; i < sizeof(next->timestamp_sha256); ++i) {
            next->timestamp_sha256[i] = 0u;
            next->snapshot_sha256[i] = 0u;
        }
        rotated = 1u;
    }

    if (next->timestamp_version != 0u) {
        if (timestamp_version < next->timestamp_version) return DRN_FWRA_TUF_E_VERSION;
        if (timestamp_version == next->timestamp_version) {
            if (state_digest_equal(timestamp_hash, next->timestamp_sha256))
                return DRN_FWRA_TUF_E_NO_UPDATE;
            return DRN_FWRA_TUF_E_VERSION;
        }
    }
    if (next->snapshot_version != 0u) {
        if (snapshot_version < next->snapshot_version) return DRN_FWRA_TUF_E_VERSION;
        if (snapshot_version == next->snapshot_version &&
            !state_digest_equal(snapshot_hash, next->snapshot_sha256))
            return DRN_FWRA_TUF_E_VERSION;
    }

    /* A changed root version is accepted here only because the caller's
     * precondition requires the complete sequential root-rotation chain to
     * have been authenticated before this function is called. */
    next->root_version = trusted_root->version;
    next->timestamp_version = timestamp_version;
    next->snapshot_version = snapshot_version;
    byte_copy(next->timestamp_sha256, timestamp_hash, sizeof(timestamp_hash));
    byte_copy(next->snapshot_sha256, snapshot_hash, sizeof(snapshot_hash));
    byte_copy(next->timestamp_role_trust_sha256, timestamp_trust_hash,
              sizeof(timestamp_trust_hash));
    byte_copy(next->snapshot_role_trust_sha256, snapshot_trust_hash,
              sizeof(snapshot_trust_hash));

    /* Re-parse snapshot and capture every targets/delegated-targets metadata
     * descriptor. Canonical descriptor fingerprints prevent equal-version
     * metadata descriptors from being silently replaced. */
    if (!parse_json(w, snapshot_json, snapshot_json_size)) return DRN_FWRA_TUF_E_JSON;
    signed_idx = object_get(w, 0, "signed");
    meta_idx = object_get(w, signed_idx, "meta");
    if (meta_idx < 0 || w->tokens[meta_idx].type != JT_OBJECT)
        return DRN_FWRA_TUF_E_SCHEMA;
    key = w->tokens[meta_idx].first_child;
    while (key >= 0) {
        char filename[DRN_FWRA_TUF_STATE_NAME_SIZE] = {0};
        uint64_t version;
        uint8_t descriptor_hash[32];
        int old_index;
        value = w->tokens[key].next_sibling;
        if (value < 0 || !copy_string(w, key, filename, sizeof(filename), NULL) ||
            !state_name_valid(filename) || w->tokens[value].type != JT_OBJECT ||
            !number_u64(w, object_get(w, value, "version"), &version) || version == 0u)
            return DRN_FWRA_TUF_E_SCHEMA;
        if (!canonicalize(w, value)) return DRN_FWRA_TUF_E_LIMIT;
        drn_fwra_sha256(w->canonical, w->canonical_size, descriptor_hash);
        if (count >= DRN_FWRA_TUF_STATE_MAX_METADATA) return DRN_FWRA_TUF_E_LIMIT;
        if (cstr_equal(filename, "targets.json")) has_targets = 1u;
        old_index = rotated ? -1 : state_entry_find(trusted_state, filename);
        if (old_index >= 0) {
            const drn_fwra_tuf_state_metadata_t *old = &trusted_state->metadata[(uint32_t)old_index];
            if (version < old->version) return DRN_FWRA_TUF_E_VERSION;
            if (version == old->version &&
                !state_digest_equal(descriptor_hash, old->descriptor_sha256))
                return DRN_FWRA_TUF_E_VERSION;
        }
        for (i = 0u; i < sizeof(next->metadata[count]); ++i)
            ((uint8_t *)&next->metadata[count])[i] = 0u;
        byte_copy(next->metadata[count].filename, filename, sizeof(next->metadata[count].filename));
        next->metadata[count].version = version;
        byte_copy(next->metadata[count].descriptor_sha256, descriptor_hash,
                  sizeof(descriptor_hash));
        ++count;
        key = w->tokens[value].next_sibling;
    }
    if (!has_targets) return DRN_FWRA_TUF_E_SCHEMA;
    if (!rotated) {
        for (i = 0u; i < trusted_state->metadata_count; ++i) {
            uint32_t j;
            int found = 0;
            for (j = 0u; j < count; ++j) {
                if (cstr_equal(trusted_state->metadata[i].filename,
                               next->metadata[j].filename)) {
                    found = 1;
                    break;
                }
            }
            if (!found) return DRN_FWRA_TUF_E_METADATA;
        }
    }
    /* Clear stale tail entries so encoded state is deterministic. */
    for (i = count; i < DRN_FWRA_TUF_STATE_MAX_METADATA; ++i)
        for (size_t j = 0u; j < sizeof(next->metadata[i]); ++j)
            ((uint8_t *)&next->metadata[i])[j] = 0u;
    next->metadata_count = count;
    if (!state_valid(next)) return DRN_FWRA_TUF_E_SCHEMA;
    return DRN_FWRA_TUF_OK;
}

static void state_put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static void state_put_be64(uint8_t *p, uint64_t v)
{
    state_put_be32(p, (uint32_t)(v >> 32));
    state_put_be32(p + 4u, (uint32_t)v);
}
static uint32_t state_get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t state_get_be64(const uint8_t *p)
{
    return ((uint64_t)state_get_be32(p) << 32) | state_get_be32(p + 4u);
}

size_t drn_fwra_tuf_state_wire_size(const drn_fwra_tuf_state_t *state)
{
    if (!state_valid(state)) return 0u;
    return TUF_STATE_WIRE_BASE +
           (size_t)state->metadata_count * TUF_STATE_ENTRY_WIRE;
}

drn_fwra_tuf_status_t drn_fwra_tuf_state_encode(
    const drn_fwra_tuf_state_t *state, uint8_t *output, size_t output_capacity,
    size_t *output_size)
{
    size_t need, pos = 0u;
    uint32_t i;
    uint8_t digest[32];
    if (state == NULL || output == NULL || output_size == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    need = drn_fwra_tuf_state_wire_size(state);
    if (need == 0u) return DRN_FWRA_TUF_E_SCHEMA;
    if (output_capacity < need) return DRN_FWRA_TUF_E_LIMIT;
    output[pos++] = 'D'; output[pos++] = 'R'; output[pos++] = 'F'; output[pos++] = 'S';
    state_put_be32(output + pos, state->format_version); pos += 4u;
    state_put_be64(output + pos, state->root_version); pos += 8u;
    state_put_be64(output + pos, state->timestamp_version); pos += 8u;
    state_put_be64(output + pos, state->snapshot_version); pos += 8u;
    byte_copy(output + pos, state->timestamp_sha256, 32u); pos += 32u;
    byte_copy(output + pos, state->snapshot_sha256, 32u); pos += 32u;
    byte_copy(output + pos, state->timestamp_role_trust_sha256, 32u); pos += 32u;
    byte_copy(output + pos, state->snapshot_role_trust_sha256, 32u); pos += 32u;
    state_put_be32(output + pos, state->metadata_count); pos += 4u;
    for (i = 0u; i < state->metadata_count; ++i) {
        byte_copy(output + pos, state->metadata[i].filename,
                  DRN_FWRA_TUF_STATE_NAME_SIZE); pos += DRN_FWRA_TUF_STATE_NAME_SIZE;
        state_put_be64(output + pos, state->metadata[i].version); pos += 8u;
        byte_copy(output + pos, state->metadata[i].descriptor_sha256, 32u); pos += 32u;
    }
    drn_fwra_sha256(output, pos, digest);
    byte_copy(output + pos, digest, sizeof(digest)); pos += sizeof(digest);
    *output_size = pos;
    return DRN_FWRA_TUF_OK;
}

drn_fwra_tuf_status_t drn_fwra_tuf_state_decode(
    const uint8_t *input, size_t input_size, drn_fwra_tuf_state_t *state)
{
    uint8_t digest[32];
    uint32_t count, i, wire_version;
    size_t expected, pos = 0u, wire_name_size, wire_entry_size;
    if (input == NULL || state == NULL) return DRN_FWRA_TUF_E_ARGUMENT;
    if (input_size < TUF_STATE_WIRE_BASE || input[0] != 'D' || input[1] != 'R' ||
        input[2] != 'F' || input[3] != 'S') return DRN_FWRA_TUF_E_SCHEMA;
    pos = 4u;
    wire_version = state_get_be32(input + pos);
    if (wire_version == 1u) {
        wire_name_size = TUF_STATE_V1_NAME_SIZE;
        wire_entry_size = TUF_STATE_V1_ENTRY_WIRE;
    } else if (wire_version == DRN_FWRA_TUF_STATE_FORMAT_VERSION) {
        wire_name_size = DRN_FWRA_TUF_STATE_NAME_SIZE;
        wire_entry_size = TUF_STATE_ENTRY_WIRE;
    } else {
        return DRN_FWRA_TUF_E_UNSUPPORTED;
    }
    pos += 4u + 8u + 8u + 8u + 32u + 32u + 32u + 32u;
    count = state_get_be32(input + pos);
    if (count > DRN_FWRA_TUF_STATE_MAX_METADATA) return DRN_FWRA_TUF_E_LIMIT;
    expected = TUF_STATE_WIRE_BASE + (size_t)count * wire_entry_size;
    if (input_size != expected) return DRN_FWRA_TUF_E_LENGTH;
    drn_fwra_sha256(input, input_size - 32u, digest);
    if (!state_digest_equal(digest, input + input_size - 32u))
        return DRN_FWRA_TUF_E_HASH;

    /* Decode directly into caller-owned storage. Avoids a second ~27 KiB
     * temporary state object on the stack and keeps the core memcpy-free. */
    for (i = 0u; i < sizeof(*state); ++i) ((uint8_t *)state)[i] = 0u;
    pos = 4u;
    state->magic = TUF_STATE_MAGIC;
    state->format_version = DRN_FWRA_TUF_STATE_FORMAT_VERSION;
    pos += 4u;
    state->root_version = state_get_be64(input + pos); pos += 8u;
    state->timestamp_version = state_get_be64(input + pos); pos += 8u;
    state->snapshot_version = state_get_be64(input + pos); pos += 8u;
    byte_copy(state->timestamp_sha256, input + pos, 32u); pos += 32u;
    byte_copy(state->snapshot_sha256, input + pos, 32u); pos += 32u;
    byte_copy(state->timestamp_role_trust_sha256, input + pos, 32u); pos += 32u;
    byte_copy(state->snapshot_role_trust_sha256, input + pos, 32u); pos += 32u;
    state->metadata_count = count;
    pos += 4u;
    for (i = 0u; i < count; ++i) {
        size_t j;
        int nul = 0;
        byte_copy(state->metadata[i].filename, input + pos, wire_name_size);
        for (j = 0u; j < wire_name_size; ++j) {
            if (state->metadata[i].filename[j] == '\0') { nul = 1; break; }
        }
        if (!nul) return DRN_FWRA_TUF_E_SCHEMA;
        for (j += 1u; j < wire_name_size; ++j)
            if (state->metadata[i].filename[j] != '\0') return DRN_FWRA_TUF_E_SCHEMA;
        /* v1 records used 64-byte filenames. The caller receives a v2 state
         * with the remainder zero-filled, allowing an explicit migration on
         * the next authenticated commit. */
        pos += wire_name_size;
        state->metadata[i].version = state_get_be64(input + pos); pos += 8u;
        byte_copy(state->metadata[i].descriptor_sha256, input + pos, 32u); pos += 32u;
    }
    if (!state_valid(state)) return DRN_FWRA_TUF_E_SCHEMA;
    return DRN_FWRA_TUF_OK;
}

/* ---------------- Authenticated two-slot state records (0.10.0) ---------------- */

typedef struct tuf_state_record_view {
    uint64_t generation;
    const uint8_t *payload;
    size_t payload_size;
} tuf_state_record_view_t;

static int state_record_bytes_equal(const uint8_t *a, const uint8_t *b,
                                    size_t size)
{
    size_t i;
    uint8_t difference = 0u;
    for (i = 0u; i < size; ++i) difference |= (uint8_t)(a[i] ^ b[i]);
    return difference == 0u;
}

static drn_fwra_tuf_status_t state_record_inspect(
    const uint8_t *input, size_t input_size,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    tuf_state_record_view_t *view)
{
    uint32_t version, payload_size;
    uint64_t generation;
    size_t authenticated_size, expected_size, tag_size = 0u;
    uint8_t expected_tag[DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE];
    uint8_t difference = 0u;
    size_t i;

    if (input == NULL || view == NULL || mac == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (input_size < DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE +
                     DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE + TUF_STATE_WIRE_BASE)
        return DRN_FWRA_TUF_E_LENGTH;
    if (input[0] != 'D' || input[1] != 'R' || input[2] != 'F' || input[3] != 'A')
        return DRN_FWRA_TUF_E_SCHEMA;
    version = state_get_be32(input + 4u);
    if (version != DRN_FWRA_TUF_STATE_RECORD_VERSION)
        return DRN_FWRA_TUF_E_UNSUPPORTED;
    generation = state_get_be64(input + 8u);
    if (generation == 0u) return DRN_FWRA_TUF_E_VERSION;
    payload_size = state_get_be32(input + 16u);
    if (payload_size < TUF_STATE_WIRE_BASE ||
        payload_size > DRN_FWRA_TUF_STATE_WIRE_MAX)
        return DRN_FWRA_TUF_E_LENGTH;
    expected_size = DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE + (size_t)payload_size +
                    DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE;
    if (expected_size != input_size) return DRN_FWRA_TUF_E_LENGTH;

    authenticated_size = input_size - DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE;
    if (!mac(mac_context, input, authenticated_size, expected_tag,
             sizeof(expected_tag), &tag_size) ||
        tag_size != DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE)
        return DRN_FWRA_TUF_E_AUTH;
    for (i = 0u; i < sizeof(expected_tag); ++i)
        difference |= (uint8_t)(expected_tag[i] ^ input[authenticated_size + i]);
    for (i = 0u; i < sizeof(expected_tag); ++i) expected_tag[i] = 0u;
    if (difference != 0u) return DRN_FWRA_TUF_E_AUTH;

    view->generation = generation;
    view->payload = input + DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE;
    view->payload_size = (size_t)payload_size;
    return DRN_FWRA_TUF_OK;
}

size_t drn_fwra_tuf_state_record_wire_size(const drn_fwra_tuf_state_t *state)
{
    size_t payload_size = drn_fwra_tuf_state_wire_size(state);
    if (payload_size == 0u || payload_size > SIZE_MAX -
        DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE - DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE)
        return 0u;
    return DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE + payload_size +
           DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE;
}

drn_fwra_tuf_status_t drn_fwra_tuf_state_record_encode(
    const drn_fwra_tuf_state_t *state, uint64_t generation,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint8_t *output, size_t output_capacity, size_t *output_size)
{
    size_t needed, payload_size = 0u, authenticated_size, tag_size = 0u;
    uint8_t *tag;
    if (state == NULL || mac == NULL || output == NULL || output_size == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    *output_size = 0u;
    if (generation == 0u) return DRN_FWRA_TUF_E_VERSION;
    needed = drn_fwra_tuf_state_record_wire_size(state);
    if (needed == 0u) return DRN_FWRA_TUF_E_SCHEMA;
    if (output_capacity < needed) return DRN_FWRA_TUF_E_LIMIT;
    output[0] = 'D'; output[1] = 'R'; output[2] = 'F'; output[3] = 'A';
    state_put_be32(output + 4u, DRN_FWRA_TUF_STATE_RECORD_VERSION);
    state_put_be64(output + 8u, generation);
    state_put_be32(output + 16u, (uint32_t)(needed -
        DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE - DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE));
    if (drn_fwra_tuf_state_encode(state,
            output + DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE,
            output_capacity - DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE -
                DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE,
            &payload_size) != DRN_FWRA_TUF_OK)
        return DRN_FWRA_TUF_E_SCHEMA;
    authenticated_size = DRN_FWRA_TUF_STATE_RECORD_HEADER_SIZE + payload_size;
    tag = output + authenticated_size;
    if (!mac(mac_context, output, authenticated_size, tag,
             DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE, &tag_size) ||
        tag_size != DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE)
        return DRN_FWRA_TUF_E_AUTH;
    *output_size = authenticated_size + DRN_FWRA_TUF_STATE_AUTH_TAG_SIZE;
    return DRN_FWRA_TUF_OK;
}

drn_fwra_tuf_status_t drn_fwra_tuf_state_record_decode(
    const uint8_t *input, size_t input_size, uint64_t minimum_generation,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint64_t *generation, drn_fwra_tuf_state_t *state)
{
    tuf_state_record_view_t view;
    drn_fwra_tuf_status_t status;
    if (input == NULL || generation == NULL || state == NULL || mac == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    status = state_record_inspect(input, input_size, mac, mac_context, &view);
    if (status != DRN_FWRA_TUF_OK) return status;
    if (view.generation < minimum_generation) return DRN_FWRA_TUF_E_VERSION;
    status = drn_fwra_tuf_state_decode(view.payload, view.payload_size, state);
    if (status != DRN_FWRA_TUF_OK) return status;
    *generation = view.generation;
    return DRN_FWRA_TUF_OK;
}

drn_fwra_tuf_status_t drn_fwra_tuf_state_record_select(
    const uint8_t *slot_a, size_t slot_a_size,
    const uint8_t *slot_b, size_t slot_b_size,
    uint64_t minimum_generation,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint64_t *generation, uint32_t *selected_slot,
    drn_fwra_tuf_state_t *state)
{
    tuf_state_record_view_t a_view, b_view;
    drn_fwra_tuf_status_t a_status = DRN_FWRA_TUF_E_NOT_FOUND;
    drn_fwra_tuf_status_t b_status = DRN_FWRA_TUF_E_NOT_FOUND;
    const uint8_t *selected;
    size_t selected_size;
    uint64_t selected_generation;
    uint32_t selected_index;
    if (generation == NULL || selected_slot == NULL || state == NULL || mac == NULL ||
        (slot_a == NULL && slot_a_size != 0u) || (slot_b == NULL && slot_b_size != 0u))
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (slot_a_size != 0u)
        a_status = state_record_inspect(slot_a, slot_a_size, mac, mac_context, &a_view);
    if (slot_b_size != 0u)
        b_status = state_record_inspect(slot_b, slot_b_size, mac, mac_context, &b_view);
    if (a_status != DRN_FWRA_TUF_OK && b_status != DRN_FWRA_TUF_OK) {
        if (a_status == DRN_FWRA_TUF_E_AUTH || b_status == DRN_FWRA_TUF_E_AUTH)
            return DRN_FWRA_TUF_E_AUTH;
        if (a_status == DRN_FWRA_TUF_E_UNSUPPORTED || b_status == DRN_FWRA_TUF_E_UNSUPPORTED)
            return DRN_FWRA_TUF_E_UNSUPPORTED;
        return slot_a_size == 0u && slot_b_size == 0u ?
            DRN_FWRA_TUF_E_NOT_FOUND : DRN_FWRA_TUF_E_SCHEMA;
    }
    if (a_status == DRN_FWRA_TUF_OK && b_status == DRN_FWRA_TUF_OK) {
        if (a_view.generation == b_view.generation) {
            if (slot_a_size != slot_b_size ||
                !state_record_bytes_equal(slot_a, slot_b, slot_a_size))
                return DRN_FWRA_TUF_E_CONFLICT;
            selected = slot_a; selected_size = slot_a_size;
            selected_generation = a_view.generation; selected_index = 0u;
        } else if (a_view.generation > b_view.generation) {
            selected = slot_a; selected_size = slot_a_size;
            selected_generation = a_view.generation; selected_index = 0u;
        } else {
            selected = slot_b; selected_size = slot_b_size;
            selected_generation = b_view.generation; selected_index = 1u;
        }
    } else if (a_status == DRN_FWRA_TUF_OK) {
        selected = slot_a; selected_size = slot_a_size;
        selected_generation = a_view.generation; selected_index = 0u;
    } else {
        selected = slot_b; selected_size = slot_b_size;
        selected_generation = b_view.generation; selected_index = 1u;
    }
    if (selected_generation < minimum_generation) return DRN_FWRA_TUF_E_VERSION;
    {
        drn_fwra_tuf_status_t status = drn_fwra_tuf_state_record_decode(
            selected, selected_size, minimum_generation, mac, mac_context,
            generation, state);
        if (status != DRN_FWRA_TUF_OK) return status;
    }
    *selected_slot = selected_index;
    return DRN_FWRA_TUF_OK;
}

/* ---------------- Durable two-slot journal transactions (0.10.0) ---------------- */

static int journal_store_valid(const drn_fwra_tuf_journal_store_t *store)
{
    return store != NULL && store->read_slot != NULL &&
           store->write_slot != NULL && store->flush_slot != NULL &&
           store->read_generation_floor != NULL &&
           store->advance_generation_floor != NULL;
}

static drn_fwra_tuf_status_t journal_read_one(
    const drn_fwra_tuf_journal_store_t *store, uint32_t slot,
    uint8_t *buffer, size_t capacity, size_t *size)
{
    int rc;
    *size = 0u;
    rc = store->read_slot(store->context, slot, buffer, capacity, size);
    if (rc < 0) return DRN_FWRA_TUF_E_STORAGE;
    if (rc == 0) {
        *size = 0u;
        return DRN_FWRA_TUF_OK;
    }
    if (rc != 1) return DRN_FWRA_TUF_E_STORAGE;
    if (*size == 0u || *size > capacity) return DRN_FWRA_TUF_E_LENGTH;
    return DRN_FWRA_TUF_OK;
}

static drn_fwra_tuf_status_t journal_find_active_slot(
    const uint8_t *slot_a, size_t slot_a_size,
    const uint8_t *slot_b, size_t slot_b_size,
    uint64_t floor, drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint32_t *active_slot)
{
    tuf_state_record_view_t a_view, b_view;
    drn_fwra_tuf_status_t a_status = DRN_FWRA_TUF_E_NOT_FOUND;
    drn_fwra_tuf_status_t b_status = DRN_FWRA_TUF_E_NOT_FOUND;
    int a_current = 0, b_current = 0;
    if (floor == 0u) return DRN_FWRA_TUF_E_NOT_FOUND;
    if (slot_a_size != 0u) {
        a_status = state_record_inspect(slot_a, slot_a_size, mac, mac_context, &a_view);
        a_current = a_status == DRN_FWRA_TUF_OK && a_view.generation == floor;
    }
    if (slot_b_size != 0u) {
        b_status = state_record_inspect(slot_b, slot_b_size, mac, mac_context, &b_view);
        b_current = b_status == DRN_FWRA_TUF_OK && b_view.generation == floor;
    }
    if (a_current && b_current) {
        if (slot_a_size != slot_b_size ||
            !state_record_bytes_equal(slot_a, slot_b, slot_a_size))
            return DRN_FWRA_TUF_E_CONFLICT;
        *active_slot = 0u;
        return DRN_FWRA_TUF_OK;
    }
    if (a_current) { *active_slot = 0u; return DRN_FWRA_TUF_OK; }
    if (b_current) { *active_slot = 1u; return DRN_FWRA_TUF_OK; }
    if (a_status == DRN_FWRA_TUF_E_AUTH || b_status == DRN_FWRA_TUF_E_AUTH)
        return DRN_FWRA_TUF_E_AUTH;
    if (a_status == DRN_FWRA_TUF_E_UNSUPPORTED ||
        b_status == DRN_FWRA_TUF_E_UNSUPPORTED)
        return DRN_FWRA_TUF_E_UNSUPPORTED;
    /* A newer authenticated slot is an interrupted, uncommitted write. Older
     * slots are stale. Neither may replace the record named by the floor. */
    return DRN_FWRA_TUF_E_VERSION;
}

drn_fwra_tuf_status_t drn_fwra_tuf_state_journal_recover(
    const drn_fwra_tuf_journal_store_t *store,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint8_t *slot_a_buffer, uint8_t *slot_b_buffer, size_t buffer_capacity,
    uint64_t *generation, uint32_t *selected_slot,
    drn_fwra_tuf_state_t *state)
{
    uint64_t floor;
    size_t size_a = 0u, size_b = 0u;
    uint32_t active;
    drn_fwra_tuf_status_t status;
    const uint8_t *selected;
    size_t selected_size;
    if (!journal_store_valid(store) || mac == NULL || slot_a_buffer == NULL ||
        slot_b_buffer == NULL || slot_a_buffer == slot_b_buffer ||
        buffer_capacity < DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX ||
        generation == NULL || selected_slot == NULL || state == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (store->read_generation_floor(store->context, &floor) != 1)
        return DRN_FWRA_TUF_E_STORAGE;
    if (floor == 0u) return DRN_FWRA_TUF_E_NOT_FOUND;
    status = journal_read_one(store, 0u, slot_a_buffer, buffer_capacity, &size_a);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = journal_read_one(store, 1u, slot_b_buffer, buffer_capacity, &size_b);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = journal_find_active_slot(slot_a_buffer, size_a,
        slot_b_buffer, size_b, floor, mac, mac_context, &active);
    if (status != DRN_FWRA_TUF_OK) return status;
    selected = active == 0u ? slot_a_buffer : slot_b_buffer;
    selected_size = active == 0u ? size_a : size_b;
    status = drn_fwra_tuf_state_record_decode(selected, selected_size, floor,
        mac, mac_context, generation, state);
    if (status != DRN_FWRA_TUF_OK) return status;
    if (*generation != floor) return DRN_FWRA_TUF_E_VERSION;
    *selected_slot = active;
    return DRN_FWRA_TUF_OK;
}

drn_fwra_tuf_status_t drn_fwra_tuf_state_journal_commit(
    const drn_fwra_tuf_state_t *candidate_state,
    const drn_fwra_tuf_journal_store_t *store,
    drn_fwra_tuf_state_mac_fn mac, void *mac_context,
    uint8_t *slot_a_buffer, uint8_t *slot_b_buffer, uint8_t *readback_buffer,
    size_t buffer_capacity, uint64_t *committed_generation,
    uint32_t *committed_slot)
{
    uint64_t floor, next_generation;
    size_t size_a = 0u, size_b = 0u, record_size = 0u, readback_size = 0u;
    uint32_t active = UINT32_MAX, inactive;
    uint8_t *write_buffer;
    drn_fwra_tuf_status_t status;
    tuf_state_record_view_t view;
    int rc;
    if (candidate_state == NULL || !journal_store_valid(store) || mac == NULL ||
        slot_a_buffer == NULL || slot_b_buffer == NULL || readback_buffer == NULL ||
        slot_a_buffer == slot_b_buffer || slot_a_buffer == readback_buffer ||
        slot_b_buffer == readback_buffer ||
        buffer_capacity < DRN_FWRA_TUF_STATE_RECORD_WIRE_MAX ||
        committed_generation == NULL || committed_slot == NULL)
        return DRN_FWRA_TUF_E_ARGUMENT;
    if (drn_fwra_tuf_state_record_wire_size(candidate_state) == 0u)
        return DRN_FWRA_TUF_E_SCHEMA;
    if (store->read_generation_floor(store->context, &floor) != 1)
        return DRN_FWRA_TUF_E_STORAGE;
    if (floor == UINT64_MAX) return DRN_FWRA_TUF_E_VERSION;

    status = journal_read_one(store, 0u, slot_a_buffer, buffer_capacity, &size_a);
    if (status != DRN_FWRA_TUF_OK) return status;
    status = journal_read_one(store, 1u, slot_b_buffer, buffer_capacity, &size_b);
    if (status != DRN_FWRA_TUF_OK) return status;

    if (floor == 0u) {
        /* No record is trusted before the protected floor is initialized.
         * Always stage enrollment in slot 0, replacing any orphaned/torn
         * first-boot write left by a power loss before the initial floor CAS. */
        inactive = 0u;
    } else {
        status = journal_find_active_slot(slot_a_buffer, size_a,
            slot_b_buffer, size_b, floor, mac, mac_context, &active);
        if (status != DRN_FWRA_TUF_OK) return status;
        inactive = active ^ 1u;
    }
    next_generation = floor + 1u;
    write_buffer = inactive == 0u ? slot_a_buffer : slot_b_buffer;
    status = drn_fwra_tuf_state_record_encode(candidate_state, next_generation,
        mac, mac_context, write_buffer, buffer_capacity, &record_size);
    if (status != DRN_FWRA_TUF_OK) return status;

    if (store->write_slot(store->context, inactive, write_buffer, record_size) != 1)
        return DRN_FWRA_TUF_E_STORAGE;
    if (store->flush_slot(store->context, inactive) != 1)
        return DRN_FWRA_TUF_E_STORAGE;
    status = journal_read_one(store, inactive, readback_buffer,
                              buffer_capacity, &readback_size);
    if (status != DRN_FWRA_TUF_OK) return status;
    if (readback_size != record_size ||
        !state_record_bytes_equal(write_buffer, readback_buffer, record_size))
        return DRN_FWRA_TUF_E_STORAGE;
    status = state_record_inspect(readback_buffer, readback_size,
                                  mac, mac_context, &view);
    if (status != DRN_FWRA_TUF_OK) return status;
    if (view.generation != next_generation) return DRN_FWRA_TUF_E_VERSION;

    /* This durable compare-and-set is the commit point. The recovery API only
     * accepts slots whose generation equals the independently stored floor. */
    rc = store->advance_generation_floor(store->context, floor, next_generation);
    if (rc == 0) return DRN_FWRA_TUF_E_CONFLICT;
    if (rc != 1) return DRN_FWRA_TUF_E_STORAGE;
    *committed_generation = next_generation;
    *committed_slot = inactive;
    return DRN_FWRA_TUF_OK;
}

