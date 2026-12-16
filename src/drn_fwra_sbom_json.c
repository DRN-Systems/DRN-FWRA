#include "drn_fwra_sbom_json.h"

#define J_NONE UINT32_MAX
#define J_STRING 1u
#define J_OBJECT 2u
#define J_ARRAY 3u
#define J_NUMBER 4u
#define J_BOOL 5u
#define J_NULL 6u
#define J_DEPTH_MAX 32u
#define J_OBJECT_KEYS_MAX 128u

typedef struct json_parser {
    const uint8_t *data;
    size_t size;
    size_t pos;
    drn_fwra_sbom_json_workspace_t *ws;
    drn_fwra_sbom_json_status_t error;
} json_parser_t;

typedef struct json_span { uint32_t start, end; } json_span_t;

static int is_ws(uint8_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static void ws_skip(json_parser_t *p) { while (p->pos < p->size && is_ws(p->data[p->pos])) ++p->pos; }
static int hex_digit(uint8_t c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}
static int append_utf8(char *out, size_t cap, size_t *used, uint32_t cp)
{
    size_t need = cp < 0x80u ? 1u : (cp < 0x800u ? 2u : 3u);
    if (*used > cap || need > cap - *used) return 0;
    if (need == 1u) out[(*used)++] = (char)cp;
    else if (need == 2u) {
        out[(*used)++] = (char)(0xc0u | (cp >> 6));
        out[(*used)++] = (char)(0x80u | (cp & 0x3fu));
    } else {
        out[(*used)++] = (char)(0xe0u | (cp >> 12));
        out[(*used)++] = (char)(0x80u | ((cp >> 6) & 0x3fu));
        out[(*used)++] = (char)(0x80u | (cp & 0x3fu));
    }
    return 1;
}
static int parse_string_raw(json_parser_t *p, uint32_t *start, uint32_t *end)
{
    size_t s;
    if (p->pos >= p->size || p->data[p->pos] != '"') return 0;
    ++p->pos; s = p->pos;
    while (p->pos < p->size) {
        uint8_t c = p->data[p->pos++];
        if (c == '"') {
            if (s > UINT32_MAX || p->pos - 1u > UINT32_MAX) return 0;
            *start = (uint32_t)s; *end = (uint32_t)(p->pos - 1u); return 1;
        }
        if (c < 0x20u) return 0;
        if (c == '\\') {
            uint8_t e;
            size_t i;
            if (p->pos >= p->size) return 0;
            e = p->data[p->pos++];
            if (e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') continue;
            if (e != 'u' || p->size - p->pos < 4u) return 0;
            for (i = 0u; i < 4u; ++i) if (hex_digit(p->data[p->pos + i]) < 0) return 0;
            p->pos += 4u;
        }
    }
    return 0;
}
static uint32_t add_node(json_parser_t *p, uint8_t type, uint32_t start)
{
    uint32_t idx;
    drn_fwra_sbom_json_node_t *n;
    if (p->ws->node_count >= DRN_FWRA_SBOM_JSON_MAX_TOKENS) {
        p->error = DRN_FWRA_SBOM_JSON_E_RESOURCE; return J_NONE;
    }
    idx = (uint32_t)p->ws->node_count++;
    n = &p->ws->nodes[idx];
    n->start = start; n->end = start; n->first_child = J_NONE;
    n->next_sibling = J_NONE; n->child_count = 0u; n->type = type; n->reserved = 0u;
    return idx;
}
static int append_child(json_parser_t *p, uint32_t parent, uint32_t child)
{
    drn_fwra_sbom_json_node_t *pn = &p->ws->nodes[parent];
    uint32_t cur;
    if (pn->child_count == UINT16_MAX) return 0;
    if (pn->first_child == J_NONE) pn->first_child = child;
    else {
        cur = pn->first_child;
        while (p->ws->nodes[cur].next_sibling != J_NONE) cur = p->ws->nodes[cur].next_sibling;
        p->ws->nodes[cur].next_sibling = child;
    }
    ++pn->child_count;
    return 1;
}
static int parse_value(json_parser_t *p, uint32_t *out, unsigned depth);
static int parse_object(json_parser_t *p, uint32_t *out, unsigned depth)
{
    uint32_t obj;
    json_span_t prior[J_OBJECT_KEYS_MAX];
    size_t prior_count = 0u;
    ++p->pos; obj = add_node(p, J_OBJECT, (uint32_t)(p->pos - 1u)); if (obj == J_NONE) return 0;
    ws_skip(p);
    if (p->pos < p->size && p->data[p->pos] == '}') { ++p->pos; p->ws->nodes[obj].end=(uint32_t)p->pos; *out=obj; return 1; }
    for (;;) {
        uint32_t ks, ke, key_node, value_node;
        size_t i;
        ws_skip(p);
        if (!parse_string_raw(p, &ks, &ke)) return 0;
        /* Reject escaped object keys: it prevents duplicate-key aliasing and
         * keeps schema member comparison byte-exact. */
        for (i = ks; i < ke; ++i) if (p->data[i] == '\\') return 0;
        for (i = 0u; i < prior_count; ++i) {
            size_t old_len = (size_t)prior[i].end - prior[i].start;
            size_t new_len = (size_t)ke - ks;
            if (old_len == new_len && old_len != 0u &&
                p->data[prior[i].start] == p->data[ks]) {
                size_t k; int same = 1;
                for (k = 0u; k < old_len; ++k)
                    if (p->data[prior[i].start + k] != p->data[ks + k]) { same = 0; break; }
                if (same) return 0;
            }
        }
        if (prior_count >= J_OBJECT_KEYS_MAX) { p->error=DRN_FWRA_SBOM_JSON_E_RESOURCE; return 0; }
        prior[prior_count].start=ks; prior[prior_count].end=ke; ++prior_count;
        key_node = add_node(p, J_STRING, ks); if (key_node == J_NONE) return 0;
        p->ws->nodes[key_node].end=ke;
        if (!append_child(p, obj, key_node)) return 0;
        ws_skip(p);
        if (p->pos >= p->size || p->data[p->pos++] != ':') return 0;
        ws_skip(p);
        if (!parse_value(p, &value_node, depth + 1u) || !append_child(p, obj, value_node)) return 0;
        ws_skip(p);
        if (p->pos >= p->size) return 0;
        if (p->data[p->pos] == '}') { ++p->pos; break; }
        if (p->data[p->pos++] != ',') return 0;
    }
    p->ws->nodes[obj].end=(uint32_t)p->pos; *out=obj; return 1;
}
static int parse_array(json_parser_t *p, uint32_t *out, unsigned depth)
{
    uint32_t arr;
    ++p->pos; arr = add_node(p, J_ARRAY, (uint32_t)(p->pos - 1u)); if (arr == J_NONE) return 0;
    ws_skip(p);
    if (p->pos < p->size && p->data[p->pos] == ']') { ++p->pos; p->ws->nodes[arr].end=(uint32_t)p->pos; *out=arr; return 1; }
    for (;;) {
        uint32_t value;
        ws_skip(p);
        if (!parse_value(p, &value, depth + 1u) || !append_child(p, arr, value)) return 0;
        ws_skip(p);
        if (p->pos >= p->size) return 0;
        if (p->data[p->pos] == ']') { ++p->pos; break; }
        if (p->data[p->pos++] != ',') return 0;
    }
    p->ws->nodes[arr].end=(uint32_t)p->pos; *out=arr; return 1;
}
static int parse_value(json_parser_t *p, uint32_t *out, unsigned depth)
{
    uint32_t idx, start;
    uint8_t c;
    if (depth > J_DEPTH_MAX) { p->error=DRN_FWRA_SBOM_JSON_E_RESOURCE; return 0; }
    ws_skip(p); if (p->pos >= p->size) return 0;
    c = p->data[p->pos]; start=(uint32_t)p->pos;
    if (c == '{') return parse_object(p, out, depth);
    if (c == '[') return parse_array(p, out, depth);
    if (c == '"') {
        uint32_t s,e;
        if (!parse_string_raw(p,&s,&e)) return 0;
        idx=add_node(p,J_STRING,s); if(idx==J_NONE)return 0;
        p->ws->nodes[idx].end=e; *out=idx; return 1;
    }
    if (c == 't' && p->size-p->pos >= 4u && p->data[p->pos+1u]=='r' && p->data[p->pos+2u]=='u' && p->data[p->pos+3u]=='e') {
        p->pos+=4u; idx=add_node(p,J_BOOL,start);
    } else if (c == 'f' && p->size-p->pos >= 5u && p->data[p->pos+1u]=='a' && p->data[p->pos+2u]=='l' && p->data[p->pos+3u]=='s' && p->data[p->pos+4u]=='e') {
        p->pos+=5u; idx=add_node(p,J_BOOL,start);
    } else if (c == 'n' && p->size-p->pos >= 4u && p->data[p->pos+1u]=='u' && p->data[p->pos+2u]=='l' && p->data[p->pos+3u]=='l') {
        p->pos+=4u; idx=add_node(p,J_NULL,start);
    } else {
        size_t digits=0u;
        if (c=='-') ++p->pos;
        if (p->pos>=p->size) return 0;
        if (p->data[p->pos]=='0') { ++p->pos; ++digits; }
        else if (p->data[p->pos]>='1' && p->data[p->pos]<='9') {
            while (p->pos<p->size && p->data[p->pos]>='0' && p->data[p->pos]<='9') {++p->pos;++digits;}
        } else return 0;
        if (p->pos<p->size && p->data[p->pos]=='.') {
            ++p->pos; if(p->pos>=p->size || p->data[p->pos]<'0'||p->data[p->pos]>'9')return 0;
            while(p->pos<p->size && p->data[p->pos]>='0'&&p->data[p->pos]<='9')++p->pos;
        }
        if (p->pos<p->size && (p->data[p->pos]=='e'||p->data[p->pos]=='E')) {
            ++p->pos; if(p->pos<p->size && (p->data[p->pos]=='+'||p->data[p->pos]=='-'))++p->pos;
            if(p->pos>=p->size || p->data[p->pos]<'0'||p->data[p->pos]>'9')return 0;
            while(p->pos<p->size && p->data[p->pos]>='0'&&p->data[p->pos]<='9')++p->pos;
        }
        if (digits==0u) return 0;
        idx=add_node(p,J_NUMBER,start);
    }
    if (idx==J_NONE) return 0;
    p->ws->nodes[idx].end=(uint32_t)p->pos;
    *out=idx;
    return 1;
}
static int span_equal(const json_parser_t *p, uint32_t start, uint32_t end,
                      const char *s, size_t len);
static int text_equal(const char *a, const char *b)
{
    size_t i=0u; if(a==b)return 1; if(a==NULL||b==NULL)return 0;
    while(a[i]&&b[i]&&a[i]==b[i]) ++i;
    return a[i]=='\0'&&b[i]=='\0';
}
static drn_fwra_sbom_json_status_t schema_error(const json_parser_t *p)
{
    return p->error!=DRN_FWRA_SBOM_JSON_OK ? p->error : DRN_FWRA_SBOM_JSON_E_SCHEMA;
}
static int node_string_eq(const json_parser_t *p, uint32_t idx, const char *s)
{
    const drn_fwra_sbom_json_node_t *n=&p->ws->nodes[idx]; size_t len=0u;
    while(s[len]!='\0')++len;
    return n->type==J_STRING && (size_t)(n->end-n->start)==len &&
        (len==0u || span_equal(p, n->start, n->end, s, len));
}
static int span_equal(const json_parser_t *p, uint32_t start, uint32_t end,
                      const char *s, size_t len)
{
    size_t i;
    if ((size_t)(end - start) != len) return 0;
    for (i = 0u; i < len; ++i) if (p->data[start + (uint32_t)i] != (uint8_t)s[i]) return 0;
    return 1;
}
static uint32_t object_get(const json_parser_t *p, uint32_t object, const char *key)
{
    uint32_t k;
    if (object == J_NONE || p->ws->nodes[object].type != J_OBJECT) return J_NONE;
    k=p->ws->nodes[object].first_child;
    while(k!=J_NONE) {
        uint32_t v=p->ws->nodes[k].next_sibling;
        if(v==J_NONE) return J_NONE;
        if(node_string_eq(p,k,key)) return v;
        k=p->ws->nodes[v].next_sibling;
    }
    return J_NONE;
}
static uint32_t array_first(const json_parser_t *p, uint32_t array)
{ return array!=J_NONE && p->ws->nodes[array].type==J_ARRAY ? p->ws->nodes[array].first_child : J_NONE; }
static uint32_t node_next(const json_parser_t *p,uint32_t node)
{ return node==J_NONE?J_NONE:p->ws->nodes[node].next_sibling; }
static int pool_alloc(json_parser_t *p, size_t n, char **out)
{
    if(n>DRN_FWRA_SBOM_JSON_STRING_POOL-p->ws->pool_used)return 0;
    *out=p->ws->string_pool+p->ws->pool_used; p->ws->pool_used+=n; return 1;
}
static int node_copy_string(json_parser_t *p,uint32_t idx,const char **out)
{
    const drn_fwra_sbom_json_node_t *n;
    size_t i,used=0u,raw_len; char *dst;
    if(idx==J_NONE || p->ws->nodes[idx].type!=J_STRING)return 0;
    n=&p->ws->nodes[idx]; raw_len=(size_t)(n->end-n->start);
    if(!pool_alloc(p,raw_len+1u,&dst)) {p->error=DRN_FWRA_SBOM_JSON_E_RESOURCE;return 0;}
    i=n->start;
    while(i<n->end) {
        uint8_t c=p->data[i++];
        if(c!='\\') {dst[used++]=(char)c; continue;}
        if(i>=n->end)return 0;
        c=p->data[i++];
        if(c=='"'||c=='\\'||c=='/')dst[used++]=(char)c;
        else if(c=='b')dst[used++]='\b'; else if(c=='f')dst[used++]='\f';
        else if(c=='n')dst[used++]='\n'; else if(c=='r')dst[used++]='\r'; else if(c=='t')dst[used++]='\t';
        else if(c=='u') {
            uint32_t cp=0u; size_t j;
            if((size_t)n->end-i<4u)return 0;
            for(j=0u;j<4u;++j){int h=hex_digit(p->data[i+j]);if(h<0)return 0;cp=(cp<<4)|(uint32_t)h;}
            i+=4u;
            if(cp==0u)return 0; /* embedded NUL cannot be represented by the C-string model */
            if(cp>=0xd800u&&cp<=0xdfffu)return 0; /* surrogate pairs are deliberately unsupported */
            if(!append_utf8(dst,raw_len,&used,cp))return 0;
        } else return 0;
    }
    dst[used]='\0'; *out=dst; return 1;
}
static uint64_t version_number(const char *s)
{
    uint64_t parts[3]={0u,0u,0u}; size_t part=0u,i=0u;
    if(s==NULL||s[0]=='\0')return 0u;
    if(s[0]<'0'||s[0]>'9')return 0u;
    /* Plain decimal versions retain their full uint64 range. */
    while(s[i]!='\0'&&s[i]!='.') {
        if(s[i]<'0'||s[i]>'9')return 0u;
        if(parts[0]>(UINT64_MAX-(uint64_t)(s[i]-'0'))/10u)return 0u;
        parts[0]=parts[0]*10u+(uint64_t)(s[i]-'0');++i;
    }
    if(s[i]=='\0')return parts[0];
    parts[0]=0u;i=0u;
    while(s[i]!='\0') {
        if(s[i]=='.') { if(part>=2u || (i>0u&&s[i-1u]=='.'))return 0u; ++part; ++i; continue; }
        if(s[i]<'0'||s[i]>'9')return 0u;
        if(parts[part]>(999u-(uint64_t)(s[i]-'0'))/10u)return 0u;
        parts[part]=parts[part]*10u+(uint64_t)(s[i]-'0'); ++i;
    }
    if(part!=2u||s[i-1u]=='.')return 0u;
    return parts[0]*1000000u+parts[1]*1000u+parts[2];
}
static int copy_member(json_parser_t *p,uint32_t obj,const char *key,const char **out,int required)
{
    uint32_t n=object_get(p,obj,key);
    if(n==J_NONE)return required?0:1;
    if(!node_copy_string(p,n,out)) {
        if(p->error==DRN_FWRA_SBOM_JSON_OK)p->error=DRN_FWRA_SBOM_JSON_E_SCHEMA;
        return 0;
    }
    return 1;
}
static int hex_to_hash(const char *hex,uint8_t out[32])
{
    size_t i,len=0u;
    if(hex==NULL)return 0;
    while(hex[len]!='\0')++len;
    if(len!=64u)return 0;
    for(i=0u;i<32u;++i){int a=hex_digit((uint8_t)hex[i*2u]);int b=hex_digit((uint8_t)hex[i*2u+1u]);if(a<0||b<0)return 0;out[i]=(uint8_t)(((unsigned)a<<4)|(unsigned)b);}
    return 1;
}
static int algorithm_is_sha256(const char *s)
{
    size_t i=0u; static const char a[]="SHA-256"; static const char b[]="SHA256";
    if(s==NULL)return 0;
    while(s[i] && a[i] && ((s[i]>='a'&&s[i]<='z')?(char)(s[i]-32):s[i])==a[i])++i;
    if(a[i]=='\0'&&s[i]=='\0')return 1;
    i=0u;while(s[i]&&b[i]&&((s[i]>='a'&&s[i]<='z')?(char)(s[i]-32):s[i])==b[i])++i;
    return b[i]=='\0'&&s[i]=='\0';
}
static uint32_t find_hash_array(json_parser_t *p,uint32_t array,const char *algorithm_key,const char *value_key,
                                drn_fwra_sbom_component_t *comp,uint8_t hash[32])
{
    uint32_t item=array_first(p,array),found=J_NONE;
    int sha256_seen=0;
    while(item!=J_NONE) {
        const char *alg=NULL,*val=NULL;
        if(p->ws->nodes[item].type!=J_OBJECT) {
            p->error=DRN_FWRA_SBOM_JSON_E_SCHEMA;return J_NONE;
        }
        if(!copy_member(p,item,algorithm_key,&alg,1) ||
           !copy_member(p,item,value_key,&val,1)) {
            if(p->error==DRN_FWRA_SBOM_JSON_OK)p->error=DRN_FWRA_SBOM_JSON_E_SCHEMA;
            return J_NONE;
        }
        if(comp->hash_algorithm==NULL) comp->hash_algorithm=alg;
        if(algorithm_is_sha256(alg)) {
            if(sha256_seen!=0) {p->error=DRN_FWRA_SBOM_JSON_E_SCHEMA;return J_NONE;}
            sha256_seen=1;
            if(!hex_to_hash(val,hash)){p->error=DRN_FWRA_SBOM_JSON_E_SCHEMA;return J_NONE;}
            comp->hash_algorithm="SHA-256";comp->hash=hash;comp->hash_size=32u;found=item;
        }
        item=node_next(p,item);
    }
    return found;
}
static size_t find_external(const drn_fwra_sbom_json_workspace_t *ws,const char *ref)
{
    size_t i;
    for(i=0u;i<ws->model.component_count;++i) {
        const char *s=ws->external_refs[i]; size_t a=0u,b=0u;
        if(s==NULL||ref==NULL)continue;
        while(s[a]&&ref[a]&&s[a]==ref[a])++a;
        while(s[b])++b;
        if(s[a]=='\0'&&ref[a]=='\0')return i;
        (void)b;
    }
    return SIZE_MAX;
}
static int add_dependency(json_parser_t *p,size_t source,const char *target_ref)
{
    drn_fwra_sbom_component_t *c=&p->ws->components[source]; size_t target;
    const char *target_id=target_ref;
    if(c->dependency_count>=DRN_FWRA_SBOM_MAX_DEPENDENCIES){p->error=DRN_FWRA_SBOM_JSON_E_RESOURCE;return 0;}
    target=find_external(p->ws,target_ref);
    if(target!=SIZE_MAX)target_id=p->ws->components[target].component_id;
    else {
        char *copy; size_t n=0u; while(target_ref[n])++n;
        if(!pool_alloc(p,n+1u,&copy)){p->error=DRN_FWRA_SBOM_JSON_E_RESOURCE;return 0;}
        {size_t i;for(i=0u;i<n;++i)copy[i]=target_ref[i];copy[n]='\0';} target_id=copy;
    }
    p->ws->dependencies[source][c->dependency_count++]=target_id;
    c->dependencies=p->ws->dependencies[source]; return 1;
}
static drn_fwra_sbom_json_status_t parse_cyclonedx(json_parser_t *p,uint32_t root)
{
    uint32_t comps=object_get(p,root,"components"),item; size_t index=0u;
    const char *spec=NULL,*serial=NULL;
    if(!copy_member(p,root,"specVersion",&spec,1))return schema_error(p);
    if(!(spec[0]=='1'&&spec[1]=='.'&&(spec[2]=='4'||spec[2]=='5'||spec[2]=='6')&&spec[3]=='\0'))return DRN_FWRA_SBOM_JSON_E_UNSUPPORTED;
    if(!copy_member(p,root,"serialNumber",&serial,0))return schema_error(p);
    p->ws->model.document_id=serial;
    if(comps==J_NONE||p->ws->nodes[comps].type!=J_ARRAY)return schema_error(p);
    item=array_first(p,comps);
    while(item!=J_NONE) {
        drn_fwra_sbom_component_t *c; const char *bom=NULL,*purl=NULL,*name=NULL,*version=NULL,*ctype=NULL;
        uint32_t hashes;
        if(index>=DRN_FWRA_MAX_ARTIFACTS)return DRN_FWRA_SBOM_JSON_E_RESOURCE;
        if(p->ws->nodes[item].type!=J_OBJECT)return schema_error(p);
        c=&p->ws->components[index];
        if(!copy_member(p,item,"type",&ctype,1)||!copy_member(p,item,"bom-ref",&bom,0)||!copy_member(p,item,"purl",&purl,0)||
           !copy_member(p,item,"name",&name,1)||!copy_member(p,item,"version",&version,0))return schema_error(p);
        if(ctype[0]=='\0'||name[0]=='\0'||(bom!=NULL&&bom[0]=='\0')||(purl!=NULL&&purl[0]=='\0'))return schema_error(p);
        if(object_get(p,item,"components")!=J_NONE) return DRN_FWRA_SBOM_JSON_E_UNSUPPORTED;
        c->component_id=bom!=NULL?bom:(purl!=NULL?purl:name);
        if(c->component_id==NULL||c->component_id[0]=='\0')return schema_error(p);
        p->ws->external_refs[index]=bom!=NULL?bom:c->component_id;
        {size_t prior;for(prior=0u;prior<index;++prior)if(text_equal(p->ws->external_refs[prior],p->ws->external_refs[index]))return schema_error(p);}
        c->purl=purl;c->version_text=version;c->version=version_number(version);
        hashes=object_get(p,item,"hashes");
        if(hashes!=J_NONE) {
            uint32_t found;
            if(p->ws->nodes[hashes].type!=J_ARRAY)return schema_error(p);
            found=find_hash_array(p,hashes,"alg","content",c,p->ws->hashes[index]);
            if(found==J_NONE && p->error!=DRN_FWRA_SBOM_JSON_OK)return p->error;
        }
        ++index; item=node_next(p,item);
    }
    p->ws->model.source_format=DRN_FWRA_SBOM_FORMAT_CYCLONEDX;
    p->ws->model.components=p->ws->components;p->ws->model.component_count=index;
    {
        uint32_t deps=object_get(p,root,"dependencies");
        if(deps!=J_NONE&&p->ws->nodes[deps].type!=J_ARRAY)return schema_error(p);
        item=array_first(p,deps);
        while(item!=J_NONE) {
            const char *ref=NULL; uint32_t targets,t;
            size_t source;
            if(p->ws->nodes[item].type!=J_OBJECT||!copy_member(p,item,"ref",&ref,1))return schema_error(p);
            source=find_external(p->ws,ref); targets=object_get(p,item,"dependsOn");
            if(source==SIZE_MAX)return schema_error(p);
            if(targets!=J_NONE&&p->ws->nodes[targets].type!=J_ARRAY)return schema_error(p);
            t=array_first(p,targets);
            while(t!=J_NONE){const char *target=NULL;if(!node_copy_string(p,t,&target)||!add_dependency(p,source,target))return p->error==DRN_FWRA_SBOM_JSON_OK?DRN_FWRA_SBOM_JSON_E_SCHEMA:p->error;t=node_next(p,t);}
            item=node_next(p,item);
        }
    }
    return DRN_FWRA_SBOM_JSON_OK;
}
static drn_fwra_sbom_json_status_t parse_spdx(json_parser_t *p,uint32_t root)
{
    uint32_t packages=object_get(p,root,"packages"),item; size_t index=0u;
    const char *spdxver=NULL,*docid=NULL;
    if(!copy_member(p,root,"spdxVersion",&spdxver,1)||!copy_member(p,root,"SPDXID",&docid,0))return schema_error(p);
    if(!(spdxver[0]=='S'&&spdxver[1]=='P'&&spdxver[2]=='D'&&spdxver[3]=='X'&&spdxver[4]=='-'&&spdxver[5]=='2'&&spdxver[6]=='.'&&spdxver[7]=='3'&&spdxver[8]=='\0'))return DRN_FWRA_SBOM_JSON_E_UNSUPPORTED;
    p->ws->model.document_id=docid;
    if(packages==J_NONE||p->ws->nodes[packages].type!=J_ARRAY)return schema_error(p);
    {uint32_t files=object_get(p,root,"files");
        if(files!=J_NONE) {
            if(p->ws->nodes[files].type!=J_ARRAY)return schema_error(p);
            if(p->ws->nodes[files].child_count!=0u)return DRN_FWRA_SBOM_JSON_E_UNSUPPORTED;
        }
    }
    item=array_first(p,packages);
    while(item!=J_NONE) {
        drn_fwra_sbom_component_t *c; const char *id=NULL,*name=NULL,*version=NULL,*purl=NULL; uint32_t refs,ref,checks;
        if(index>=DRN_FWRA_MAX_ARTIFACTS)return DRN_FWRA_SBOM_JSON_E_RESOURCE;
        if(p->ws->nodes[item].type!=J_OBJECT)return schema_error(p);
        c=&p->ws->components[index];
        if(!copy_member(p,item,"SPDXID",&id,0)||!copy_member(p,item,"name",&name,1)||
           !copy_member(p,item,"versionInfo",&version,0))return schema_error(p);
        refs=object_get(p,item,"externalRefs");
        if(refs!=J_NONE&&p->ws->nodes[refs].type!=J_ARRAY)return schema_error(p);
        ref=array_first(p,refs);
        while(ref!=J_NONE) {
            const char *typ=NULL,*loc=NULL;
            if(p->ws->nodes[ref].type!=J_OBJECT)return schema_error(p);
            if(!copy_member(p,ref,"referenceType",&typ,0))return p->error!=DRN_FWRA_SBOM_JSON_OK?p->error:DRN_FWRA_SBOM_JSON_E_SCHEMA;
            if(typ!=NULL&&(text_equal(typ,"purl")||text_equal(typ,"PURL"))) {
                if(purl!=NULL)return schema_error(p);
                if(!copy_member(p,ref,"referenceLocator",&loc,1))return p->error!=DRN_FWRA_SBOM_JSON_OK?p->error:DRN_FWRA_SBOM_JSON_E_SCHEMA;
                purl=loc;
            }
            ref=node_next(p,ref);
        }
        if(name==NULL||name[0]=='\0'||(id!=NULL&&id[0]=='\0')||(purl!=NULL&&purl[0]=='\0'))return schema_error(p);
        c->component_id=purl!=NULL?purl:name;c->purl=purl;c->version_text=version;
        c->version=version_number(version);p->ws->external_refs[index]=id!=NULL?id:c->component_id;
        {size_t prior;for(prior=0u;prior<index;++prior)if(text_equal(p->ws->external_refs[prior],p->ws->external_refs[index]))return schema_error(p);}
        checks=object_get(p,item,"checksums");
        if(checks!=J_NONE) {
            uint32_t found;
            if(p->ws->nodes[checks].type!=J_ARRAY)return schema_error(p);
            found=find_hash_array(p,checks,"algorithm","checksumValue",c,p->ws->hashes[index]);
            if(found==J_NONE && p->error!=DRN_FWRA_SBOM_JSON_OK)return p->error;
        }
        ++index;item=node_next(p,item);
    }
    p->ws->model.source_format=DRN_FWRA_SBOM_FORMAT_SPDX;
    p->ws->model.components=p->ws->components;p->ws->model.component_count=index;
    {
        uint32_t rels=object_get(p,root,"relationships");
        if(rels!=J_NONE&&p->ws->nodes[rels].type!=J_ARRAY)return schema_error(p);
        item=array_first(p,rels);
        while(item!=J_NONE) {
            const char *from=NULL,*type=NULL,*to=NULL; size_t source;
            if(p->ws->nodes[item].type!=J_OBJECT)return schema_error(p);
            if(!copy_member(p,item,"spdxElementId",&from,1)||!copy_member(p,item,"relationshipType",&type,1)||
               !copy_member(p,item,"relatedSpdxElement",&to,1))return schema_error(p);
            if(text_equal(type,"DEPENDS_ON")) {
                source=find_external(p->ws,from); if(source==SIZE_MAX)return schema_error(p);
                if(!add_dependency(p,source,to))return p->error==DRN_FWRA_SBOM_JSON_OK?DRN_FWRA_SBOM_JSON_E_SCHEMA:p->error;
            }
            item=node_next(p,item);
        }
    }
    return DRN_FWRA_SBOM_JSON_OK;
}
drn_fwra_sbom_json_status_t drn_fwra_sbom_parse_json(
    const uint8_t *json,size_t json_size,drn_fwra_sbom_json_workspace_t *ws,
    const drn_fwra_sbom_t **sbom_out)
{
    json_parser_t p; uint32_t root,bom,spdx; drn_fwra_sbom_json_status_t status;
    size_t i;
    if(sbom_out!=NULL)*sbom_out=NULL;
    if(json==NULL||json_size==0u||ws==NULL||sbom_out==NULL||json_size>UINT32_MAX)return DRN_FWRA_SBOM_JSON_E_ARGUMENT;
    {uint8_t *b=(uint8_t *)ws;for(i=0u;i<sizeof(*ws);++i)b[i]=0u;}
    p.data=json;p.size=json_size;p.pos=0u;p.ws=ws;p.error=DRN_FWRA_SBOM_JSON_OK;
    ws_skip(&p);
    if(!parse_value(&p,&root,0u))return p.error!=DRN_FWRA_SBOM_JSON_OK?p.error:DRN_FWRA_SBOM_JSON_E_SYNTAX;
    ws_skip(&p);if(p.pos!=p.size||ws->nodes[root].type!=J_OBJECT)return DRN_FWRA_SBOM_JSON_E_SYNTAX;
    bom=object_get(&p,root,"bomFormat");spdx=object_get(&p,root,"spdxVersion");
    if(bom!=J_NONE&&node_string_eq(&p,bom,"CycloneDX"))status=parse_cyclonedx(&p,root);
    else if(spdx!=J_NONE)status=parse_spdx(&p,root);
    else status=DRN_FWRA_SBOM_JSON_E_SCHEMA;
    if(status!=DRN_FWRA_SBOM_JSON_OK)return status;
    ws->model.components=ws->components;*sbom_out=&ws->model;return DRN_FWRA_SBOM_JSON_OK;
}
