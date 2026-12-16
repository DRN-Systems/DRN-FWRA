#include "drn_fwra.h"

/* SHA-256's rotate-right primitives are the hottest scalar operations in
 * the compression loop. Use one native instruction on x86 and AArch64 when
 * explicitly enabled; retain a strictly portable C11 fallback elsewhere. */
#if defined(DRN_FWRA_ENABLE_ASM) && defined(__GNUC__) && \
    (defined(__x86_64__) || defined(__i386__))
#define DRN_DEFINE_ROR(N) \
    static inline uint32_t drn_ror##N(uint32_t x) { \
        __asm__("rorl $" #N ", %0" : "+r"(x)); return x; }
#elif defined(DRN_FWRA_ENABLE_ASM) && defined(__GNUC__) && defined(__aarch64__)
#define DRN_DEFINE_ROR(N) \
    static inline uint32_t drn_ror##N(uint32_t x) { \
        __asm__("ror %w0, %w0, #" #N : "+r"(x)); return x; }
#else
#define DRN_DEFINE_ROR(N) \
    static inline uint32_t drn_ror##N(uint32_t x) { \
        return (x >> (N)) | (x << (32u - (N))); }
#endif
DRN_DEFINE_ROR(2)
DRN_DEFINE_ROR(6)
DRN_DEFINE_ROR(7)
DRN_DEFINE_ROR(11)
DRN_DEFINE_ROR(13)
DRN_DEFINE_ROR(17)
DRN_DEFINE_ROR(18)
DRN_DEFINE_ROR(19)
DRN_DEFINE_ROR(22)
DRN_DEFINE_ROR(25)
#undef DRN_DEFINE_ROR
#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x) (drn_ror2(x) ^ drn_ror13(x) ^ drn_ror22(x))
#define BSIG1(x) (drn_ror6(x) ^ drn_ror11(x) ^ drn_ror25(x))
#define SSIG0(x) (drn_ror7(x) ^ drn_ror18(x) ^ ((x) >> 3))
#define SSIG1(x) (drn_ror17(x) ^ drn_ror19(x) ^ ((x) >> 10))

static const uint32_t k[64] = {
  0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
  0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
  0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
  0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
  0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
  0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
  0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
  0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

typedef struct sha256_ctx {
    uint32_t h[8];
    uint64_t total;
    uint8_t block[64];
    size_t used;
} sha256_ctx_t;

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void store_be32(uint8_t *p, uint32_t x) {
    p[0]=(uint8_t)(x>>24); p[1]=(uint8_t)(x>>16); p[2]=(uint8_t)(x>>8); p[3]=(uint8_t)x;
}
static void sha256_transform(sha256_ctx_t *c, const uint8_t block[64]) {
    uint32_t w[64], a,b,d,e,f,g,h,cc,t1,t2;
    size_t i;
    for (i=0;i<16;i++) w[i]=load_be32(block+4u*i);
    for (i=16;i<64;i++) w[i]=SSIG1(w[i-2])+w[i-7]+SSIG0(w[i-15])+w[i-16];
    a=c->h[0]; b=c->h[1]; cc=c->h[2]; d=c->h[3]; e=c->h[4]; f=c->h[5]; g=c->h[6]; h=c->h[7];
    for (i=0;i<64;i++) {
        t1=h+BSIG1(e)+CH(e,f,g)+k[i]+w[i];
        t2=BSIG0(a)+MAJ(a,b,cc);
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}
static void sha256_init(sha256_ctx_t *c) {
    static const uint32_t iv[8]={0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    size_t i; for(i=0;i<8;i++) c->h[i]=iv[i]; c->total=0; c->used=0;
}
static void sha256_update(sha256_ctx_t *c,const uint8_t *p,size_t n) {
    size_t take;
    c->total += (uint64_t)n;
    while(n) {
        take=64u-c->used; if(take>n) take=n;
        { size_t i; for(i=0;i<take;i++) c->block[c->used+i]=p[i]; }
        c->used+=take; p+=take; n-=take;
        if(c->used==64u) { sha256_transform(c,c->block); c->used=0; }
    }
}
void drn_fwra_sha256(const uint8_t *data,size_t size,uint8_t digest[32]) {
    sha256_ctx_t c; uint64_t bits; size_t i;
    if(!digest) return;
    if(!data && size) { for(i=0;i<32;i++) digest[i]=0; return; }
    sha256_init(&c); if(size) sha256_update(&c,data,size);
    bits=c.total*8u;
    c.block[c.used++]=0x80u;
    if(c.used>56u) { while(c.used<64u)c.block[c.used++]=0; sha256_transform(&c,c.block); c.used=0; }
    while(c.used<56u)c.block[c.used++]=0;
    for(i=0;i<8;i++) c.block[63u-i]=(uint8_t)(bits>>(8u*i));
    sha256_transform(&c,c.block);
    for(i=0;i<8;i++)store_be32(digest+4u*i,c.h[i]);
}
