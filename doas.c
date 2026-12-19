/* doas: run a command as another user, as OpenBSD's doas does, on c.h. setuid root, so it is kept small and
 * on its own, not in rifle. the rules are in /etc/doas.conf and the .conf files in /etc/doas.d (doas.conf(5)); the passwords
 * are checked against /etc/shadow here: yescrypt, SHA-512 and SHA-256 crypt, bcrypt. */
#include "c.h"

#ifndef DOAS_CONF
#define DOAS_CONF "/etc/doas.conf"
#endif
#ifndef DOAS_CONFD
#define DOAS_CONFD "/etc/doas.d"
#endif
#ifndef DOAS_SHADOW
#define DOAS_SHADOW "/etc/shadow"
#endif
#ifndef DOAS_TSDIR
#define DOAS_TSDIR "/run/doas"
#endif
#ifndef DOAS_LOG
#define DOAS_LOG "/dev/log"
#endif
#define DOAS_PERSIST_SECS 300
#define DOAS_SAFEPATH "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

/* ---- password hashes: $y$ yescrypt, $6$ and $5$ SHA-crypt, $2b$ bcrypt ---- */

typedef unsigned int u32;
typedef unsigned long long u64;

static void wipe(void *p, size_t n) { volatile unsigned char *v = p; while (n--) *v++ = 0; }

/* SHA-256 */
struct sha256 { u32 h[8]; u64 len; unsigned char buf[64]; size_t n; };
static const u32 k256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha256_block(struct sha256 *c, const unsigned char *p)
{
    u32 w[64], a, b, cc, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++) w[i] = (u32)p[4 * i] << 24 | (u32)p[4 * i + 1] << 16 | (u32)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (; i < 64; i++) {
        u32 s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        u32 s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        t1 = h + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + k256[i] + w[i];
        t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}
static void sha256_init(struct sha256 *c)
{
    static const u32 iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    memcpy(c->h, iv, sizeof iv); c->len = 0; c->n = 0;
}
static void sha256_update(struct sha256 *c, const void *data, size_t n)
{
    const unsigned char *p = data;
    c->len += n;
    while (n) {
        size_t k = 64 - c->n < n ? 64 - c->n : n;
        memcpy(c->buf + c->n, p, k); c->n += k; p += k; n -= k;
        if (c->n == 64) { sha256_block(c, c->buf); c->n = 0; }
    }
}
static void sha256_final(struct sha256 *c, unsigned char out[32])
{
    u64 bits = c->len * 8;
    unsigned char pad = 0x80, z = 0, lb[8];
    int i;
    sha256_update(c, &pad, 1);
    while (c->n != 56) sha256_update(c, &z, 1);
    for (i = 0; i < 8; i++) lb[i] = (unsigned char)(bits >> (56 - 8 * i));
    sha256_update(c, lb, 8);
    for (i = 0; i < 8; i++) { out[4 * i] = c->h[i] >> 24; out[4 * i + 1] = c->h[i] >> 16; out[4 * i + 2] = c->h[i] >> 8; out[4 * i + 3] = c->h[i]; }
    wipe(c, sizeof *c);
}
static void sha256_buf(const void *in, size_t n, unsigned char out[32]) { struct sha256 c; sha256_init(&c); sha256_update(&c, in, n); sha256_final(&c, out); }

/* SHA-512 */
struct sha512 { u64 h[8]; u64 len; unsigned char buf[128]; size_t n; };
static const u64 k512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL };
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
static void sha512_block(struct sha512 *c, const unsigned char *p)
{
    u64 w[80], a, b, cc, d, e, f, g, h, t1, t2;
    int i, j;
    for (i = 0; i < 16; i++) { w[i] = 0; for (j = 0; j < 8; j++) w[i] = w[i] << 8 | p[8 * i + j]; }
    for (; i < 80; i++) {
        u64 s0 = ROR64(w[i - 15], 1) ^ ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        u64 s1 = ROR64(w[i - 2], 19) ^ ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 80; i++) {
        t1 = h + (ROR64(e, 14) ^ ROR64(e, 18) ^ ROR64(e, 41)) + ((e & f) ^ (~e & g)) + k512[i] + w[i];
        t2 = (ROR64(a, 28) ^ ROR64(a, 34) ^ ROR64(a, 39)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}
static void sha512_init(struct sha512 *c)
{
    static const u64 iv[8] = { 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };
    memcpy(c->h, iv, sizeof iv); c->len = 0; c->n = 0;
}
static void sha512_update(struct sha512 *c, const void *data, size_t n)
{
    const unsigned char *p = data;
    c->len += n;
    while (n) {
        size_t k = 128 - c->n < n ? 128 - c->n : n;
        memcpy(c->buf + c->n, p, k); c->n += k; p += k; n -= k;
        if (c->n == 128) { sha512_block(c, c->buf); c->n = 0; }
    }
}
static void sha512_final(struct sha512 *c, unsigned char out[64])
{
    u64 bits = c->len * 8;
    unsigned char pad = 0x80, z = 0, lb[16] = { 0 };
    int i, j;
    sha512_update(c, &pad, 1);
    while (c->n != 112) sha512_update(c, &z, 1);
    for (i = 0; i < 8; i++) lb[8 + i] = (unsigned char)(bits >> (56 - 8 * i));
    sha512_update(c, lb, 16);
    for (i = 0; i < 8; i++) for (j = 0; j < 8; j++) out[8 * i + j] = (unsigned char)(c->h[i] >> (56 - 8 * j));
    wipe(c, sizeof *c);
}

/* HMAC-SHA256 and PBKDF2-HMAC-SHA256 */
static void hmac256(const void *key, size_t kl, const void *msg, size_t ml, unsigned char out[32])
{
    unsigned char k[64], ipad[64], opad[64], ih[32];
    struct sha256 c;
    int i;
    memset(k, 0, 64);
    if (kl > 64) sha256_buf(key, kl, k); else memcpy(k, key, kl);
    for (i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    sha256_init(&c); sha256_update(&c, ipad, 64); sha256_update(&c, msg, ml); sha256_final(&c, ih);
    sha256_init(&c); sha256_update(&c, opad, 64); sha256_update(&c, ih, 32); sha256_final(&c, out);
    wipe(k, 64); wipe(ipad, 64); wipe(opad, 64); wipe(ih, 32);
}
static void pbkdf2_256(const void *pw, size_t pl, const void *salt, size_t sl, u64 iter, unsigned char *out, size_t ol)
{
    unsigned char k[64], ipad[64], opad[64], u[32], t[32];
    struct sha256 ci, co, c;
    u32 blk;
    size_t i, n;
    u64 it;
    memset(k, 0, 64);
    if (pl > 64) sha256_buf(pw, pl, k); else memcpy(k, pw, pl);
    for (i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    sha256_init(&ci); sha256_update(&ci, ipad, 64);
    sha256_init(&co); sha256_update(&co, opad, 64);
    for (blk = 1; ol; blk++) {
        unsigned char be[4] = { blk >> 24, blk >> 16, blk >> 8, blk };
        c = ci; sha256_update(&c, salt, sl); sha256_update(&c, be, 4); sha256_final(&c, u);
        c = co; sha256_update(&c, u, 32); sha256_final(&c, u);
        memcpy(t, u, 32);
        for (it = 1; it < iter; it++) {
            c = ci; sha256_update(&c, u, 32); sha256_final(&c, u);
            c = co; sha256_update(&c, u, 32); sha256_final(&c, u);
            for (i = 0; i < 32; i++) t[i] ^= u[i];
        }
        n = ol < 32 ? ol : 32;
        memcpy(out, t, n); out += n; ol -= n;
    }
    wipe(k, 64); wipe(ipad, 64); wipe(opad, 64); wipe(u, 32); wipe(t, 32); wipe(&ci, sizeof ci); wipe(&co, sizeof co);
}

static const char itoa64[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
static int atoi64(int c)
{
    const char *p = c ? strchr(itoa64, c) : NULL;
    return p ? (int)(p - itoa64) : 64;
}

/* SHA-crypt, $5$ and $6$ (Drepper) */
static void b64_24(char **p, unsigned b2, unsigned b1, unsigned b0, int n)
{
    u32 w = (b2 << 16) | (b1 << 8) | b0;
    while (n-- > 0) { *(*p)++ = itoa64[w & 63]; w >>= 6; }
}
static char *sha_crypt(const char *key, const char *setting, char *out, size_t outsz)
{
    int is512 = setting[1] == '6', hl = is512 ? 64 : 32, i;
    const char *s = setting + 3, *salt;
    unsigned long rounds = 5000;
    int custom = 0;
    size_t kl = strlen(key), sl, cnt;
    unsigned char A[64], B[64], DP[64], DS[64], *P, *S;
    char *o;
    union { struct sha256 a; struct sha512 b; } c;
#define H_INIT() (is512 ? sha512_init(&c.b) : sha256_init(&c.a))
#define H_UP(p, n) (is512 ? sha512_update(&c.b, p, n) : sha256_update(&c.a, p, n))
#define H_FIN(o) (is512 ? sha512_final(&c.b, o) : sha256_final(&c.a, o))
    if (!strncmp(s, "rounds=", 7)) {
        char *e;
        unsigned long r = strtoul(s + 7, &e, 10);
        if (*e != '$' || e == s + 7) return NULL;
        rounds = r < 1000 ? 1000 : r > 999999999 ? 999999999 : r;
        custom = 1;
        s = e + 1;
    }
    salt = s;
    for (sl = 0; sl < 16 && salt[sl] && salt[sl] != '$'; sl++) ;
    H_INIT(); H_UP(key, kl); H_UP(salt, sl); H_UP(key, kl); H_FIN(B);
    H_INIT(); H_UP(key, kl); H_UP(salt, sl);
    for (cnt = kl; cnt > (size_t)hl; cnt -= hl) H_UP(B, hl);
    H_UP(B, cnt);
    for (cnt = kl; cnt; cnt >>= 1) { if (cnt & 1) H_UP(B, hl); else H_UP(key, kl); }
    H_FIN(A);
    H_INIT(); for (cnt = 0; cnt < kl; cnt++) H_UP(key, kl); H_FIN(DP);
    P = malloc(kl + 1);
    for (cnt = 0; cnt + hl <= kl; cnt += hl) memcpy(P + cnt, DP, hl);
    memcpy(P + cnt, DP, kl - cnt);
    H_INIT(); for (cnt = 0; cnt < 16u + A[0]; cnt++) H_UP(salt, sl); H_FIN(DS);
    S = malloc(sl + 1);
    memcpy(S, DS, sl);
    for (cnt = 0; cnt < rounds; cnt++) {
        H_INIT();
        if (cnt & 1) H_UP(P, kl); else H_UP(A, hl);
        if (cnt % 3) H_UP(S, sl);
        if (cnt % 7) H_UP(P, kl);
        if (cnt & 1) H_UP(A, hl); else H_UP(P, kl);
        H_FIN(A);
    }
    if (outsz < 140) { free(P); free(S); return NULL; }
    o = out + sprintf(out, "$%c$", setting[1]);
    if (custom) o += sprintf(o, "rounds=%lu$", rounds);
    memcpy(o, salt, sl); o += sl; *o++ = '$';
    if (is512) {
        for (i = 0; i < 21; i++) {
            int a = i, b = i + 21, d = i + 42;
            if (i % 3 == 0) b64_24(&o, A[a], A[b], A[d], 4);
            else if (i % 3 == 1) b64_24(&o, A[b], A[d], A[a], 4);
            else b64_24(&o, A[d], A[a], A[b], 4);
        }
        b64_24(&o, 0, 0, A[63], 2);
    } else {
        for (i = 0; i < 10; i++) {
            int a = i, b = i + 10, d = i + 20;
            if (i % 3 == 0) b64_24(&o, A[a], A[b], A[d], 4);
            else if (i % 3 == 1) b64_24(&o, A[d], A[a], A[b], 4);
            else b64_24(&o, A[b], A[d], A[a], 4);
        }
        b64_24(&o, 0, A[31], A[30], 3);
    }
    *o = 0;
    wipe(A, 64); wipe(B, 64); wipe(DP, 64); wipe(DS, 64); wipe(P, kl); wipe(S, sl); wipe(&c, sizeof c);
    free(P); free(S);
    return out;
#undef H_INIT
#undef H_UP
#undef H_FIN
}

/* yescrypt, as libxcrypt makes $y$ hashes: the reference algorithm, pwxform with 12 KiB S-boxes */
#define PWXsimple 2
#define PWXgather 4
#define PWXrounds 6
#define Swidth 8
#define PWXbytes (PWXgather * PWXsimple * 8)
#define PWXwords (PWXbytes / 4)
#define Sbytes (3 * (1 << Swidth) * PWXsimple * 8)
#define Swords (Sbytes / 4)
#define Smask (((1 << Swidth) - 1) * PWXsimple * 8)
#define YESCRYPT_RW 0x002
#define YESCRYPT_ROUNDS_6 0x004
#define YESCRYPT_GATHER_4 0x010
#define YESCRYPT_SIMPLE_2 0x020
#define YESCRYPT_SBOX_12K 0x080
#define YESCRYPT_RW_FLAVOR_MASK 0x3fc
#define YESCRYPT_PREHASH 0x10000000

struct pwx { u32 (*S0)[2], (*S1)[2], (*S2)[2]; size_t w; };

static void salsa20(u32 B[16], u32 rounds)
{
    u32 x[16];
    size_t i;
    for (i = 0; i < 16; i++) x[i * 5 % 16] = B[i];   /* the reference keeps blocks SIMD-shuffled */
#define R(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
    for (i = 0; i < rounds; i += 2) {
        x[4] ^= R(x[0] + x[12], 7); x[8] ^= R(x[4] + x[0], 9); x[12] ^= R(x[8] + x[4], 13); x[0] ^= R(x[12] + x[8], 18);
        x[9] ^= R(x[5] + x[1], 7); x[13] ^= R(x[9] + x[5], 9); x[1] ^= R(x[13] + x[9], 13); x[5] ^= R(x[1] + x[13], 18);
        x[14] ^= R(x[10] + x[6], 7); x[2] ^= R(x[14] + x[10], 9); x[6] ^= R(x[2] + x[14], 13); x[10] ^= R(x[6] + x[2], 18);
        x[3] ^= R(x[15] + x[11], 7); x[7] ^= R(x[3] + x[15], 9); x[11] ^= R(x[7] + x[3], 13); x[15] ^= R(x[11] + x[7], 18);
        x[1] ^= R(x[0] + x[3], 7); x[2] ^= R(x[1] + x[0], 9); x[3] ^= R(x[2] + x[1], 13); x[0] ^= R(x[3] + x[2], 18);
        x[6] ^= R(x[5] + x[4], 7); x[7] ^= R(x[6] + x[5], 9); x[4] ^= R(x[7] + x[6], 13); x[5] ^= R(x[4] + x[7], 18);
        x[11] ^= R(x[10] + x[9], 7); x[8] ^= R(x[11] + x[10], 9); x[9] ^= R(x[8] + x[11], 13); x[10] ^= R(x[9] + x[8], 18);
        x[12] ^= R(x[15] + x[14], 7); x[13] ^= R(x[12] + x[15], 9); x[14] ^= R(x[13] + x[12], 13); x[15] ^= R(x[14] + x[13], 18);
    }
#undef R
    for (i = 0; i < 16; i++) B[i] += x[i * 5 % 16];
}
static void blkcpy(u32 *d, const u32 *s, size_t n) { memcpy(d, s, n * 4); }
static void blkxor(u32 *d, const u32 *s, size_t n) { while (n--) *d++ ^= *s++; }
static void blockmix_salsa8(u32 *B, u32 *Y, size_t r)
{
    u32 X[16];
    size_t i;
    blkcpy(X, &B[(2 * r - 1) * 16], 16);
    for (i = 0; i < 2 * r; i++) { blkxor(X, &B[i * 16], 16); salsa20(X, 8); blkcpy(&Y[i * 16], X, 16); }
    for (i = 0; i < r; i++) blkcpy(&B[i * 16], &Y[(i * 2) * 16], 16);
    for (i = 0; i < r; i++) blkcpy(&B[(i + r) * 16], &Y[(i * 2 + 1) * 16], 16);
}
static void pwxform(u32 *B, struct pwx *ctx)
{
    u32 (*X)[PWXsimple][2] = (u32 (*)[PWXsimple][2])B;
    u32 (*S0)[2] = ctx->S0, (*S1)[2] = ctx->S1, (*S2)[2] = ctx->S2;
    size_t w = ctx->w, i, j, k;
    for (i = 0; i < PWXrounds; i++)
        for (j = 0; j < PWXgather; j++) {
            u32 xl = X[j][0][0], xh = X[j][0][1];
            u32 (*p0)[2] = S0 + (xl & Smask) / sizeof(*S0);
            u32 (*p1)[2] = S1 + (xh & Smask) / sizeof(*S1);
            for (k = 0; k < PWXsimple; k++) {
                u64 x, s0 = ((u64)p0[k][1] << 32) + p0[k][0], s1 = ((u64)p1[k][1] << 32) + p1[k][0];
                xl = X[j][k][0]; xh = X[j][k][1];
                x = (u64)xh * xl;
                x += s0;
                x ^= s1;
                X[j][k][0] = (u32)x; X[j][k][1] = (u32)(x >> 32);
                if (i != 0 && i != PWXrounds - 1) { S2[w][0] = (u32)x; S2[w][1] = (u32)(x >> 32); w++; }
            }
        }
    ctx->S0 = S2; ctx->S1 = S0; ctx->S2 = S1;
    ctx->w = w & ((1 << Swidth) * PWXsimple - 1);
}
static void blockmix_pwxform(u32 *B, size_t r, struct pwx *ctx)
{
    u32 X[PWXwords];
    size_t r1 = 128 * r / PWXbytes, i;
    blkcpy(X, &B[(r1 - 1) * PWXwords], PWXwords);
    for (i = 0; i < r1; i++) {
        if (r1 > 1) blkxor(X, &B[i * PWXwords], PWXwords);
        pwxform(X, ctx);
        blkcpy(&B[i * PWXwords], X, PWXwords);
    }
    i = (r1 - 1) * PWXbytes / 64;
    salsa20(&B[i * 16], 2);
    for (i++; i < 2 * r; i++) { blkxor(&B[i * 16], &B[(i - 1) * 16], 16); salsa20(&B[i * 16], 2); }
}
static u64 integerify(const u32 *B, size_t r) { const u32 *X = &B[(2 * r - 1) * 16]; return ((u64)X[13] << 32) + X[0]; }
static u64 p2floor(u64 x) { u64 y; while ((y = x & (x - 1))) x = y; return x; }
static u64 wrap(u64 x, u64 i) { u64 n = p2floor(i); return (x & (n - 1)) + (i - n); }
static void blockmix(u32 *X, u32 *Y, size_t r, struct pwx *ctx) { if (ctx) blockmix_pwxform(X, r, ctx); else blockmix_salsa8(X, Y, r); }
static void smix1(u32 *B, size_t r, u64 N, int rw, u32 *V, u32 *XY, struct pwx *ctx)
{
    size_t s = 32 * r, k, i2;
    u32 *X = XY, *Y = &XY[s];
    u64 i, j;
    for (k = 0; k < 2 * r; k++) for (i2 = 0; i2 < 16; i2++) X[k * 16 + i2] = B[k * 16 + (i2 * 5 % 16)];
    for (i = 0; i < N; i++) {
        blkcpy(&V[i * s], X, s);
        if (rw && i > 1) { j = wrap(integerify(X, r), i); blkxor(X, &V[j * s], s); }
        blockmix(X, Y, r, ctx);
    }
    for (k = 0; k < 2 * r; k++) for (i2 = 0; i2 < 16; i2++) B[k * 16 + (i2 * 5 % 16)] = X[k * 16 + i2];
}
static void smix2(u32 *B, size_t r, u64 N, u64 Nloop, int rw, u32 *V, u32 *XY, struct pwx *ctx)
{
    size_t s = 32 * r, k, i2;
    u32 *X = XY, *Y = &XY[s];
    u64 i, j;
    if (!Nloop) return;
    for (k = 0; k < 2 * r; k++) for (i2 = 0; i2 < 16; i2++) X[k * 16 + i2] = B[k * 16 + (i2 * 5 % 16)];
    for (i = 0; i < Nloop; i++) {
        j = integerify(X, r) & (N - 1);
        blkxor(X, &V[j * s], s);
        if (rw) blkcpy(&V[j * s], X, s);
        blockmix(X, Y, r, ctx);
    }
    for (k = 0; k < 2 * r; k++) for (i2 = 0; i2 < 16; i2++) B[k * 16 + (i2 * 5 % 16)] = X[k * 16 + i2];
}
static int yescrypt_body(const unsigned char *pw, size_t pl, const unsigned char *salt, size_t sl, u32 flags, u64 N, u32 r, u32 p,
    u32 t, unsigned char *out, size_t outlen)
{
    size_t s = 32 * r, Bsz = (size_t)128 * r * p;
    u32 *V, *B, *XY, *S, i;
    struct pwx *ctx;
    u32 sha[8];
    unsigned char dk[32];
    u64 Nchunk, Nloop_all, Nloop_rw, Vchunk;
    if (N < 2 || (N & (N - 1)) || !r || !p || (u64)r * p >= (1u << 30) || N > ((u64)1 << 32) / r) return -1;
    V = malloc((size_t)128 * r * N); B = malloc(Bsz); XY = malloc((size_t)256 * r); S = malloc((size_t)Sbytes * p); ctx = malloc(p * sizeof *ctx);
    if (!V || !B || !XY || !S || !ctx) { free(V); free(B); free(XY); free(S); free(ctx); return -1; }
    hmac256((flags & YESCRYPT_PREHASH) ? "yescrypt-prehash" : "yescrypt", (flags & YESCRYPT_PREHASH) ? 16 : 8, pw, pl, (unsigned char *)sha);
    pw = (unsigned char *)sha; pl = sizeof sha;
    pbkdf2_256(pw, pl, salt, sl, 1, (unsigned char *)B, Bsz);
    memcpy(sha, B, sizeof sha);
    /* smix */
    Nchunk = N / p;
    Nloop_all = Nchunk;
    if (t <= 1) { if (t) Nloop_all *= 2; Nloop_all = (Nloop_all + 2) / 3; } else Nloop_all *= t - 1;
    Nloop_rw = Nloop_all / p;
    Nchunk &= ~(u64)1;
    Nloop_all++; Nloop_all &= ~(u64)1;
    Nloop_rw++; Nloop_rw &= ~(u64)1;
    for (i = 0, Vchunk = 0; i < p; i++, Vchunk += Nchunk) {
        u64 Np = (i < p - 1) ? Nchunk : (N - Vchunk);
        u32 *Bp = &B[s * i], *Vp = &V[s * Vchunk], *Sp = &S[(size_t)i * Swords];
        smix1(Bp, 1, Sbytes / 128, 0, Sp, XY, NULL);
        ctx[i].S2 = (u32 (*)[2])Sp;
        ctx[i].S1 = ctx[i].S2 + (1 << Swidth) * PWXsimple;
        ctx[i].S0 = ctx[i].S1 + (1 << Swidth) * PWXsimple;
        ctx[i].w = 0;
        if (i == 0) hmac256(Bp + (s - 16), 64, sha, 32, (unsigned char *)sha);
        smix1(Bp, r, Np, 1, Vp, XY, &ctx[i]);
        smix2(Bp, r, p2floor(Np), Nloop_rw, 1, Vp, XY, &ctx[i]);
    }
    for (i = 0; i < p; i++) smix2(&B[s * i], r, N, Nloop_all - Nloop_rw, 0, V, XY, &ctx[i]);
    pbkdf2_256(sha, sizeof sha, B, Bsz, 1, outlen < 32 ? dk : out, outlen < 32 ? 32 : outlen);
    if (outlen < 32) memcpy(out, dk, outlen);
    if (!(flags & YESCRYPT_PREHASH)) {
        unsigned char ck[32];
        hmac256(out, 32, "Client Key", 10, ck);
        sha256_buf(ck, 32, dk);
        memcpy(out, dk, outlen < 32 ? outlen : 32);
        wipe(ck, 32);
    }
    wipe(V, (size_t)128 * r * N); wipe(B, Bsz); wipe(XY, (size_t)256 * r); wipe(S, (size_t)Sbytes * p); wipe(sha, sizeof sha); wipe(dk, 32);
    free(V); free(B); free(XY); free(S); free(ctx);
    return 0;
}
static int yescrypt_kdf(const unsigned char *pw, size_t pl, const unsigned char *salt, size_t sl, u32 flags, u64 N, u32 r, u32 p,
    u32 t, unsigned char *out, size_t outlen)
{
    unsigned char dk[32];
    if ((flags & YESCRYPT_RW) && p >= 1 && N / p >= 0x100 && N / p * r >= 0x20000) {
        if (yescrypt_body(pw, pl, salt, sl, flags | YESCRYPT_PREHASH, N >> 6, r, p, 0, dk, sizeof dk)) return -1;
        pw = dk; pl = sizeof dk;
    }
    if (yescrypt_body(pw, pl, salt, sl, flags, N, r, p, t, out, outlen)) return -1;
    wipe(dk, sizeof dk);
    return 0;
}
static const char *dec64_u32(u32 *dst, const char *src, u32 min)
{
    u32 start = 0, end = 47, chars = 1, bits = 0, c;
    c = atoi64((unsigned char)*src++);
    if (c > 63) return NULL;
    *dst = min;
    while (c > end) {
        *dst += (end + 1 - start) << bits;
        start = end + 1;
        end = start + (62 - end) / 2;
        chars++;
        bits += 6;
    }
    *dst += (c - start) << bits;
    while (--chars) {
        c = atoi64((unsigned char)*src++);
        if (c > 63) return NULL;
        bits -= 6;
        *dst += c << bits;
    }
    return src;
}
static int dec64_bytes(unsigned char *dst, size_t *dstlen, const char *src, size_t srclen)
{
    size_t pos = 0;
    while (srclen) {
        u32 value = 0, bits = 0;
        while (srclen) {
            u32 c = atoi64((unsigned char)*src);
            if (c > 63) return -1;
            src++; srclen--;
            value |= c << bits;
            bits += 6;
            if (bits >= 24) break;
        }
        if (bits < 12) return -1;
        while (bits >= 8) {
            if (pos >= *dstlen) return -1;
            dst[pos++] = (unsigned char)value;
            value >>= 8;
            bits -= 8;
        }
        if (value) return -1;
    }
    *dstlen = pos;
    return 0;
}
static char *yescrypt_crypt(const char *key, const char *setting, char *out, size_t outsz)
{
    const char *s = setting + 3, *saltstr, *saltend;
    u32 flavor, nlog2, r, p = 1, t = 0, flags;
    unsigned char salt[64], hash[32];
    size_t sl = sizeof salt, i;
    char *o;
    if (!(s = dec64_u32(&flavor, s, 0))) return NULL;
    if (flavor < YESCRYPT_RW) flags = flavor;
    else if (flavor <= YESCRYPT_RW + (YESCRYPT_RW_FLAVOR_MASK >> 2)) flags = YESCRYPT_RW + ((flavor - YESCRYPT_RW) << 2);
    else return NULL;
    if (flags != (YESCRYPT_RW | YESCRYPT_ROUNDS_6 | YESCRYPT_GATHER_4 | YESCRYPT_SIMPLE_2 | YESCRYPT_SBOX_12K)) return NULL;
    if (!(s = dec64_u32(&nlog2, s, 1)) || nlog2 > 31) return NULL;
    if (!(s = dec64_u32(&r, s, 1))) return NULL;
    if (*s && *s != '$') {
        u32 have = atoi64((unsigned char)*s++);
        if (have > 63) return NULL;
        if (have & 1) { if (!(s = dec64_u32(&p, s, 2))) return NULL; }
        if (have & 2) { if (!(s = dec64_u32(&t, s, 1))) return NULL; }
        if (have & ~3u) return NULL;   /* upgrades and ROMs: not in $y$ hashes made for logins */
    }
    if (*s++ != '$') return NULL;
    saltstr = s;
    saltend = strchr(saltstr, '$');
    if (!saltend) saltend = saltstr + strlen(saltstr);
    if (dec64_bytes(salt, &sl, saltstr, saltend - saltstr)) return NULL;
    if (yescrypt_kdf((const unsigned char *)key, strlen(key), salt, sl, flags, (u64)1 << nlog2, r, p, t, hash, sizeof hash)) return NULL;
    if (outsz < (size_t)(saltend - setting) + 1 + 44) return NULL;
    memcpy(out, setting, saltend - setting);
    o = out + (saltend - setting);
    *o++ = '$';
    for (i = 0; i < sizeof hash;) {
        u32 value = 0, bits = 0;
        do { value |= (u32)hash[i++] << bits; bits += 8; } while (bits < 24 && i < sizeof hash);
        for (; bits > 0; bits = bits > 6 ? bits - 6 : 0) { *o++ = itoa64[value & 63]; value >>= 6; }
    }
    *o = 0;
    wipe(hash, sizeof hash);
    return out;
}

/* bcrypt, $2a$ $2b$ $2y$ */
/* the initial state of Blowfish: the hex digits of pi after the point, P then the four S-boxes */
static const uint32_t bf_init[1042] = {
    0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0,
    0x082efa98, 0xec4e6c89, 0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c,
    0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917, 0x9216d5d9, 0x8979fb1b,
    0xd1310ba6, 0x98dfb5ac, 0x2ffd72db, 0xd01adfb7, 0xb8e1afed, 0x6a267e96,
    0xba7c9045, 0xf12c7f99, 0x24a19947, 0xb3916cf7, 0x0801f2e2, 0x858efc16,
    0x636920d8, 0x71574e69, 0xa458fea3, 0xf4933d7e, 0x0d95748f, 0x728eb658,
    0x718bcd58, 0x82154aee, 0x7b54a41d, 0xc25a59b5, 0x9c30d539, 0x2af26013,
    0xc5d1b023, 0x286085f0, 0xca417918, 0xb8db38ef, 0x8e79dcb0, 0x603a180e,
    0x6c9e0e8b, 0xb01e8a3e, 0xd71577c1, 0xbd314b27, 0x78af2fda, 0x55605c60,
    0xe65525f3, 0xaa55ab94, 0x57489862, 0x63e81440, 0x55ca396a, 0x2aab10b6,
    0xb4cc5c34, 0x1141e8ce, 0xa15486af, 0x7c72e993, 0xb3ee1411, 0x636fbc2a,
    0x2ba9c55d, 0x741831f6, 0xce5c3e16, 0x9b87931e, 0xafd6ba33, 0x6c24cf5c,
    0x7a325381, 0x28958677, 0x3b8f4898, 0x6b4bb9af, 0xc4bfe81b, 0x66282193,
    0x61d809cc, 0xfb21a991, 0x487cac60, 0x5dec8032, 0xef845d5d, 0xe98575b1,
    0xdc262302, 0xeb651b88, 0x23893e81, 0xd396acc5, 0x0f6d6ff3, 0x83f44239,
    0x2e0b4482, 0xa4842004, 0x69c8f04a, 0x9e1f9b5e, 0x21c66842, 0xf6e96c9a,
    0x670c9c61, 0xabd388f0, 0x6a51a0d2, 0xd8542f68, 0x960fa728, 0xab5133a3,
    0x6eef0b6c, 0x137a3be4, 0xba3bf050, 0x7efb2a98, 0xa1f1651d, 0x39af0176,
    0x66ca593e, 0x82430e88, 0x8cee8619, 0x456f9fb4, 0x7d84a5c3, 0x3b8b5ebe,
    0xe06f75d8, 0x85c12073, 0x401a449f, 0x56c16aa6, 0x4ed3aa62, 0x363f7706,
    0x1bfedf72, 0x429b023d, 0x37d0d724, 0xd00a1248, 0xdb0fead3, 0x49f1c09b,
    0x075372c9, 0x80991b7b, 0x25d479d8, 0xf6e8def7, 0xe3fe501a, 0xb6794c3b,
    0x976ce0bd, 0x04c006ba, 0xc1a94fb6, 0x409f60c4, 0x5e5c9ec2, 0x196a2463,
    0x68fb6faf, 0x3e6c53b5, 0x1339b2eb, 0x3b52ec6f, 0x6dfc511f, 0x9b30952c,
    0xcc814544, 0xaf5ebd09, 0xbee3d004, 0xde334afd, 0x660f2807, 0x192e4bb3,
    0xc0cba857, 0x45c8740f, 0xd20b5f39, 0xb9d3fbdb, 0x5579c0bd, 0x1a60320a,
    0xd6a100c6, 0x402c7279, 0x679f25fe, 0xfb1fa3cc, 0x8ea5e9f8, 0xdb3222f8,
    0x3c7516df, 0xfd616b15, 0x2f501ec8, 0xad0552ab, 0x323db5fa, 0xfd238760,
    0x53317b48, 0x3e00df82, 0x9e5c57bb, 0xca6f8ca0, 0x1a87562e, 0xdf1769db,
    0xd542a8f6, 0x287effc3, 0xac6732c6, 0x8c4f5573, 0x695b27b0, 0xbbca58c8,
    0xe1ffa35d, 0xb8f011a0, 0x10fa3d98, 0xfd2183b8, 0x4afcb56c, 0x2dd1d35b,
    0x9a53e479, 0xb6f84565, 0xd28e49bc, 0x4bfb9790, 0xe1ddf2da, 0xa4cb7e33,
    0x62fb1341, 0xcee4c6e8, 0xef20cada, 0x36774c01, 0xd07e9efe, 0x2bf11fb4,
    0x95dbda4d, 0xae909198, 0xeaad8e71, 0x6b93d5a0, 0xd08ed1d0, 0xafc725e0,
    0x8e3c5b2f, 0x8e7594b7, 0x8ff6e2fb, 0xf2122b64, 0x8888b812, 0x900df01c,
    0x4fad5ea0, 0x688fc31c, 0xd1cff191, 0xb3a8c1ad, 0x2f2f2218, 0xbe0e1777,
    0xea752dfe, 0x8b021fa1, 0xe5a0cc0f, 0xb56f74e8, 0x18acf3d6, 0xce89e299,
    0xb4a84fe0, 0xfd13e0b7, 0x7cc43b81, 0xd2ada8d9, 0x165fa266, 0x80957705,
    0x93cc7314, 0x211a1477, 0xe6ad2065, 0x77b5fa86, 0xc75442f5, 0xfb9d35cf,
    0xebcdaf0c, 0x7b3e89a0, 0xd6411bd3, 0xae1e7e49, 0x00250e2d, 0x2071b35e,
    0x226800bb, 0x57b8e0af, 0x2464369b, 0xf009b91e, 0x5563911d, 0x59dfa6aa,
    0x78c14389, 0xd95a537f, 0x207d5ba2, 0x02e5b9c5, 0x83260376, 0x6295cfa9,
    0x11c81968, 0x4e734a41, 0xb3472dca, 0x7b14a94a, 0x1b510052, 0x9a532915,
    0xd60f573f, 0xbc9bc6e4, 0x2b60a476, 0x81e67400, 0x08ba6fb5, 0x571be91f,
    0xf296ec6b, 0x2a0dd915, 0xb6636521, 0xe7b9f9b6, 0xff34052e, 0xc5855664,
    0x53b02d5d, 0xa99f8fa1, 0x08ba4799, 0x6e85076a, 0x4b7a70e9, 0xb5b32944,
    0xdb75092e, 0xc4192623, 0xad6ea6b0, 0x49a7df7d, 0x9cee60b8, 0x8fedb266,
    0xecaa8c71, 0x699a17ff, 0x5664526c, 0xc2b19ee1, 0x193602a5, 0x75094c29,
    0xa0591340, 0xe4183a3e, 0x3f54989a, 0x5b429d65, 0x6b8fe4d6, 0x99f73fd6,
    0xa1d29c07, 0xefe830f5, 0x4d2d38e6, 0xf0255dc1, 0x4cdd2086, 0x8470eb26,
    0x6382e9c6, 0x021ecc5e, 0x09686b3f, 0x3ebaefc9, 0x3c971814, 0x6b6a70a1,
    0x687f3584, 0x52a0e286, 0xb79c5305, 0xaa500737, 0x3e07841c, 0x7fdeae5c,
    0x8e7d44ec, 0x5716f2b8, 0xb03ada37, 0xf0500c0d, 0xf01c1f04, 0x0200b3ff,
    0xae0cf51a, 0x3cb574b2, 0x25837a58, 0xdc0921bd, 0xd19113f9, 0x7ca92ff6,
    0x94324773, 0x22f54701, 0x3ae5e581, 0x37c2dadc, 0xc8b57634, 0x9af3dda7,
    0xa9446146, 0x0fd0030e, 0xecc8c73e, 0xa4751e41, 0xe238cd99, 0x3bea0e2f,
    0x3280bba1, 0x183eb331, 0x4e548b38, 0x4f6db908, 0x6f420d03, 0xf60a04bf,
    0x2cb81290, 0x24977c79, 0x5679b072, 0xbcaf89af, 0xde9a771f, 0xd9930810,
    0xb38bae12, 0xdccf3f2e, 0x5512721f, 0x2e6b7124, 0x501adde6, 0x9f84cd87,
    0x7a584718, 0x7408da17, 0xbc9f9abc, 0xe94b7d8c, 0xec7aec3a, 0xdb851dfa,
    0x63094366, 0xc464c3d2, 0xef1c1847, 0x3215d908, 0xdd433b37, 0x24c2ba16,
    0x12a14d43, 0x2a65c451, 0x50940002, 0x133ae4dd, 0x71dff89e, 0x10314e55,
    0x81ac77d6, 0x5f11199b, 0x043556f1, 0xd7a3c76b, 0x3c11183b, 0x5924a509,
    0xf28fe6ed, 0x97f1fbfa, 0x9ebabf2c, 0x1e153c6e, 0x86e34570, 0xeae96fb1,
    0x860e5e0a, 0x5a3e2ab3, 0x771fe71c, 0x4e3d06fa, 0x2965dcb9, 0x99e71d0f,
    0x803e89d6, 0x5266c825, 0x2e4cc978, 0x9c10b36a, 0xc6150eba, 0x94e2ea78,
    0xa5fc3c53, 0x1e0a2df4, 0xf2f74ea7, 0x361d2b3d, 0x1939260f, 0x19c27960,
    0x5223a708, 0xf71312b6, 0xebadfe6e, 0xeac31f66, 0xe3bc4595, 0xa67bc883,
    0xb17f37d1, 0x018cff28, 0xc332ddef, 0xbe6c5aa5, 0x65582185, 0x68ab9802,
    0xeecea50f, 0xdb2f953b, 0x2aef7dad, 0x5b6e2f84, 0x1521b628, 0x29076170,
    0xecdd4775, 0x619f1510, 0x13cca830, 0xeb61bd96, 0x0334fe1e, 0xaa0363cf,
    0xb5735c90, 0x4c70a239, 0xd59e9e0b, 0xcbaade14, 0xeecc86bc, 0x60622ca7,
    0x9cab5cab, 0xb2f3846e, 0x648b1eaf, 0x19bdf0ca, 0xa02369b9, 0x655abb50,
    0x40685a32, 0x3c2ab4b3, 0x319ee9d5, 0xc021b8f7, 0x9b540b19, 0x875fa099,
    0x95f7997e, 0x623d7da8, 0xf837889a, 0x97e32d77, 0x11ed935f, 0x16681281,
    0x0e358829, 0xc7e61fd6, 0x96dedfa1, 0x7858ba99, 0x57f584a5, 0x1b227263,
    0x9b83c3ff, 0x1ac24696, 0xcdb30aeb, 0x532e3054, 0x8fd948e4, 0x6dbc3128,
    0x58ebf2ef, 0x34c6ffea, 0xfe28ed61, 0xee7c3c73, 0x5d4a14d9, 0xe864b7e3,
    0x42105d14, 0x203e13e0, 0x45eee2b6, 0xa3aaabea, 0xdb6c4f15, 0xfacb4fd0,
    0xc742f442, 0xef6abbb5, 0x654f3b1d, 0x41cd2105, 0xd81e799e, 0x86854dc7,
    0xe44b476a, 0x3d816250, 0xcf62a1f2, 0x5b8d2646, 0xfc8883a0, 0xc1c7b6a3,
    0x7f1524c3, 0x69cb7492, 0x47848a0b, 0x5692b285, 0x095bbf00, 0xad19489d,
    0x1462b174, 0x23820e00, 0x58428d2a, 0x0c55f5ea, 0x1dadf43e, 0x233f7061,
    0x3372f092, 0x8d937e41, 0xd65fecf1, 0x6c223bdb, 0x7cde3759, 0xcbee7460,
    0x4085f2a7, 0xce77326e, 0xa6078084, 0x19f8509e, 0xe8efd855, 0x61d99735,
    0xa969a7aa, 0xc50c06c2, 0x5a04abfc, 0x800bcadc, 0x9e447a2e, 0xc3453484,
    0xfdd56705, 0x0e1e9ec9, 0xdb73dbd3, 0x105588cd, 0x675fda79, 0xe3674340,
    0xc5c43465, 0x713e38d8, 0x3d28f89e, 0xf16dff20, 0x153e21e7, 0x8fb03d4a,
    0xe6e39f2b, 0xdb83adf7, 0xe93d5a68, 0x948140f7, 0xf64c261c, 0x94692934,
    0x411520f7, 0x7602d4f7, 0xbcf46b2e, 0xd4a20068, 0xd4082471, 0x3320f46a,
    0x43b7d4b7, 0x500061af, 0x1e39f62e, 0x97244546, 0x14214f74, 0xbf8b8840,
    0x4d95fc1d, 0x96b591af, 0x70f4ddd3, 0x66a02f45, 0xbfbc09ec, 0x03bd9785,
    0x7fac6dd0, 0x31cb8504, 0x96eb27b3, 0x55fd3941, 0xda2547e6, 0xabca0a9a,
    0x28507825, 0x530429f4, 0x0a2c86da, 0xe9b66dfb, 0x68dc1462, 0xd7486900,
    0x680ec0a4, 0x27a18dee, 0x4f3ffea2, 0xe887ad8c, 0xb58ce006, 0x7af4d6b6,
    0xaace1e7c, 0xd3375fec, 0xce78a399, 0x406b2a42, 0x20fe9e35, 0xd9f385b9,
    0xee39d7ab, 0x3b124e8b, 0x1dc9faf7, 0x4b6d1856, 0x26a36631, 0xeae397b2,
    0x3a6efa74, 0xdd5b4332, 0x6841e7f7, 0xca7820fb, 0xfb0af54e, 0xd8feb397,
    0x454056ac, 0xba489527, 0x55533a3a, 0x20838d87, 0xfe6ba9b7, 0xd096954b,
    0x55a867bc, 0xa1159a58, 0xcca92963, 0x99e1db33, 0xa62a4a56, 0x3f3125f9,
    0x5ef47e1c, 0x9029317c, 0xfdf8e802, 0x04272f70, 0x80bb155c, 0x05282ce3,
    0x95c11548, 0xe4c66d22, 0x48c1133f, 0xc70f86dc, 0x07f9c9ee, 0x41041f0f,
    0x404779a4, 0x5d886e17, 0x325f51eb, 0xd59bc0d1, 0xf2bcc18f, 0x41113564,
    0x257b7834, 0x602a9c60, 0xdff8e8a3, 0x1f636c1b, 0x0e12b4c2, 0x02e1329e,
    0xaf664fd1, 0xcad18115, 0x6b2395e0, 0x333e92e1, 0x3b240b62, 0xeebeb922,
    0x85b2a20e, 0xe6ba0d99, 0xde720c8c, 0x2da2f728, 0xd0127845, 0x95b794fd,
    0x647d0862, 0xe7ccf5f0, 0x5449a36f, 0x877d48fa, 0xc39dfd27, 0xf33e8d1e,
    0x0a476341, 0x992eff74, 0x3a6f6eab, 0xf4f8fd37, 0xa812dc60, 0xa1ebddf8,
    0x991be14c, 0xdb6e6b0d, 0xc67b5510, 0x6d672c37, 0x2765d43b, 0xdcd0e804,
    0xf1290dc7, 0xcc00ffa3, 0xb5390f92, 0x690fed0b, 0x667b9ffb, 0xcedb7d9c,
    0xa091cf0b, 0xd9155ea3, 0xbb132f88, 0x515bad24, 0x7b9479bf, 0x763bd6eb,
    0x37392eb3, 0xcc115979, 0x8026e297, 0xf42e312d, 0x6842ada7, 0xc66a2b3b,
    0x12754ccc, 0x782ef11c, 0x6a124237, 0xb79251e7, 0x06a1bbe6, 0x4bfb6350,
    0x1a6b1018, 0x11caedfa, 0x3d25bdd8, 0xe2e1c3c9, 0x44421659, 0x0a121386,
    0xd90cec6e, 0xd5abea2a, 0x64af674e, 0xda86a85f, 0xbebfe988, 0x64e4c3fe,
    0x9dbc8057, 0xf0f7c086, 0x60787bf8, 0x6003604d, 0xd1fd8346, 0xf6381fb0,
    0x7745ae04, 0xd736fccc, 0x83426b33, 0xf01eab71, 0xb0804187, 0x3c005e5f,
    0x77a057be, 0xbde8ae24, 0x55464299, 0xbf582e61, 0x4e58f48f, 0xf2ddfda2,
    0xf474ef38, 0x8789bdc2, 0x5366f9c3, 0xc8b38e74, 0xb475f255, 0x46fcd9b9,
    0x7aeb2661, 0x8b1ddf84, 0x846a0e79, 0x915f95e2, 0x466e598e, 0x20b45770,
    0x8cd55591, 0xc902de4c, 0xb90bace1, 0xbb8205d0, 0x11a86248, 0x7574a99e,
    0xb77f19b6, 0xe0a9dc09, 0x662d09a1, 0xc4324633, 0xe85a1f02, 0x09f0be8c,
    0x4a99a025, 0x1d6efe10, 0x1ab93d1d, 0x0ba5a4df, 0xa186f20f, 0x2868f169,
    0xdcb7da83, 0x573906fe, 0xa1e2ce9b, 0x4fcd7f52, 0x50115e01, 0xa70683fa,
    0xa002b5c4, 0x0de6d027, 0x9af88c27, 0x773f8641, 0xc3604c06, 0x61a806b5,
    0xf0177a28, 0xc0f586e0, 0x006058aa, 0x30dc7d62, 0x11e69ed7, 0x2338ea63,
    0x53c2dd94, 0xc2c21634, 0xbbcbee56, 0x90bcb6de, 0xebfc7da1, 0xce591d76,
    0x6f05e409, 0x4b7c0188, 0x39720a3d, 0x7c927c24, 0x86e3725f, 0x724d9db9,
    0x1ac15bb4, 0xd39eb8fc, 0xed545578, 0x08fca5b5, 0xd83d7cd3, 0x4dad0fc4,
    0x1e50ef5e, 0xb161e6f8, 0xa28514d9, 0x6c51133c, 0x6fd5c7e7, 0x56e14ec4,
    0x362abfce, 0xddc6c837, 0xd79a3234, 0x92638212, 0x670efa8e, 0x406000e0,
    0x3a39ce37, 0xd3faf5cf, 0xabc27737, 0x5ac52d1b, 0x5cb0679e, 0x4fa33742,
    0xd3822740, 0x99bc9bbe, 0xd5118e9d, 0xbf0f7315, 0xd62d1c7e, 0xc700c47b,
    0xb78c1b6b, 0x21a19045, 0xb26eb1be, 0x6a366eb4, 0x5748ab2f, 0xbc946e79,
    0xc6a376d2, 0x6549c2c8, 0x530ff8ee, 0x468dde7d, 0xd5730a1d, 0x4cd04dc6,
    0x2939bbdb, 0xa9ba4650, 0xac9526e8, 0xbe5ee304, 0xa1fad5f0, 0x6a2d519a,
    0x63ef8ce2, 0x9a86ee22, 0xc089c2b8, 0x43242ef6, 0xa51e03aa, 0x9cf2d0a4,
    0x83c061ba, 0x9be96a4d, 0x8fe51550, 0xba645bd6, 0x2826a2f9, 0xa73a3ae1,
    0x4ba99586, 0xef5562e9, 0xc72fefd3, 0xf752f7da, 0x3f046f69, 0x77fa0a59,
    0x80e4a915, 0x87b08601, 0x9b09e6ad, 0x3b3ee593, 0xe990fd5a, 0x9e34d797,
    0x2cf0b7d9, 0x022b8b51, 0x96d5ac3a, 0x017da67d, 0xd1cf3ed6, 0x7c7d2d28,
    0x1f9f25cf, 0xadf2b89b, 0x5ad6b472, 0x5a88f54c, 0xe029ac71, 0xe019a5e6,
    0x47b0acfd, 0xed93fa9b, 0xe8d3c48d, 0x283b57cc, 0xf8d56629, 0x79132e28,
    0x785f0191, 0xed756055, 0xf7960e44, 0xe3d35e8c, 0x15056dd4, 0x88f46dba,
    0x03a16125, 0x0564f0bd, 0xc3eb9e15, 0x3c9057a2, 0x97271aec, 0xa93a072a,
    0x1b3f6d9b, 0x1e6321f5, 0xf59c66fb, 0x26dcf319, 0x7533d928, 0xb155fdf5,
    0x03563482, 0x8aba3cbb, 0x28517711, 0xc20ad9f8, 0xabcc5167, 0xccad925f,
    0x4de81751, 0x3830dc8e, 0x379d5862, 0x9320f991, 0xea7a90c2, 0xfb3e7bce,
    0x5121ce64, 0x774fbe32, 0xa8b6e37e, 0xc3293d46, 0x48de5369, 0x6413e680,
    0xa2ae0810, 0xdd6db224, 0x69852dfd, 0x09072166, 0xb39a460a, 0x6445c0dd,
    0x586cdecf, 0x1c20c8ae, 0x5bbef7dd, 0x1b588d40, 0xccd2017f, 0x6bb4e3bb,
    0xdda26a7e, 0x3a59ff45, 0x3e350a44, 0xbcb4cdd5, 0x72eacea8, 0xfa6484bb,
    0x8d6612ae, 0xbf3c6f47, 0xd29be463, 0x542f5d9e, 0xaec2771b, 0xf64e6370,
    0x740e0d8d, 0xe75b1357, 0xf8721671, 0xaf537d5d, 0x4040cb08, 0x4eb4e2cc,
    0x34d2466a, 0x0115af84, 0xe1b00428, 0x95983a1d, 0x06b89fb4, 0xce6ea048,
    0x6f3f3b82, 0x3520ab82, 0x011a1d4b, 0x277227f8, 0x611560b1, 0xe7933fdc,
    0xbb3a792b, 0x344525bd, 0xa08839e1, 0x51ce794b, 0x2f32c9b7, 0xa01fbac9,
    0xe01cc87e, 0xbcc7d1f6, 0xcf0111c3, 0xa1e8aac7, 0x1a908749, 0xd44fbd9a,
    0xd0dadecb, 0xd50ada38, 0x0339c32a, 0xc6913667, 0x8df9317c, 0xe0b12b4f,
    0xf79e59b7, 0x43f5bb3a, 0xf2d519ff, 0x27d9459c, 0xbf97222c, 0x15e6fc2a,
    0x0f91fc71, 0x9b941525, 0xfae59361, 0xceb69ceb, 0xc2a86459, 0x12baa8d1,
    0xb6c1075e, 0xe3056a0c, 0x10d25065, 0xcb03a442, 0xe0ec6e0e, 0x1698db3b,
    0x4c98a0be, 0x3278e964, 0x9f1f9532, 0xe0d392df, 0xd3a0342b, 0x8971f21e,
    0x1b0a7441, 0x4ba3348c, 0xc5be7120, 0xc37632d8, 0xdf359f8d, 0x9b992f2e,
    0xe60b6f47, 0x0fe3f11d, 0xe54cda54, 0x1edad891, 0xce6279cf, 0xcd3e7e6f,
    0x1618b166, 0xfd2c1d05, 0x848fd2c5, 0xf6fb2299, 0xf523f357, 0xa6327623,
    0x93a83531, 0x56cccd02, 0xacf08162, 0x5a75ebb5, 0x6e163697, 0x88d273cc,
    0xde966292, 0x81b949d0, 0x4c50901b, 0x71c65614, 0xe6c6c7bd, 0x327a140a,
    0x45e1d006, 0xc3f27b9a, 0xc9aa53fd, 0x62a80f00, 0xbb25bfe2, 0x35bdd2f6,
    0x71126905, 0xb2040222, 0xb6cbcf7c, 0xcd769c2b, 0x53113ec0, 0x1640e3d3,
    0x38abbd60, 0x2547adf0, 0xba38209c, 0xf746ce76, 0x77afa1c5, 0x20756060,
    0x85cbfe4e, 0x8ae88dd8, 0x7aaaf9b0, 0x4cf9aa7e, 0x1948c25c, 0x02fb8a8c,
    0x01c36ae4, 0xd6ebe1f9, 0x90d4f869, 0xa65cdea0, 0x3f09252d, 0xc208e69f,
    0xb74e6132, 0xce77e25b, 0x578fdfe3, 0x3ac372e6,
};
struct bf { u32 P[18], S[4][256]; };
#define BF_F(c, x) ((((c)->S[0][(x) >> 24] + (c)->S[1][((x) >> 16) & 0xff]) ^ (c)->S[2][((x) >> 8) & 0xff]) + (c)->S[3][(x) & 0xff])
static void bf_enc(struct bf *c, u32 *xl, u32 *xr)
{
    u32 L = *xl, R = *xr, t;
    int i;
    for (i = 0; i < 16; i++) { L ^= c->P[i]; R ^= BF_F(c, L); t = L; L = R; R = t; }
    t = L; L = R; R = t;
    R ^= c->P[16]; L ^= c->P[17];
    *xl = L; *xr = R;
}
static u32 bf_word(const unsigned char *d, size_t n, size_t *j)
{
    u32 t = 0;
    int i;
    for (i = 0; i < 4; i++, (*j)++) { if (*j >= n) *j = 0; t = (t << 8) | d[*j]; }
    return t;
}
static void bf_expand(struct bf *c, const unsigned char *data, size_t dn, const unsigned char *key, size_t kn)
{
    size_t j = 0;
    u32 l = 0, r = 0;
    int i, k;
    for (i = 0; i < 18; i++) c->P[i] ^= bf_word(key, kn, &j);
    j = 0;
    for (i = 0; i < 18; i += 2) {
        if (data) { l ^= bf_word(data, dn, &j); r ^= bf_word(data, dn, &j); }
        bf_enc(c, &l, &r); c->P[i] = l; c->P[i + 1] = r;
    }
    for (i = 0; i < 4; i++)
        for (k = 0; k < 256; k += 2) {
            if (data) { l ^= bf_word(data, dn, &j); r ^= bf_word(data, dn, &j); }
            bf_enc(c, &l, &r); c->S[i][k] = l; c->S[i][k + 1] = r;
        }
}
static const char bf_b64[] = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
static void bf_encode(char *o, const unsigned char *p, size_t n)
{
    const unsigned char *e = p + n;
    while (p < e) {
        unsigned c1 = *p++, c2;
        *o++ = bf_b64[c1 >> 2];
        c1 = (c1 & 3) << 4;
        if (p >= e) { *o++ = bf_b64[c1]; break; }
        c2 = *p++;
        *o++ = bf_b64[c1 | (c2 >> 4)];
        c1 = (c2 & 0x0f) << 2;
        if (p >= e) { *o++ = bf_b64[c1]; break; }
        c2 = *p++;
        *o++ = bf_b64[c1 | (c2 >> 6)];
        *o++ = bf_b64[c2 & 0x3f];
    }
    *o = 0;
}
static int bf_val(int c) { const char *p = c ? strchr(bf_b64, c) : NULL; return p ? (int)(p - bf_b64) : -1; }
static int bf_decode(unsigned char *d, size_t n, const char *s)
{
    size_t k = 0;
    while (k < n) {
        int c1 = bf_val((unsigned char)s[0]), c2 = bf_val((unsigned char)s[1]), c3, c4;
        if (c1 < 0 || c2 < 0) return -1;
        d[k++] = (unsigned char)((c1 << 2) | ((c2 & 0x30) >> 4));
        if (k >= n) break;
        if ((c3 = bf_val((unsigned char)s[2])) < 0) return -1;
        d[k++] = (unsigned char)(((c2 & 0x0f) << 4) | ((c3 & 0x3c) >> 2));
        if (k >= n) break;
        if ((c4 = bf_val((unsigned char)s[3])) < 0) return -1;
        d[k++] = (unsigned char)(((c3 & 0x03) << 6) | c4);
        s += 4;
    }
    return 0;
}
static char *bcrypt_crypt(const char *key, const char *setting, char *out, size_t outsz)
{
    static const unsigned char magic[] = "OrpheanBeholderScryDoubt";
    unsigned char salt[16], ct[24];
    u32 cd[6];
    struct bf *c;
    size_t kl = strlen(key), j = 0;
    unsigned long rounds, k;
    int i, cost;
    char minor = setting[2];
    if (minor != 'a' && minor != 'b' && minor != 'y') return NULL;
    if (setting[3] != '$' || !isdigit((unsigned char)setting[4]) || !isdigit((unsigned char)setting[5]) || setting[6] != '$') return NULL;
    cost = (setting[4] - '0') * 10 + setting[5] - '0';
    if (cost < 4 || cost > 31 || strlen(setting + 7) < 22 || bf_decode(salt, 16, setting + 7)) return NULL;
    if (outsz < 61) return NULL;
    if (kl > 72) kl = 72;
    kl++;   /* with the NUL */
    c = malloc(sizeof *c);
    if (!c) return NULL;
    memcpy(c->P, bf_init, sizeof c->P);
    memcpy(c->S, bf_init + 18, sizeof c->S);
    bf_expand(c, salt, 16, (const unsigned char *)key, kl);
    rounds = 1UL << cost;
    for (k = 0; k < rounds; k++) {
        bf_expand(c, NULL, 0, (const unsigned char *)key, kl);
        bf_expand(c, NULL, 0, salt, 16);
    }
    for (i = 0; i < 6; i++) cd[i] = bf_word(magic, 24, &j);
    for (k = 0; k < 64; k++) for (i = 0; i < 6; i += 2) bf_enc(c, &cd[i], &cd[i + 1]);
    for (i = 0; i < 6; i++) { ct[4 * i] = cd[i] >> 24; ct[4 * i + 1] = cd[i] >> 16; ct[4 * i + 2] = cd[i] >> 8; ct[4 * i + 3] = cd[i]; }
    memcpy(out, setting, 7);
    bf_encode(out + 7, salt, 16);
    bf_encode(out + 7 + 22, ct, 23);
    wipe(c, sizeof *c); free(c); wipe(ct, sizeof ct); wipe(cd, sizeof cd);
    return out;
}

/* the hash of key made the way setting says; NULL for an unknown or broken setting */
static char *pw_crypt(const char *key, const char *setting, char *out, size_t outsz)
{
    if (setting[0] != '$' || !setting[1] || setting[2] != '$') {
        if (setting[0] == '$' && setting[1] == '2' && setting[2] && setting[3] == '$') return bcrypt_crypt(key, setting, out, outsz);
        return NULL;
    }
    switch (setting[1]) {
    case 'y': return yescrypt_crypt(key, setting, out, outsz);
    case '5': case '6': return sha_crypt(key, setting, out, outsz);
    }
    return NULL;
}

/* ---- doas.conf ---- */

#define O_NOPASS 1
#define O_PERSIST 2
#define O_KEEPENV 4
#define O_NOLOG 8
struct rule {
    int permit, opts;
    char *ident, *target, *cmd;
    char **args; int nargs, hasargs;
    char **env; int nenv;
    const char *file; int line;
};
static struct rule *rules;
static int nrules;

struct cfg { const char *file; const char *p, *end; int line, err; };
enum { T_EOF, T_NL, T_LB, T_RB, T_STR, T_PERMIT, T_DENY, T_AS, T_CMD, T_ARGS, T_NOPASS, T_NOLOG, T_PERSIST, T_KEEPENV, T_SETENV };
static const char *const kwords[] = { "permit", "deny", "as", "cmd", "args", "nopass", "nolog", "persist", "keepenv", "setenv" };

static void cfg_error(struct cfg *c, const char *msg)
{
    if (!c->err) fprintf(stderr, "doas: %s:%d: %s\n", c->file, c->line, msg);
    c->err = 1;
}
/* the next token, as OpenBSD's parse.y reads them: words with "quotes" and \escapes, { } and newlines */
static int cfg_token(struct cfg *c, char **str)
{
    char buf[1024];
    size_t n;
    int quotes, escape, nonkw, c0, i;
repeat:
    while (c->p < c->end && (*c->p == ' ' || *c->p == '\t')) c->p++;
    if (c->p >= c->end) return T_EOF;
    c0 = (unsigned char)*c->p;
    if (c0 == '\n') { c->p++; c->line++; return T_NL; }
    if (c0 == '{') { c->p++; return T_LB; }
    if (c0 == '}') { c->p++; return T_RB; }
    if (c0 == '#') {
        while (c->p < c->end && *c->p != '\n') c->p++;
        goto repeat;
    }
    n = 0; quotes = escape = nonkw = 0;
    for (;;) {
        int ch = c->p < c->end ? (unsigned char)*c->p : -1;
        if (ch == 0) { cfg_error(c, "NUL character"); c->p++; continue; }
        if (ch == '\\') {
            escape = !escape;
            c->p++;
            if (escape) continue;
        } else if (ch == '\n') {
            if (quotes) { cfg_error(c, "unterminated quotes"); }
            if (escape) { nonkw = 1; escape = 0; c->p++; c->line++; continue; }
            break;
        } else if (ch < 0) {
            if (escape) cfg_error(c, "unterminated escape");
            if (quotes) cfg_error(c, "unterminated quotes");
            break;
        } else if ((ch == '{' || ch == '}' || ch == '#' || ch == ' ' || ch == '\t') && !escape && !quotes) break;
        else if (ch == '"' && !escape) {
            quotes = !quotes;
            if (quotes) nonkw = 1;
            c->p++;
            continue;
        } else c->p++;
        if (n + 1 >= sizeof buf) { cfg_error(c, "too long line"); n = 0; }
        buf[n++] = (char)ch;
        escape = 0;
    }
    buf[n] = 0;
    if (!n && !nonkw) goto repeat;
    if (!nonkw) for (i = 0; i < 10; i++) if (!strcmp(buf, kwords[i])) return T_PERMIT + i;
    *str = strdup(buf);
    return T_STR;
}
static int cfg_parse(const char *file, const char *text, size_t len)
{
    struct cfg c = { file, text, text + len, 1, 0 };
    for (;;) {
        char *s = NULL;
        int t = cfg_token(&c, &s);
        struct rule r;
        if (t == T_EOF) break;
        if (t == T_NL) continue;
        memset(&r, 0, sizeof r);
        r.file = file; r.line = c.line;
        if (t == T_PERMIT) r.permit = 1;
        else if (t != T_DENY) { cfg_error(&c, "syntax error"); goto skip; }
        for (;;) {   /* options, then the identity */
            t = cfg_token(&c, &s);
            if (t == T_NOPASS) r.opts |= O_NOPASS;
            else if (t == T_PERSIST) r.opts |= O_PERSIST;
            else if (t == T_KEEPENV) r.opts |= O_KEEPENV;
            else if (t == T_NOLOG) r.opts |= O_NOLOG;
            else if (t == T_SETENV) {
                if (cfg_token(&c, &s) != T_LB) { cfg_error(&c, "syntax error"); goto skip; }
                for (;;) {
                    t = cfg_token(&c, &s);
                    if (t == T_RB) break;
                    if (t == T_NL) continue;
                    if (t != T_STR) { cfg_error(&c, "syntax error"); goto skip; }
                    r.env = realloc(r.env, (r.nenv + 1) * sizeof *r.env);
                    r.env[r.nenv++] = s;
                }
            } else break;
            if (!r.permit) { cfg_error(&c, "deny takes no options"); goto skip; }
        }
        if ((r.opts & O_NOPASS) && (r.opts & O_PERSIST)) { cfg_error(&c, "can't combine nopass and persist"); goto skip; }
        if (t != T_STR) { cfg_error(&c, "syntax error"); goto skip; }
        r.ident = s;
        t = cfg_token(&c, &s);
        if (t == T_AS) {
            if (cfg_token(&c, &s) != T_STR) { cfg_error(&c, "syntax error"); goto skip; }
            r.target = s;
            t = cfg_token(&c, &s);
        }
        if (t == T_CMD) {
            if (cfg_token(&c, &s) != T_STR) { cfg_error(&c, "syntax error"); goto skip; }
            r.cmd = s;
            t = cfg_token(&c, &s);
            if (t == T_ARGS) {
                r.hasargs = 1;
                while ((t = cfg_token(&c, &s)) == T_STR) { r.args = realloc(r.args, (r.nargs + 1) * sizeof *r.args); r.args[r.nargs++] = s; }
            }
        }
        if (t != T_NL && t != T_EOF) { cfg_error(&c, "syntax error"); goto skip; }
        rules = realloc(rules, (nrules + 1) * sizeof *rules);
        rules[nrules++] = r;
        if (t == T_EOF) break;
        continue;
    skip:
        while (t != T_NL && t != T_EOF) t = cfg_token(&c, &s);
        if (t == T_EOF) break;
    }
    return c.err ? -1 : 0;
}
/* a config file: owned by root:root, a regular file nobody else can write, no links */
static char *cfg_read(const char *path, int strict, size_t *len, int *missing)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    char *buf;
    size_t n = 0, cap;
    *missing = 0;
    if (fd < 0) { if (errno == ENOENT) *missing = 1; else fprintf(stderr, "doas: %s: %s\n", path, strerror(errno)); return NULL; }
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) { fprintf(stderr, "doas: %s: not a regular file\n", path); close(fd); return NULL; }
    if (strict) {
        unsigned m = st.st_mode & 07777;
        if (st.st_uid != 0 || st.st_gid != 0) { fprintf(stderr, "doas: %s: not owned by root:root\n", path); close(fd); return NULL; }
        if (m != 0600 && m != 0640 && m != 0400 && m != 0440) { fprintf(stderr, "doas: %s: mode %04o, wants 0600 or 0640\n", path, m); close(fd); return NULL; }
    }
    if (st.st_size > 1 << 20) { fprintf(stderr, "doas: %s: too big\n", path); close(fd); return NULL; }
    cap = (size_t)st.st_size + 1;
    buf = malloc(cap);
    for (;;) {
        ssize_t r;
        if (n + 1 >= cap) { cap *= 2; buf = realloc(buf, cap); }
        r = read(fd, buf + n, cap - n - 1);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        n += r;
    }
    close(fd);
    buf[n] = 0;
    *len = n;
    return buf;
}
static int name_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }
/* /etc/doas.conf, then the .conf files of /etc/doas.d in order; at least one of them */
static int load_config(void)
{
    size_t len;
    int missing, any = 0;
    char *t = cfg_read(DOAS_CONF, 1, &len, &missing);
    if (t) { any = 1; if (cfg_parse(DOAS_CONF, t, len) < 0) return -1; }
    else if (!missing) return -1;
    {
        int dfd = open(DOAS_CONFD, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        struct stat st;
        if (dfd >= 0) {
            DIR *d;
            struct dirent *e;
            char **names = NULL;
            int nn = 0, i;
            if (fstat(dfd, &st) < 0 || st.st_uid != 0 || (st.st_mode & 022)) { fprintf(stderr, "doas: %s: must be root's and not writable by others\n", DOAS_CONFD); close(dfd); return -1; }
            close(dfd);
            if ((d = opendir(DOAS_CONFD))) {
                while ((e = readdir(d))) {
                    size_t l = strlen(e->d_name);
                    if (e->d_name[0] == '.' || l < 6 || strcmp(e->d_name + l - 5, ".conf")) continue;
                    names = realloc(names, (nn + 1) * sizeof *names);
                    names[nn++] = strdup(e->d_name);
                }
                closedir(d);
            }
            if (nn) qsort(names, nn, sizeof *names, name_cmp);
            for (i = 0; i < nn; i++) {
                char *p = malloc(strlen(DOAS_CONFD) + strlen(names[i]) + 2);
                sprintf(p, "%s/%s", DOAS_CONFD, names[i]);
                if (!(t = cfg_read(p, 1, &len, &missing))) { if (!missing) return -1; continue; }
                any = 1;
                if (cfg_parse(p, t, len) < 0) return -1;
            }
        }
    }
    if (!any) { fprintf(stderr, "doas: no %s\n", DOAS_CONF); return -1; }
    return 0;
}

/* ---- users and groups ---- */

struct user { char *name, *dir, *shell, *passwd; uid_t uid; gid_t gid; };
static int user_from(struct passwd *pw, struct user *u)
{
    if (!pw) return -1;
    u->name = strdup(pw->pw_name); u->dir = strdup(pw->pw_dir); u->shell = strdup(pw->pw_shell && *pw->pw_shell ? pw->pw_shell : "/bin/sh");
    u->passwd = strdup(pw->pw_passwd ? pw->pw_passwd : "");
    u->uid = pw->pw_uid; u->gid = pw->pw_gid;
    return 0;
}
static int parse_id(const char *s, unsigned long *out)
{
    char *e;
    if (!*s || !isdigit((unsigned char)*s)) return -1;
    *out = strtoul(s, &e, 10);
    return *e || *out > 0xfffffffeUL ? -1 : 0;
}
static int user_by(const char *s, struct user *u)
{
    unsigned long id;
    if (!user_from(getpwnam(s), u)) return 0;
    if (!parse_id(s, &id)) return user_from(getpwuid((uid_t)id), u);
    return -1;
}
/* every group with name as a member, and its own: what initgroups gives */
static gid_t *groups_of(const char *name, gid_t gid, int *n)
{
    size_t len;
    int missing, k;
    gid_t *g = malloc(sizeof *g);
    char *t = NULL, *line, *next;
    *n = 0;
    g[(*n)++] = gid;
    {
        int fd = open("/etc/group", O_RDONLY | O_CLOEXEC);
        struct stat st;
        (void)missing;
        if (fd >= 0 && fstat(fd, &st) == 0) {
            t = malloc((size_t)st.st_size + 1);
            len = 0;
            for (;;) { ssize_t r = read(fd, t + len, (size_t)st.st_size - len); if (r <= 0) break; len += r; if (len >= (size_t)st.st_size) break; }
            t[len] = 0;
        }
        if (fd >= 0) close(fd);
    }
    if (!t) return g;
    for (line = t; line && *line; line = next) {
        char *f[4], *mem, *m;
        int i;
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        for (i = 0, f[0] = line; i < 3; i++) { char *c = strchr(f[i], ':'); if (!c) break; *c = 0; f[i + 1] = c + 1; }
        if (i < 3) continue;
        mem = f[3];
        for (m = strtok(mem, ","); m; m = strtok(NULL, ",")) {
            if (strcmp(m, name)) continue;
            {
                unsigned long id;
                if (parse_id(f[2], &id)) break;
                for (k = 0; k < *n; k++) if (g[k] == (gid_t)id) break;
                if (k == *n) { g = realloc(g, (*n + 1) * sizeof *g); g[(*n)++] = (gid_t)id; }
            }
            break;
        }
    }
    free(t);
    return g;
}

/* ---- rules ---- */

static int ident_matches(const char *ident, uid_t uid, gid_t *groups, int ng)
{
    unsigned long id;
    int i;
    if (ident[0] == ':') {
        struct group *gr = getgrnam(ident + 1);
        gid_t want;
        if (gr) want = gr->gr_gid;
        else if (!parse_id(ident + 1, &id)) want = (gid_t)id;
        else return 0;
        for (i = 0; i < ng; i++) if (groups[i] == want) return 1;
        return 0;
    }
    {
        struct passwd *pw = getpwnam(ident);
        if (pw) return pw->pw_uid == uid;
        return !parse_id(ident, &id) && (uid_t)id == uid;
    }
}
static int target_matches(const char *target, uid_t t)
{
    struct passwd *pw;
    unsigned long id;
    if (!target) target = "root";
    if ((pw = getpwnam(target))) return pw->pw_uid == t;
    return !parse_id(target, &id) && (uid_t)id == t;
}
/* the last rule that matches decides */
static struct rule *match(uid_t uid, gid_t *groups, int ng, uid_t target, const char *cmd, char **args, int nargs)
{
    struct rule *last = NULL;
    int i, k;
    for (i = 0; i < nrules; i++) {
        struct rule *r = &rules[i];
        if (!ident_matches(r->ident, uid, groups, ng)) continue;
        if (!target_matches(r->target, target)) continue;
        if (r->cmd) {
            if (strcmp(r->cmd, cmd)) continue;
            if (r->hasargs) {
                if (r->nargs != nargs) continue;
                for (k = 0; k < nargs; k++) if (strcmp(r->args[k], args[k])) break;
                if (k < nargs) continue;
            }
        }
        last = r;
    }
    return last;
}

/* ---- log ---- */

static void dlog(int pri, const char *fmt, ...)
{
    char msg[1024], line[1200];
    struct sockaddr_un sa;
    va_list ap;
    int fd, n;
    va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); va_end(ap);
    n = snprintf(line, sizeof line, "<%d>doas[%d]: %s", (10 << 3) | pri, (int)getpid(), msg);   /* authpriv */
    if ((fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0)) < 0) return;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    strcpy(sa.sun_path, DOAS_LOG);
    sendto(fd, line, n, 0, (struct sockaddr *)&sa, sizeof sa);
    close(fd);
}

/* ---- persist: a timestamp in /run/doas for this terminal's session ---- */

static int ts_name(char *out, size_t n, uid_t uid)
{
    char buf[1024], path[64], *p;
    unsigned long tty = 0;
    unsigned long long start = 0;
    pid_t sid = getsid(0);
    int fd, i;
    ssize_t r;
    /* the controlling terminal: field 7 of /proc/self/stat */
    if ((fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC)) < 0) return -1;
    r = read(fd, buf, sizeof buf - 1); close(fd);
    if (r <= 0) return -1;
    buf[r] = 0;
    if (!(p = strrchr(buf, ')'))) return -1;
    for (i = 2; i < 7 && p; i++) p = strchr(p + 1, ' ');
    if (!p) return -1;
    tty = strtoul(p + 1, NULL, 10);
    if (!tty || sid <= 0) return -1;
    /* when the session leader started, so a new session with the same number is another session */
    snprintf(path, sizeof path, "/proc/%d/stat", (int)sid);
    if ((fd = open(path, O_RDONLY | O_CLOEXEC)) < 0) return -1;
    r = read(fd, buf, sizeof buf - 1); close(fd);
    if (r <= 0) return -1;
    buf[r] = 0;
    if (!(p = strrchr(buf, ')'))) return -1;
    for (i = 2; i < 22 && p; i++) p = strchr(p + 1, ' ');
    if (!p) return -1;
    start = strtoull(p + 1, NULL, 10);
    snprintf(out, n, "%u-%lu-%d-%llu", (unsigned)uid, tty, (int)sid, start);
    return 0;
}
static int boot_id(char *out)
{
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    ssize_t r;
    if (fd < 0) return -1;
    r = read(fd, out, 36); close(fd);
    if (r != 36) return -1;
    out[36] = 0;
    return 0;
}
static long long boottime(void) { struct timespec ts; if (clock_gettime(CLOCK_BOOTTIME, &ts) < 0) return -1; return ts.tv_sec; }
static int ts_dir(void)
{
    struct stat st;
    int fd;
    if (mkdir(DOAS_TSDIR, 0700) < 0 && errno != EEXIST) return -1;
    if ((fd = open(DOAS_TSDIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0) return -1;
    if (fstat(fd, &st) < 0 || st.st_uid != 0 || (st.st_mode & 077)) { close(fd); return -1; }
    return fd;
}
static int ts_valid(uid_t uid)
{
    char name[128], b[96], id[37];
    int dfd, fd, ok = 0;
    struct stat st;
    if (ts_name(name, sizeof name, uid) < 0 || boot_id(id) < 0 || (dfd = ts_dir()) < 0) return 0;
    fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(dfd);
    if (fd < 0) return 0;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 077)) {
        ssize_t r = read(fd, b, sizeof b - 1);
        if (r > 37) {
            long long t, now = boottime();
            b[r] = 0;
            t = strtoll(b + 37, NULL, 10);
            if (!strncmp(b, id, 36) && b[36] == ' ' && now >= t && now - t < DOAS_PERSIST_SECS) ok = 1;
        }
    }
    close(fd);
    return ok;
}
static void ts_set(uid_t uid)
{
    char name[128], tmp[160], id[37], b[96];
    int dfd, fd, n;
    if (ts_name(name, sizeof name, uid) < 0 || boot_id(id) < 0 || (dfd = ts_dir()) < 0) return;
    snprintf(tmp, sizeof tmp, ".%s.%d", name, (int)getpid());
    fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
        n = snprintf(b, sizeof b, "%s %lld\n", id, boottime());
        if (write(fd, b, n) == n && renameat(dfd, tmp, dfd, name) == 0) ;
        else unlinkat(dfd, tmp, 0);
        close(fd);
    }
    close(dfd);
}
static void ts_clear(uid_t uid)
{
    char name[128];
    int dfd;
    if (ts_name(name, sizeof name, uid) < 0 || (dfd = ts_dir()) < 0) return;
    unlinkat(dfd, name, 0);
    close(dfd);
}

/* ---- the password ---- */

static volatile int got_sig;
static void on_sig(int s) { got_sig = s; }
static char *read_password(const char *prompt)
{
    struct termios old, t;
    struct sigaction sa, o[5];
    static const int sigs[5] = { SIGINT, SIGHUP, SIGQUIT, SIGTERM, SIGTSTP };
    char *buf = malloc(1024);
    size_t n = 0;
    int fd = open("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC), i, echo_off = 0;
    if (fd < 0) { free(buf); return NULL; }
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sig;
    for (i = 0; i < 5; i++) sigaction(sigs[i], &sa, &o[i]);
    if (tcgetattr(fd, &old) == 0) { t = old; t.c_lflag &= ~(ECHO | ECHONL); t.c_lflag |= ICANON; tcsetattr(fd, TCSAFLUSH, &t); echo_off = 1; }
    write(fd, prompt, strlen(prompt));
    for (;;) {
        char c;
        ssize_t r = read(fd, &c, 1);
        if (r < 0 && errno == EINTR && !got_sig) continue;
        if (r <= 0 || got_sig || c == '\n' || c == '\r') break;
        if (n < 1023) buf[n++] = c;
    }
    buf[n] = 0;
    if (echo_off) tcsetattr(fd, TCSAFLUSH, &old);
    write(fd, "\n", 1);
    close(fd);
    for (i = 0; i < 5; i++) sigaction(sigs[i], &o[i], NULL);
    if (got_sig) { wipe(buf, 1024); free(buf); kill(getpid(), got_sig); _exit(1); }
    return buf;
}
/* the hash of the user's password: /etc/shadow, or passwd when there is none */
static char *stored_hash(struct user *u)
{
    int fd = open(DOAS_SHADOW, O_RDONLY | O_CLOEXEC);
    char *res = NULL;
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_size < (1 << 24)) {
            char *t = malloc((size_t)st.st_size + 1), *line, *next;
            size_t len = 0;
            for (;;) { ssize_t r = read(fd, t + len, (size_t)st.st_size - len); if (r <= 0) break; len += r; if (len >= (size_t)st.st_size) break; }
            t[len] = 0;
            for (line = t; line && *line; line = next) {
                char *c1, *c2;
                next = strchr(line, '\n');
                if (next) *next++ = 0;
                if (!(c1 = strchr(line, ':'))) continue;
                *c1 = 0;
                if (strcmp(line, u->name)) continue;
                if ((c2 = strchr(c1 + 1, ':'))) *c2 = 0;
                res = strdup(c1 + 1);
                break;
            }
            wipe(t, len); free(t);
        }
        close(fd);
    }
    if (!res && u->passwd[0] == '$') res = strdup(u->passwd);
    return res;
}
static int authenticate(struct user *u)
{
    char prompt[160], host[65], out[256], *pw, *hash, *h;
    int ok = 0;
    size_t a, b, i;
    unsigned char diff = 0;
    if (gethostname(host, sizeof host) < 0) strcpy(host, "?");
    host[sizeof host - 1] = 0;
    host[strcspn(host, ".")] = 0;
    snprintf(prompt, sizeof prompt, "doas (%.32s@%.32s) password: ", u->name, host);
    if (!(pw = read_password(prompt))) return -1;
    hash = stored_hash(u);
    /* a locked account (! or *), or no password at all: no way in */
    if (hash && hash[0] == '$' && (h = pw_crypt(pw, hash, out, sizeof out))) {
        a = strlen(h); b = strlen(hash);
        diff = a != b;
        for (i = 0; i < a && i < b; i++) diff |= (unsigned char)(h[i] ^ hash[i]);
        ok = !diff;
    }
    wipe(pw, strlen(pw)); free(pw);
    wipe(out, sizeof out);
    if (hash) { wipe(hash, strlen(hash)); free(hash); }
    return ok;
}

/* ---- the environment of the command ---- */

struct env { char **v; int n; };
static void env_set(struct env *e, const char *name, const char *val)
{
    size_t l = strlen(name);
    int i;
    char *s;
    if (!val) return;
    s = malloc(l + strlen(val) + 2);
    sprintf(s, "%s=%s", name, val);
    for (i = 0; i < e->n; i++) if (!strncmp(e->v[i], name, l) && e->v[i][l] == '=') { e->v[i] = s; return; }
    e->v = realloc(e->v, (e->n + 2) * sizeof *e->v);
    e->v[e->n++] = s; e->v[e->n] = NULL;
}
static void env_unset(struct env *e, const char *name)
{
    size_t l = strlen(name);
    int i;
    for (i = 0; i < e->n; i++) if (!strncmp(e->v[i], name, l) && e->v[i][l] == '=') { e->v[i] = e->v[--e->n]; e->v[e->n] = NULL; return; }
}
static char **make_env(struct rule *r, struct user *me, struct user *t, const char *userpath)
{
    struct env e = { NULL, 0 };
    static const char *const keep[] = { "DISPLAY", "WAYLAND_DISPLAY", "TERM", NULL };
    int i;
    e.v = calloc(1, sizeof *e.v);
    if (r->opts & O_KEEPENV) {
        for (i = 0; environ[i]; i++) {
            char *eq = strchr(environ[i], '=');
            if (eq) { char *n = strndup(environ[i], eq - environ[i]); env_set(&e, n, eq + 1); free(n); }
        }
    }
    for (i = 0; keep[i]; i++) env_set(&e, keep[i], getenv(keep[i]));
    /* a rule limited to one command gets the safe PATH: the user's could run their programs as the target */
    if (r->cmd) env_set(&e, "PATH", DOAS_SAFEPATH);
    else env_set(&e, "PATH", userpath && *userpath ? userpath : DOAS_SAFEPATH);
    env_set(&e, "DOAS_USER", me->name);
    env_set(&e, "HOME", t->dir);
    env_set(&e, "LOGNAME", t->name);
    env_set(&e, "USER", t->name);
    env_set(&e, "SHELL", t->shell);
    for (i = 0; i < r->nenv; i++) {
        const char *s = r->env[i], *eq = strchr(s, '=');
        if (s[0] == '-') { env_unset(&e, s + 1); continue; }
        if (!eq) { env_set(&e, s, getenv(s)); if (!getenv(s)) env_unset(&e, s); continue; }
        {
            char *name = strndup(s, eq - s);
            const char *val = eq + 1;
            if (val[0] == '$') { val = getenv(val + 1); if (!val) { env_unset(&e, name); free(name); continue; } }
            env_set(&e, name, val);
            free(name);
        }
    }
    return e.v;
}

/* ---- main ---- */

static __attribute__((noreturn)) void usage(void)
{
    fprintf(stderr, "usage: doas [-Lns] [-C config] [-u user] command [arg ...]\n");
    exit(1);
}
static int find_exec(const char *cmd, const char *path, char *out, size_t n)
{
    const char *p, *e;
    if (strchr(cmd, '/')) { snprintf(out, n, "%s", cmd); return 0; }
    for (p = path;; p = e + 1) {
        struct stat st;
        e = strchr(p, ':'); if (!e) e = p + strlen(p);
        if (e > p) {
            snprintf(out, n, "%.*s/%s", (int)(e - p), p, cmd);
            if (stat(out, &st) == 0 && S_ISREG(st.st_mode) && access(out, X_OK) == 0) return 0;
        }
        if (!*e) break;
    }
    return -1;
}

int main(int argc, char **argv)
{
    const char *conf = NULL, *target_name = "root", *userpath;
    int sflag = 0, nflag = 0, Lflag = 0, i, ng, nargs;
    uid_t uid = getuid();
    gid_t gid = getgid(), groups[256], *tgroups;
    struct user me, target;
    struct rule *r;
    char **cmdargv, path[4096], cwd[4096];
    char *shargv[2];
    mode_t mask;

    /* 0, 1 and 2 open: nothing of ours may land on them */
    for (i = 0; i < 3; i++) if (fcntl(i, F_GETFD, 0) < 0) { int fd = open("/dev/null", O_RDWR); if (fd != i) _exit(1); }

    for (i = 1; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        const char *a = argv[i] + 1;
        if (!strcmp(argv[i], "--")) { i++; break; }
        for (; *a; a++) {
            switch (*a) {
            case 'C': case 'u': {
                const char *v = a[1] ? a + 1 : (i + 1 < argc ? argv[++i] : NULL);
                if (!v) usage();
                if (*a == 'C') conf = v; else target_name = v;
                goto nextarg;
            }
            case 'L': Lflag = 1; break;
            case 'n': nflag = 1; break;
            case 's': sflag = 1; break;
            default: usage();
            }
        }
    nextarg:;
    }
    cmdargv = argv + i;
    nargs = argc - i;

    if (conf && (sflag || Lflag || nflag)) usage();
    if (conf) {
        /* only check: as the user, so this reads nothing the user could not */
        size_t len;
        int missing;
        char *t;
        if (setresgid(gid, gid, gid) < 0 || setresuid(uid, uid, uid) < 0) { fprintf(stderr, "doas: cannot drop privileges\n"); return 1; }
        if (!(t = cfg_read(conf, 0, &len, &missing))) { if (missing) fprintf(stderr, "doas: %s: %s\n", conf, strerror(ENOENT)); return 1; }
        if (cfg_parse(conf, t, len) < 0) return 1;
        if (!nargs) return 0;
        if (user_by(target_name, &target) < 0) { fprintf(stderr, "doas: unknown user %s\n", target_name); return 1; }
        ng = getgroups(255, groups);
        if (ng < 0) ng = 0;
        groups[ng++] = gid;
        r = match(uid, groups, ng, target.uid, cmdargv[0], cmdargv + 1, nargs - 1);
        if (r && r->permit) { printf("permit%s\n", (r->opts & O_NOPASS) ? " nopass" : ""); return 0; }
        printf("deny\n");
        return 1;
    }

    if (geteuid() != 0) { fprintf(stderr, "doas: not installed setuid root\n"); return 1; }
    if (setresgid(-1, 0, -1) < 0) { fprintf(stderr, "doas: cannot take group root\n"); return 1; }   /* what we make is root:root */
    if (user_from(getpwuid(uid), &me) < 0) { fprintf(stderr, "doas: who are you?\n"); return 1; }
    if (Lflag) { if (nargs || sflag) usage(); ts_clear(uid); return 0; }
    if (sflag) {
        const char *sh = getenv("SHELL");
        if (nargs) usage();
        shargv[0] = (char *)(sh && *sh ? sh : me.shell); shargv[1] = NULL;
        cmdargv = shargv; nargs = 1;
    }
    if (!nargs) usage();
    if (user_by(target_name, &target) < 0) { fprintf(stderr, "doas: unknown user %s\n", target_name); return 1; }
    if (load_config() < 0) return 1;

    ng = getgroups(255, groups);
    if (ng < 0) ng = 0;
    groups[ng++] = gid;
    r = match(uid, groups, ng, target.uid, cmdargv[0], cmdargv + 1, nargs - 1);
    if (!r || !r->permit) {
        dlog(5, "command not permitted for %s: %s", me.name, cmdargv[0]);
        fprintf(stderr, "doas: Operation not permitted\n");
        return 1;
    }
    if (!(r->opts & O_NOPASS)) {
        int persisted = (r->opts & O_PERSIST) && ts_valid(uid);
        if (!persisted) {
            if (nflag) { fprintf(stderr, "doas: Authentication required\n"); return 1; }
            int a = authenticate(&me);
            if (a < 0) { fprintf(stderr, "doas: a tty is required\n"); return 1; }
            if (!a) {
                dlog(5, "failed auth for %s", me.name);
                sleep(2);
                fprintf(stderr, "doas: Authentication failed\n");
                return 1;
            }
            if (r->opts & O_PERSIST) ts_set(uid);
        }
    }
    userpath = getenv("PATH");
    {
        char **envp = make_env(r, &me, &target, userpath);
        const char *lookpath = r->cmd ? DOAS_SAFEPATH : (userpath && *userpath ? userpath : DOAS_SAFEPATH);
        if (!getcwd(cwd, sizeof cwd)) strcpy(cwd, "(failed)");
        if (!(r->opts & O_NOLOG)) {
            char line[512];
            size_t k = 0;
            int a;
            line[0] = 0;
            for (a = 0; a < nargs && k < sizeof line - 2; a++) k += snprintf(line + k, sizeof line - k, "%s%s", a ? " " : "", cmdargv[a]);
            dlog(6, "%s ran command %s as %s from %s", me.name, line, target.name, cwd);
        }
        /* become the target: groups, then the group, then the user, and check it took */
        tgroups = groups_of(target.name, target.gid, &ng);
        if (setgroups(ng, tgroups) < 0 || setresgid(target.gid, target.gid, target.gid) < 0 || setresuid(target.uid, target.uid, target.uid) < 0) {
            fprintf(stderr, "doas: cannot become %s: %s\n", target.name, strerror(errno));
            return 1;
        }
        if (getuid() != target.uid || geteuid() != target.uid || getgid() != target.gid || getegid() != target.gid) { fprintf(stderr, "doas: cannot become %s\n", target.name); return 1; }
        if (target.uid != 0 && (setresuid(0, 0, 0) == 0)) { fprintf(stderr, "doas: privileges were not dropped\n"); return 1; }
        mask = umask(0); umask(mask);
        if (find_exec(cmdargv[0], lookpath, path, sizeof path) < 0) { fprintf(stderr, "doas: %s: command not found\n", cmdargv[0]); return 1; }
        execve(path, cmdargv, envp);
        fprintf(stderr, "doas: %s: %s\n", cmdargv[0], strerror(errno));
        return errno == ENOENT ? 127 : 126;
    }
}
