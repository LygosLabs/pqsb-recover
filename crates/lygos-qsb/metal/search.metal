/* search.metal: the Quantum Vault search loop on an Apple GPU, for the jobs of lygos-qsb (crates/lygos-qsb/src/job.rs,
 * docs/business-logic/quantum-vault-search.md) and the table Rust derives from them (src/gpu.rs,
 * docs/business-logic/quantum-vault-gpu.md).
 *
 *   lqsb_pins            mode 1, pins nonce: `stride` consecutive nonces a thread
 *   lqsb_legacy_nonce    mode 2, legacy nonce: `stride` consecutive nonces a thread
 *   lqsb_subset_<P>      mode 3, legacy subset with P deletions: `run` consecutive ranks a thread
 *   lqsb_pins_aligned    mode 4, pins fresh-aligned (dev): `stride` consecutive AES nonces a thread
 *   lqsb_pins_epoch      mode 5, pins two-level epoch (dev): `stride` consecutive nLockTimes a thread
 *   lqsb_table_version   writes the table layout version this source reads
 *
 * buffer(0) / buffer(5): the job's bytes as Rust wrote them (device for divergent reads, constant for uniform reads).
 * buffer(1) / buffer(6): the table (device for divergent reads like the filter/bw, constant for uniform descriptors/kw).
 * buffer(2): Args { base, count, run, cap, stride }.
 * buffer(3): atomic hit counter.
 * buffer(4): 24-byte hit records.
 */
#include <metal_stdlib>
using namespace metal;

typedef uint u32;
typedef ulong u64;

/* Compatibility version covering both the table layout and the kernel dispatch/buffer ABI
 * (dual device/constant bindings, function constants 0..14, and Args.stride nonces per thread).
 * 5: the dev spend modes' kernels (modes 4 and 5). */
#define TABLE_VERSION 5u
#define DESC_AT 48u
#define DESC_LEN 16u
#define PUSH 10

/* Compile-time specialization constants per job shape (set via MTLFunctionConstantValues in LQSBMetal.m). */
constant bool FC_SPEC   [[function_constant(0)]];
constant u32  FC_O0     [[function_constant(1)]];
constant u32  FC_Q0     [[function_constant(2)]];
constant u32  FC_R0     [[function_constant(3)]];
constant u32  FC_SPILL0 [[function_constant(4)]];
constant u32  FC_NB0    [[function_constant(5)]];
constant u32  FC_Q1     [[function_constant(6)]];
constant u32  FC_R1     [[function_constant(7)]];
constant u32  FC_SPILL1 [[function_constant(8)]];
constant u32  FC_NB1    [[function_constant(9)]];
constant u32  FC_Q2     [[function_constant(10)]];
constant u32  FC_R2     [[function_constant(11)]];
constant u32  FC_SPILL2 [[function_constant(12)]];
constant u32  FC_NB2    [[function_constant(13)]];
constant u32  FC_NPOST  [[function_constant(14)]];

/* a rotation to the right by n, 0 < n < 32 */
#define ROR32(x, n) rotate((uint)(x), (uint)(32 - (n)))

constant u32 K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

constant u32 IV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

/* the group order n */
constant u64 MN[4] = {0xBFD25E8CD0364141UL, 0xBAAEDCE6AF48A03BUL, 0xFFFFFFFFFFFFFFFEUL, 0xFFFFFFFFFFFFFFFFUL};

/* Scalar SHA-256 round with compile-time working-variable rotation (no register copies). */
#define RND(a, b, c, d, e, f, g, h, kw) do {                                                        \
        u32 t1_ = (h) + (ROR32((e), 6) ^ ROR32((e), 11) ^ ROR32((e), 25))                           \
                  + (((e) & ((f) ^ (g))) ^ (g)) + (kw);                                             \
        u32 t2_ = (ROR32((a), 2) ^ ROR32((a), 13) ^ ROR32((a), 22))                                 \
                  + (((a) & ((b) | (c))) | ((b) & (c)));                                            \
        (d) += t1_;                                                                                 \
        (h) = t1_ + t2_;                                                                            \
    } while (0)

#define SIG0(x) (ROR32((x), 7) ^ ROR32((x), 18) ^ ((x) >> 3))
#define SIG1(x) (ROR32((x), 17) ^ ROR32((x), 19) ^ ((x) >> 10))
#define EXP(w0, w1, w9, w14) ((w0) += SIG0(w1) + (w9) + SIG1(w14))

/* Rounds 16..63 over scalar message words w0..w15 (3 iterations of 16 rounds). */
#define SHA_TAIL_ROUNDS()                                                                           \
    for (int r_ = 16; r_ < 64; r_ += 16) {                                                          \
        EXP(w0, w1, w9, w14);   RND(a, b, c, d, e, f, g, h, K256[r_ +  0] + w0);                    \
        EXP(w1, w2, w10, w15);  RND(h, a, b, c, d, e, f, g, K256[r_ +  1] + w1);                    \
        EXP(w2, w3, w11, w0);   RND(g, h, a, b, c, d, e, f, K256[r_ +  2] + w2);                    \
        EXP(w3, w4, w12, w1);   RND(f, g, h, a, b, c, d, e, K256[r_ +  3] + w3);                    \
        EXP(w4, w5, w13, w2);   RND(e, f, g, h, a, b, c, d, K256[r_ +  4] + w4);                    \
        EXP(w5, w6, w14, w3);   RND(d, e, f, g, h, a, b, c, K256[r_ +  5] + w5);                    \
        EXP(w6, w7, w15, w4);   RND(c, d, e, f, g, h, a, b, K256[r_ +  6] + w6);                    \
        EXP(w7, w8, w0, w5);    RND(b, c, d, e, f, g, h, a, K256[r_ +  7] + w7);                    \
        EXP(w8, w9, w1, w6);    RND(a, b, c, d, e, f, g, h, K256[r_ +  8] + w8);                    \
        EXP(w9, w10, w2, w7);   RND(h, a, b, c, d, e, f, g, K256[r_ +  9] + w9);                    \
        EXP(w10, w11, w3, w8);  RND(g, h, a, b, c, d, e, f, K256[r_ + 10] + w10);                   \
        EXP(w11, w12, w4, w9);  RND(f, g, h, a, b, c, d, e, K256[r_ + 11] + w11);                   \
        EXP(w12, w13, w5, w10); RND(e, f, g, h, a, b, c, d, K256[r_ + 12] + w12);                   \
        EXP(w13, w14, w6, w11); RND(d, e, f, g, h, a, b, c, K256[r_ + 13] + w13);                   \
        EXP(w14, w15, w7, w12); RND(c, d, e, f, g, h, a, b, K256[r_ + 14] + w14);                   \
        EXP(w15, w0, w8, w13);  RND(b, c, d, e, f, g, h, a, K256[r_ + 15] + w15);                   \
    }

/* What a launch passes besides the buffers: first index, tries, tries/thread (subset), hit cap, nonce stride. */
struct Args { u64 base; u32 count; u32 run; u32 cap; u32 stride; };

/* ============================================================ hashes */

/* One SHA-256 compression of 16 scalar big-endian words, keeping every word in registers. */
static inline void compress_scalar(thread u32 *s,
                                   u32 w0, u32 w1, u32 w2, u32 w3, u32 w4, u32 w5, u32 w6, u32 w7,
                                   u32 w8, u32 w9, u32 w10, u32 w11, u32 w12, u32 w13, u32 w14, u32 w15) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    RND(a, b, c, d, e, f, g, h, K256[ 0] + w0);
    RND(h, a, b, c, d, e, f, g, K256[ 1] + w1);
    RND(g, h, a, b, c, d, e, f, K256[ 2] + w2);
    RND(f, g, h, a, b, c, d, e, K256[ 3] + w3);
    RND(e, f, g, h, a, b, c, d, K256[ 4] + w4);
    RND(d, e, f, g, h, a, b, c, K256[ 5] + w5);
    RND(c, d, e, f, g, h, a, b, K256[ 6] + w6);
    RND(b, c, d, e, f, g, h, a, K256[ 7] + w7);
    RND(a, b, c, d, e, f, g, h, K256[ 8] + w8);
    RND(h, a, b, c, d, e, f, g, K256[ 9] + w9);
    RND(g, h, a, b, c, d, e, f, K256[10] + w10);
    RND(f, g, h, a, b, c, d, e, K256[11] + w11);
    RND(e, f, g, h, a, b, c, d, K256[12] + w12);
    RND(d, e, f, g, h, a, b, c, K256[13] + w13);
    RND(c, d, e, f, g, h, a, b, K256[14] + w14);
    RND(b, c, d, e, f, g, h, a, K256[15] + w15);
    SHA_TAIL_ROUNDS();
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

/* Uniform precomputed-schedule compression reading kw from constant memory. */
static inline void compress_kw_const(thread u32 *s, constant u32 *kw) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    for (int r = 0; r < 64; r += 8) {
        RND(a, b, c, d, e, f, g, h, kw[r + 0]);
        RND(h, a, b, c, d, e, f, g, kw[r + 1]);
        RND(g, h, a, b, c, d, e, f, kw[r + 2]);
        RND(f, g, h, a, b, c, d, e, kw[r + 3]);
        RND(e, f, g, h, a, b, c, d, kw[r + 4]);
        RND(d, e, f, g, h, a, b, c, kw[r + 5]);
        RND(c, d, e, f, g, h, a, b, kw[r + 6]);
        RND(b, c, d, e, f, g, h, a, kw[r + 7]);
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

/* Divergent-pointer precomputed-schedule compression (for subset full_kw where block index varies per thread). */
static inline void compress_kw_dev(thread u32 *s, device const u32 *kw) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    for (int r = 0; r < 64; r += 8) {
        RND(a, b, c, d, e, f, g, h, kw[r + 0]);
        RND(h, a, b, c, d, e, f, g, kw[r + 1]);
        RND(g, h, a, b, c, d, e, f, kw[r + 2]);
        RND(f, g, h, a, b, c, d, e, kw[r + 3]);
        RND(e, f, g, h, a, b, c, d, kw[r + 4]);
        RND(d, e, f, g, h, a, b, c, kw[r + 5]);
        RND(c, d, e, f, g, h, a, b, kw[r + 6]);
        RND(b, c, d, e, f, g, h, a, kw[r + 7]);
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

/* One compression from state s that starts at round `skip` (0..15), v the working variables after skip rounds.
 * When skip is a function constant, the switch and dead rounds fold away completely at compile time. */
template <typename PS, typename PV>
static inline void compress_from_scalar(thread u32 *out, PS s, PV v, u32 skip,
                                        u32 w0, u32 w1, u32 w2, u32 w3, u32 w4, u32 w5, u32 w6, u32 w7,
                                        u32 w8, u32 w9, u32 w10, u32 w11, u32 w12, u32 w13, u32 w14, u32 w15) {
    u32 a = 0, b = 0, c = 0, d = 0, e = 0, f = 0, g = 0, h = 0;
    const u32 v0 = v[0], v1 = v[1], v2 = v[2], v3 = v[3], v4 = v[4], v5 = v[5], v6 = v[6], v7 = v[7];
    switch (skip & 7u) {
        case 0: a=v0; b=v1; c=v2; d=v3; e=v4; f=v5; g=v6; h=v7; break;
        case 1: h=v0; a=v1; b=v2; c=v3; d=v4; e=v5; f=v6; g=v7; break;
        case 2: g=v0; h=v1; a=v2; b=v3; c=v4; d=v5; e=v6; f=v7; break;
        case 3: f=v0; g=v1; h=v2; a=v3; b=v4; c=v5; d=v6; e=v7; break;
        case 4: e=v0; f=v1; g=v2; h=v3; a=v4; b=v5; c=v6; d=v7; break;
        case 5: d=v0; e=v1; f=v2; g=v3; h=v4; a=v5; b=v6; c=v7; break;
        case 6: c=v0; d=v1; e=v2; f=v3; g=v4; h=v5; a=v6; b=v7; break;
        default: b=v0; c=v1; d=v2; e=v3; f=v4; g=v5; h=v6; a=v7; break;
    }
    if (skip <=  0u) RND(a, b, c, d, e, f, g, h, K256[ 0] + w0);
    if (skip <=  1u) RND(h, a, b, c, d, e, f, g, K256[ 1] + w1);
    if (skip <=  2u) RND(g, h, a, b, c, d, e, f, K256[ 2] + w2);
    if (skip <=  3u) RND(f, g, h, a, b, c, d, e, K256[ 3] + w3);
    if (skip <=  4u) RND(e, f, g, h, a, b, c, d, K256[ 4] + w4);
    if (skip <=  5u) RND(d, e, f, g, h, a, b, c, K256[ 5] + w5);
    if (skip <=  6u) RND(c, d, e, f, g, h, a, b, K256[ 6] + w6);
    if (skip <=  7u) RND(b, c, d, e, f, g, h, a, K256[ 7] + w7);
    if (skip <=  8u) RND(a, b, c, d, e, f, g, h, K256[ 8] + w8);
    if (skip <=  9u) RND(h, a, b, c, d, e, f, g, K256[ 9] + w9);
    if (skip <= 10u) RND(g, h, a, b, c, d, e, f, K256[10] + w10);
    if (skip <= 11u) RND(f, g, h, a, b, c, d, e, K256[11] + w11);
    if (skip <= 12u) RND(e, f, g, h, a, b, c, d, K256[12] + w12);
    if (skip <= 13u) RND(d, e, f, g, h, a, b, c, K256[13] + w13);
    if (skip <= 14u) RND(c, d, e, f, g, h, a, b, K256[14] + w14);
    if (skip <= 15u) RND(b, c, d, e, f, g, h, a, K256[15] + w15);
    SHA_TAIL_ROUNDS();
    out[0] = s[0] + a; out[1] = s[1] + b; out[2] = s[2] + c; out[3] = s[3] + d;
    out[4] = s[4] + e; out[5] = s[5] + f; out[6] = s[6] + g; out[7] = s[7] + h;
}

/* SHA-256 of a 32-byte digest given as its state words: the outer hash, one block with fixed padding. */
static inline void outer(thread const u32 *st, thread u32 *out) {
    u32 w0 = st[0], w1 = st[1], w2 = st[2], w3 = st[3], w4 = st[4], w5 = st[5], w6 = st[6], w7 = st[7];
    u32 w8 = 0x80000000u, w9 = 0u, w10 = 0u, w11 = 0u, w12 = 0u, w13 = 0u, w14 = 0u, w15 = 256u;
    u32 a = IV[0], b = IV[1], c = IV[2], d = IV[3], e = IV[4], f = IV[5], g = IV[6], h = IV[7];
    RND(a, b, c, d, e, f, g, h, K256[ 0] + w0);
    RND(h, a, b, c, d, e, f, g, K256[ 1] + w1);
    RND(g, h, a, b, c, d, e, f, K256[ 2] + w2);
    RND(f, g, h, a, b, c, d, e, K256[ 3] + w3);
    RND(e, f, g, h, a, b, c, d, K256[ 4] + w4);
    RND(d, e, f, g, h, a, b, c, K256[ 5] + w5);
    RND(c, d, e, f, g, h, a, b, K256[ 6] + w6);
    RND(b, c, d, e, f, g, h, a, K256[ 7] + w7);
    RND(a, b, c, d, e, f, g, h, K256[ 8] + 0x80000000u);
    RND(h, a, b, c, d, e, f, g, K256[ 9]);
    RND(g, h, a, b, c, d, e, f, K256[10]);
    RND(f, g, h, a, b, c, d, e, K256[11]);
    RND(e, f, g, h, a, b, c, d, K256[12]);
    RND(d, e, f, g, h, a, b, c, K256[13]);
    RND(c, d, e, f, g, h, a, b, K256[14]);
    RND(b, c, d, e, f, g, h, a, K256[15] + 256u);
    SHA_TAIL_ROUNDS();
    out[0] = IV[0] + a; out[1] = IV[1] + b; out[2] = IV[2] + c; out[3] = IV[3] + d;
    out[4] = IV[4] + e; out[5] = IV[5] + f; out[6] = IV[6] + g; out[7] = IV[7] + h;
}

/* Outer SHA-256 returning ONLY word 0 (IV[0] + a_64) for the two-stage filter: keeps live registers minimal. */
static inline u32 outer_top(thread const u32 *st) {
    u32 w0 = st[0], w1 = st[1], w2 = st[2], w3 = st[3], w4 = st[4], w5 = st[5], w6 = st[6], w7 = st[7];
    u32 w8 = 0x80000000u, w9 = 0u, w10 = 0u, w11 = 0u, w12 = 0u, w13 = 0u, w14 = 0u, w15 = 256u;
    u32 a = IV[0], b = IV[1], c = IV[2], d = IV[3], e = IV[4], f = IV[5], g = IV[6], h = IV[7];
    RND(a, b, c, d, e, f, g, h, K256[ 0] + w0);
    RND(h, a, b, c, d, e, f, g, K256[ 1] + w1);
    RND(g, h, a, b, c, d, e, f, K256[ 2] + w2);
    RND(f, g, h, a, b, c, d, e, K256[ 3] + w3);
    RND(e, f, g, h, a, b, c, d, K256[ 4] + w4);
    RND(d, e, f, g, h, a, b, c, K256[ 5] + w5);
    RND(c, d, e, f, g, h, a, b, K256[ 6] + w6);
    RND(b, c, d, e, f, g, h, a, K256[ 7] + w7);
    RND(a, b, c, d, e, f, g, h, K256[ 8] + 0x80000000u);
    RND(h, a, b, c, d, e, f, g, K256[ 9]);
    RND(g, h, a, b, c, d, e, f, K256[10]);
    RND(f, g, h, a, b, c, d, e, K256[11]);
    RND(e, f, g, h, a, b, c, d, K256[12]);
    RND(d, e, f, g, h, a, b, c, K256[13]);
    RND(c, d, e, f, g, h, a, b, K256[14]);
    RND(b, c, d, e, f, g, h, a, K256[15] + 256u);
    SHA_TAIL_ROUNDS();
    return IV[0] + a;
}

static inline u32 bswap(u32 x) {
    return ((x & 0xffu) << 24) | ((x & 0xff00u) << 8) | ((x >> 8) & 0xff00u) | (x >> 24);
}

/* ============================================================ arithmetic modulo n */

template <typename PA, typename PB>
static int le256(PA a, PB b) {
    for (int i = 3; i >= 0; i--) {
        if (a[i] < b[i]) return 1;
        if (a[i] > b[i]) return 0;
    }
    return 1;
}

/* r = a - b mod n, for a and b below n. */
template <typename PA, typename PB>
static void submod_n(thread u64 *r, PA a, PB b) {
    u64 borrow = 0;
    for (int i = 0; i < 4; i++) {
        u64 t = a[i] - b[i];
        u64 b1 = a[i] < b[i];
        u64 t2 = t - borrow;
        u64 b2 = t < borrow;
        r[i] = t2;
        borrow = b1 | b2;
    }
    if (borrow) {
        u64 carry = 0;
        for (int i = 0; i < 4; i++) {
            u64 t = r[i] + MN[i];
            u64 c1 = t < r[i];
            u64 t2 = t + carry;
            u64 c2 = t2 < carry;
            r[i] = t2;
            carry = c1 | c2;
        }
    }
}

/* A digest's state words as a number below n (big-endian, reduced once). */
static void limbs(thread const u32 *zs, thread u64 *z) {
    for (int i = 0; i < 4; i++) z[i] = ((u64)zs[6 - 2 * i] << 32) | zs[7 - 2 * i];
    if (le256(MN, z)) {
        u64 borrow = 0;
        for (int i = 0; i < 4; i++) {
            u64 t = z[i] - MN[i];
            u64 b1 = z[i] < MN[i];
            u64 t2 = t - borrow;
            u64 b2 = t < borrow;
            z[i] = t2;
            borrow = b1 | b2;
        }
    }
}

/* ============================================================ the job's scalars & two-stage filter */

/* A 256-bit scalar of the job at byte offset `off`: four little-endian 64-bit limbs, 8-byte aligned (layout 2). */
static void scalar_at(device const u32 *job, u32 off, thread u64 *out) {
    device const u64 *p = (device const u64 *)(job + (off >> 2));
    for (int i = 0; i < 4; i++) out[i] = p[i];
}

/* key[i] >= x, key read from the job */
static int key_ge(device const u32 *job, u32 off, thread const u64 *x) {
    device const u64 *p = (device const u64 *)(job + (off >> 2));
    for (int i = 3; i >= 0; i--) {
        u64 k = p[i];
        if (k > x[i]) return 1;
        if (k < x[i]) return 0;
    }
    return 1;
}

/* T = (r, u), u = min(t, n - t), has the exact length of window `win`: floor < u <= bound. */
static int in_window(device const u32 *job, u32 win_at, thread const u64 *t) {
    u64 neg[4], bound[4], floor_[4];
    const u64 Z[4] = {0, 0, 0, 0};
    submod_n(neg, Z, t);
    int small = le256(t, neg);
    u64 u[4];
    for (int i = 0; i < 4; i++) u[i] = small ? t[i] : neg[i];
    scalar_at(job, win_at, bound);
    scalar_at(job, win_at + 32, floor_);
    return le256(u, bound) && !le256(u, floor_);
}

/* Stage 1 filter: 16-bit bitmask (8 KB, L1 hot). Rejects ~99.28% of threads in one load. */
static inline bool near_top16(device const u32 *tab, u32 near_off, u32 z0_top, u32 z1_top) {
    if (z0_top == 0xffffffffu || z1_top == 0xffffffffu) return true;
    const u32 top = ((z1_top - z0_top) >> 15) & 0xffffu;
    return (tab[near_off + (top >> 5)] >> (top & 31u)) & 1u;
}

/* Stage 2 filter: 32-bit top-word binary search over the sorted keys' high u32 words (only 632 B for pins-80!).
 * Reached by ~0.72% of threads (~20.6% of SIMD-groups); rejects 99.99% of those WITHOUT recomputing digests or
 * doing 256-bit math, so cold verification runs on only ~0.002% of SIMD-groups (1 in 45,000).
 *
 * Soundness: for z0, z1 < n, top32(2*(z1 - z0) mod n) lies in [est - 4, est + 2] mod 2^32 where
 * est = (z1_top - z0_top) << 1. A key within `bound` around the circle mod n has top32 within
 * bound_hi + 2 of x_hi, hence within rad = bound_hi + 9 (conservative margin) of est mod 2^32. */
__attribute__((noinline))
static bool near_top32(device const u32 *job, constant u32 *ctab, u32 w, u32 z0_top, u32 z1_top) {
    if (z0_top == 0xffffffffu || z1_top == 0xffffffffu) return true;
    const u32 win_w = (ctab[8] + 64u * w) >> 2;
    const u32 bound_hi = job[win_w + 7u];
    if (bound_hi >= 0x3fffffffu) return true;
    const u32 rad = bound_hi + 9u;
    const u32 est = (z1_top - z0_top) << 1;
    const int nk = (int)ctab[4];
    const u32 keys_w = ctab[5] >> 2;
    int lo = 0, hi = nk;
    while (lo < hi) {
        int mid = (lo + hi) >> 1;
        if (job[keys_w + 8u * (u32)mid + 7u] >= est) hi = mid; else lo = mid + 1;
    }
    const u32 below = (u32)(lo == 0 ? nk - 1 : lo - 1);
    const u32 above = (u32)(lo == nk ? 0 : lo);
    const u32 db = est - job[keys_w + 8u * below + 7u];
    if (db <= rad || db >= (0u - rad)) return true;
    const u32 da = job[keys_w + 8u * above + 7u] - est;
    return (da <= rad || da >= (0u - rad));
}

/* Cold path: full 256-bit modular arithmetic and binary search. */
__attribute__((noinline))
static int check_full(device const u32 *job, device const u32 *tab, u32 w,
                      thread const u64 *z0, thread const u64 *z1) {
    const u64 Z[4] = {0, 0, 0, 0};
    u64 diff[4], d[4], x[4];
    submod_n(diff, z0, z1);
    u64 neg[4];
    submod_n(neg, Z, diff);
    submod_n(d, diff, neg);
    submod_n(x, Z, d);
    const int nk = (int)tab[4];
    const u32 keys = tab[5], kid = tab[6], win_at = tab[8] + 64u * w;
    int lo = 0, hi = nk;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (key_ge(job, keys + 32u * (u32)mid, x)) hi = mid; else lo = mid + 1;
    }
    int below = lo == 0 ? nk - 1 : lo - 1, above = lo == nk ? 0 : lo;
    u64 k[4], t[4];
    scalar_at(job, keys + 32u * (u32)below, k);
    submod_n(t, k, x);
    if (in_window(job, win_at, t)) return (int)job[(kid >> 2) + (u32)below];
    scalar_at(job, keys + 32u * (u32)above, k);
    submod_n(t, k, x);
    if (in_window(job, win_at, t)) return (int)job[(kid >> 2) + (u32)above];
    return -1;
}

__attribute__((noinline))
static int check_words_cold(device const u32 *job, device const u32 *tab, u32 w,
                            thread const u32 *z0_w, thread const u32 *z1_w) {
    u64 z0[4], z1[4];
    limbs(z0_w, z0);
    limbs(z1_w, z1);
    return check_full(job, tab, w, z0, z1);
}

/* One hit record: index, kid, mode, and the job's tag (its bytes 16 .. 24, words 4 and 5). */
static void report(device const u32 *job, device atomic_uint *cnt, device u32 *hits, u32 cap, u64 index, u32 kid,
                   u32 mode) {
    u32 p = atomic_fetch_add_explicit(cnt, 1u, memory_order_relaxed);
    if (p >= cap) return;
    device u32 *r = hits + 6u * p;
    r[0] = (u32)index;
    r[1] = (u32)(index >> 32);
    r[2] = kid;
    r[3] = mode;
    r[4] = job[4];
    r[5] = job[5];
}

/* ============================================================ templates */

/* Core inner hash of template t, parameterized by (q, r, spill, nb). When these are function constants,
 * every switch, shift branch, dead round, and post-block loop folds away at compile time. */
static inline void template_inner_const(constant u32 *cjob, constant u32 *ctab, u32 t,
                                        u32 q, u32 r, u32 spill, u32 nb,
                                        thread const u32 *v, thread u32 *st) {
    constant u32 *d = ctab + DESC_AT + DESC_LEN * t;
    const u32 mid_at = d[0], words = d[5], kws = d[6];
    u32 sv0, sv1, sv2, sv3, sv4, sv5, sv6, sv7, sv8;
    if (r == 0u) {
        sv0 = v[0]; sv1 = v[1]; sv2 = v[2]; sv3 = v[3];
        sv4 = v[4]; sv5 = v[5]; sv6 = v[6]; sv7 = v[7];
        sv8 = 0u;
    } else {
        const u32 sh = 8u * r;
        const u32 lsh = 32u - sh;
        sv0 = v[0] >> sh;
        sv1 = (v[0] << lsh) | (v[1] >> sh);
        sv2 = (v[1] << lsh) | (v[2] >> sh);
        sv3 = (v[2] << lsh) | (v[3] >> sh);
        sv4 = (v[3] << lsh) | (v[4] >> sh);
        sv5 = (v[4] << lsh) | (v[5] >> sh);
        sv6 = (v[5] << lsh) | (v[6] >> sh);
        sv7 = (v[6] << lsh) | (v[7] >> sh);
        sv8 = v[7] << lsh;
    }
    u32 w0  = ctab[words +  0], w1  = ctab[words +  1], w2  = ctab[words +  2], w3  = ctab[words +  3];
    u32 w4  = ctab[words +  4], w5  = ctab[words +  5], w6  = ctab[words +  6], w7  = ctab[words +  7];
    u32 w8  = ctab[words +  8], w9  = ctab[words +  9], w10 = ctab[words + 10], w11 = ctab[words + 11];
    u32 w12 = ctab[words + 12], w13 = ctab[words + 13], w14 = ctab[words + 14], w15 = ctab[words + 15];
    switch (q) {
        case  0: w0|=sv0; w1|=sv1; w2|=sv2; w3|=sv3; w4|=sv4; w5|=sv5; w6|=sv6; w7|=sv7; w8|=sv8; break;
        case  1: w1|=sv0; w2|=sv1; w3|=sv2; w4|=sv3; w5|=sv4; w6|=sv5; w7|=sv6; w8|=sv7; w9|=sv8; break;
        case  2: w2|=sv0; w3|=sv1; w4|=sv2; w5|=sv3; w6|=sv4; w7|=sv5; w8|=sv6; w9|=sv7; w10|=sv8; break;
        case  3: w3|=sv0; w4|=sv1; w5|=sv2; w6|=sv3; w7|=sv4; w8|=sv5; w9|=sv6; w10|=sv7; w11|=sv8; break;
        case  4: w4|=sv0; w5|=sv1; w6|=sv2; w7|=sv3; w8|=sv4; w9|=sv5; w10|=sv6; w11|=sv7; w12|=sv8; break;
        case  5: w5|=sv0; w6|=sv1; w7|=sv2; w8|=sv3; w9|=sv4; w10|=sv5; w11|=sv6; w12|=sv7; w13|=sv8; break;
        case  6: w6|=sv0; w7|=sv1; w8|=sv2; w9|=sv3; w10|=sv4; w11|=sv5; w12|=sv6; w13|=sv7; w14|=sv8; break;
        case  7: w7|=sv0; w8|=sv1; w9|=sv2; w10|=sv3; w11|=sv4; w12|=sv5; w13|=sv6; w14|=sv7; w15|=sv8; break;
        case  8: w8|=sv0; w9|=sv1; w10|=sv2; w11|=sv3; w12|=sv4; w13|=sv5; w14|=sv6; w15|=sv7; break;
        case  9: w9|=sv0; w10|=sv1; w11|=sv2; w12|=sv3; w13|=sv4; w14|=sv5; w15|=sv6; break;
        case 10: w10|=sv0; w11|=sv1; w12|=sv2; w13|=sv3; w14|=sv4; w15|=sv5; break;
        case 11: w11|=sv0; w12|=sv1; w13|=sv2; w14|=sv3; w15|=sv4; break;
        case 12: w12|=sv0; w13|=sv1; w14|=sv2; w15|=sv3; break;
        case 13: w13|=sv0; w14|=sv1; w15|=sv2; break;
        case 14: w14|=sv0; w15|=sv1; break;
        case 15: w15|=sv0; break;
        default: break;
    }
    compress_from_scalar(st, cjob + (mid_at >> 2), d + 8, q,
                         w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15);
    u32 b = 1u;
    if (spill) {
        w0  = ctab[words + 16]; w1  = ctab[words + 17]; w2  = ctab[words + 18]; w3  = ctab[words + 19];
        w4  = ctab[words + 20]; w5  = ctab[words + 21]; w6  = ctab[words + 22]; w7  = ctab[words + 23];
        w8  = ctab[words + 24]; w9  = ctab[words + 25]; w10 = ctab[words + 26]; w11 = ctab[words + 27];
        w12 = ctab[words + 28]; w13 = ctab[words + 29]; w14 = ctab[words + 30]; w15 = ctab[words + 31];
        switch (q) {
            case  8: w0|=sv8; break;
            case  9: w0|=sv7; w1|=sv8; break;
            case 10: w0|=sv6; w1|=sv7; w2|=sv8; break;
            case 11: w0|=sv5; w1|=sv6; w2|=sv7; w3|=sv8; break;
            case 12: w0|=sv4; w1|=sv5; w2|=sv6; w3|=sv7; w4|=sv8; break;
            case 13: w0|=sv3; w1|=sv4; w2|=sv5; w3|=sv6; w4|=sv7; w5|=sv8; break;
            case 14: w0|=sv2; w1|=sv3; w2|=sv4; w3|=sv5; w4|=sv6; w5|=sv7; w6|=sv8; break;
            case 15: w0|=sv1; w1|=sv2; w2|=sv3; w3|=sv4; w4|=sv5; w5|=sv6; w6|=sv7; w7|=sv8; break;
            default: break;
        }
        compress_scalar(st, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15);
        b = 2u;
    }
    for (; b < nb; b++) compress_kw_const(st, ctab + kws + 64u * (b - 1u - spill));
}

static inline void template_digest_spec(constant u32 *cjob, constant u32 *ctab, u32 t,
                                        u32 q, u32 r, u32 spill, u32 nb,
                                        thread const u32 *v, thread u32 *out) {
    u32 st[8];
    template_inner_const(cjob, ctab, t, q, r, spill, nb, v, st);
    outer(st, out);
}

static inline u32 template_digest_top_spec(constant u32 *cjob, constant u32 *ctab, u32 t,
                                           u32 q, u32 r, u32 spill, u32 nb,
                                           thread const u32 *v) {
    u32 st[8];
    template_inner_const(cjob, ctab, t, q, r, spill, nb, v, st);
    return outer_top(st);
}

/* Generic runtime template_digest (used only in cold paths and non-specialized fallback). */
__attribute__((noinline))
static void template_digest_generic(constant u32 *cjob, constant u32 *ctab, u32 t,
                                    thread const u32 *v, thread u32 *out) {
    constant u32 *d = ctab + DESC_AT + DESC_LEN * t;
    u32 st[8];
    template_inner_const(cjob, ctab, t, d[2], d[3], d[4], d[1], v, st);
    outer(st, out);
}

/* nonce_k = SHA-256(seed || LE64(k)): one block; its first 8 rounds (the seed's words) are in the table. */
static inline void nonce_of(constant u32 *cjob, constant u32 *ctab, u64 k, thread u32 *out) {
    const u32 seed = ctab[16] >> 2;
    u32 w0 = bswap(cjob[seed + 0]), w1 = bswap(cjob[seed + 1]), w2 = bswap(cjob[seed + 2]), w3 = bswap(cjob[seed + 3]);
    u32 w4 = bswap(cjob[seed + 4]), w5 = bswap(cjob[seed + 5]), w6 = bswap(cjob[seed + 6]), w7 = bswap(cjob[seed + 7]);
    u32 w8 = bswap((u32)k), w9 = bswap((u32)(k >> 32));
    u32 w10 = 0x80000000u, w11 = 0u, w12 = 0u, w13 = 0u, w14 = 0u, w15 = 320u;
    u32 a = ctab[20], b = ctab[21], c = ctab[22], d = ctab[23], e = ctab[24], f = ctab[25], g = ctab[26], h = ctab[27];
    RND(a, b, c, d, e, f, g, h, K256[ 8] + w8);
    RND(h, a, b, c, d, e, f, g, K256[ 9] + w9);
    RND(g, h, a, b, c, d, e, f, K256[10] + 0x80000000u);
    RND(f, g, h, a, b, c, d, e, K256[11]);
    RND(e, f, g, h, a, b, c, d, K256[12]);
    RND(d, e, f, g, h, a, b, c, K256[13]);
    RND(c, d, e, f, g, h, a, b, K256[14]);
    RND(b, c, d, e, f, g, h, a, K256[15] + 320u);
    SHA_TAIL_ROUNDS();
    out[0] = IV[0] + a; out[1] = IV[1] + b; out[2] = IV[2] + c; out[3] = IV[3] + d;
    out[4] = IV[4] + e; out[5] = IV[5] + f; out[6] = IV[6] + g; out[7] = IV[7] + h;
}

/* Cold path for pins: reached only when o0 passes BOTH 16-bit and 32-bit filters (~1 in 1.4M tries). */
__attribute__((noinline))
static int pins_verify_cold(device const u32 *job, device const u32 *tab,
                            constant u32 *cjob, constant u32 *ctab,
                            u32 o0, u32 h, u32 order, thread const u32 *outs) {
    u32 z1_w[8], z0_w[8];
    template_digest_generic(cjob, ctab, 1u + o0, outs, z1_w);
    template_digest_generic(cjob, ctab, 2u + o0, outs, z0_w);
    int kid = check_words_cold(job, tab, o0, z0_w, z1_w);
    if (kid < 0) return -1;
    for (u32 p = 1u; p < h; p++) {
        const u32 i = cjob[order + p];
        template_digest_generic(cjob, ctab, 1u + i, outs, z1_w);
        template_digest_generic(cjob, ctab, 2u + i, outs, z0_w);
        kid = check_words_cold(job, tab, i, z0_w, z1_w);
        if (kid < 0) return -1;
    }
    return kid;
}

/* ============================================================ mode 1: pins nonce */

kernel void lqsb_pins(device const u32 *job [[buffer(0)]], device const u32 *tab [[buffer(1)]],
                      constant Args &a [[buffer(2)]], device atomic_uint *cnt [[buffer(3)]],
                      device u32 *hits [[buffer(4)]],
                      constant u32 *cjob [[buffer(5)]], constant u32 *ctab [[buffer(6)]],
                      uint idx [[thread_position_in_grid]]) {
    const u32 stride = a.stride > 0u ? a.stride : 1u;
    const u64 off0 = (u64)idx * stride;
    if (off0 >= a.count) return;
    const u32 todo = (u32)min((u64)stride, (u64)a.count - off0);
    const u32 h = ctab[17], order = ctab[18] >> 2;
    const u32 o0 = FC_SPEC ? FC_O0 : cjob[order];
    const u32 near_off = ctab[12];
    for (u32 it = 0u; it < todo; it++) {
        const u64 k = a.base + off0 + it;
        u32 nonce[8], outs[8];
        nonce_of(cjob, ctab, k, nonce);
        u32 z1_top, z0_top;
        if (FC_SPEC) {
            template_digest_spec(cjob, ctab, 0u, FC_Q0, FC_R0, FC_SPILL0, FC_NB0, nonce, outs);
            z1_top = template_digest_top_spec(cjob, ctab, 1u + o0, FC_Q1, FC_R1, FC_SPILL1, FC_NB1, outs);
            z0_top = template_digest_top_spec(cjob, ctab, 2u + o0, FC_Q2, FC_R2, FC_SPILL2, FC_NB2, outs);
        } else {
            u32 z1_w[8], z0_w[8];
            template_digest_generic(cjob, ctab, 0u, nonce, outs);
            template_digest_generic(cjob, ctab, 1u + o0, outs, z1_w);
            template_digest_generic(cjob, ctab, 2u + o0, outs, z0_w);
            z1_top = z1_w[0]; z0_top = z0_w[0];
        }
        if (near_top16(tab, near_off, z0_top, z1_top) && near_top32(job, ctab, o0, z0_top, z1_top)) {
            int kid = pins_verify_cold(job, tab, cjob, ctab, o0, h, order, outs);
            if (kid >= 0) report(job, cnt, hits, a.cap, k, (u32)kid, 1u);
        }
    }
}

/* ============================================================ mode 2: legacy nonce */

__attribute__((noinline))
static int legacy_verify_cold(device const u32 *job, device const u32 *tab,
                              constant u32 *cjob, constant u32 *ctab, thread const u32 *nonce) {
    u32 z1_w[8], z0_w[8];
    template_digest_generic(cjob, ctab, 0u, nonce, z1_w);
    template_digest_generic(cjob, ctab, 1u, nonce, z0_w);
    return check_words_cold(job, tab, 0u, z0_w, z1_w);
}

kernel void lqsb_legacy_nonce(device const u32 *job [[buffer(0)]], device const u32 *tab [[buffer(1)]],
                              constant Args &a [[buffer(2)]], device atomic_uint *cnt [[buffer(3)]],
                              device u32 *hits [[buffer(4)]],
                              constant u32 *cjob [[buffer(5)]], constant u32 *ctab [[buffer(6)]],
                              uint idx [[thread_position_in_grid]]) {
    const u32 stride = a.stride > 0u ? a.stride : 1u;
    const u64 off0 = (u64)idx * stride;
    if (off0 >= a.count) return;
    const u32 todo = (u32)min((u64)stride, (u64)a.count - off0);
    const u32 near_off = ctab[12];
    for (u32 it = 0u; it < todo; it++) {
        const u64 k = a.base + off0 + it;
        u32 nonce[8];
        nonce_of(cjob, ctab, k, nonce);
        u32 z1_top, z0_top;
        if (FC_SPEC) {
            z1_top = template_digest_top_spec(cjob, ctab, 0u, FC_Q0, FC_R0, FC_SPILL0, FC_NB0, nonce);
            z0_top = template_digest_top_spec(cjob, ctab, 1u, FC_Q1, FC_R1, FC_SPILL1, FC_NB1, nonce);
        } else {
            u32 z1_w[8], z0_w[8];
            template_digest_generic(cjob, ctab, 0u, nonce, z1_w);
            template_digest_generic(cjob, ctab, 1u, nonce, z0_w);
            z1_top = z1_w[0]; z0_top = z0_w[0];
        }
        if (near_top16(tab, near_off, z0_top, z1_top) && near_top32(job, ctab, 0u, z0_top, z1_top)) {
            int kid = legacy_verify_cold(job, tab, cjob, ctab, nonce);
            if (kid >= 0) report(job, cnt, hits, a.cap, k, (u32)kid, 2u);
        }
    }
}

/* ============================================================ modes 4 and 5: the dev spend modes */

/* AES-128's round table (src/aes.rs's TE0): S[x] times the column (2, 1, 1, 3), big-endian; TE1 .. TE3 are its
 * rotations right by 8, 16 and 24 bits, and S[x] is its byte 1. Each threadgroup copies it into threadgroup memory
 * once, since the lookups diverge and constant memory serializes divergent reads. */
constant u32 AES_TE0[256] = {
    0xc66363a5, 0xf87c7c84, 0xee777799, 0xf67b7b8d, 0xfff2f20d, 0xd66b6bbd, 0xde6f6fb1, 0x91c5c554,
    0x60303050, 0x02010103, 0xce6767a9, 0x562b2b7d, 0xe7fefe19, 0xb5d7d762, 0x4dababe6, 0xec76769a,
    0x8fcaca45, 0x1f82829d, 0x89c9c940, 0xfa7d7d87, 0xeffafa15, 0xb25959eb, 0x8e4747c9, 0xfbf0f00b,
    0x41adadec, 0xb3d4d467, 0x5fa2a2fd, 0x45afafea, 0x239c9cbf, 0x53a4a4f7, 0xe4727296, 0x9bc0c05b,
    0x75b7b7c2, 0xe1fdfd1c, 0x3d9393ae, 0x4c26266a, 0x6c36365a, 0x7e3f3f41, 0xf5f7f702, 0x83cccc4f,
    0x6834345c, 0x51a5a5f4, 0xd1e5e534, 0xf9f1f108, 0xe2717193, 0xabd8d873, 0x62313153, 0x2a15153f,
    0x0804040c, 0x95c7c752, 0x46232365, 0x9dc3c35e, 0x30181828, 0x379696a1, 0x0a05050f, 0x2f9a9ab5,
    0x0e070709, 0x24121236, 0x1b80809b, 0xdfe2e23d, 0xcdebeb26, 0x4e272769, 0x7fb2b2cd, 0xea75759f,
    0x1209091b, 0x1d83839e, 0x582c2c74, 0x341a1a2e, 0x361b1b2d, 0xdc6e6eb2, 0xb45a5aee, 0x5ba0a0fb,
    0xa45252f6, 0x763b3b4d, 0xb7d6d661, 0x7db3b3ce, 0x5229297b, 0xdde3e33e, 0x5e2f2f71, 0x13848497,
    0xa65353f5, 0xb9d1d168, 0x00000000, 0xc1eded2c, 0x40202060, 0xe3fcfc1f, 0x79b1b1c8, 0xb65b5bed,
    0xd46a6abe, 0x8dcbcb46, 0x67bebed9, 0x7239394b, 0x944a4ade, 0x984c4cd4, 0xb05858e8, 0x85cfcf4a,
    0xbbd0d06b, 0xc5efef2a, 0x4faaaae5, 0xedfbfb16, 0x864343c5, 0x9a4d4dd7, 0x66333355, 0x11858594,
    0x8a4545cf, 0xe9f9f910, 0x04020206, 0xfe7f7f81, 0xa05050f0, 0x783c3c44, 0x259f9fba, 0x4ba8a8e3,
    0xa25151f3, 0x5da3a3fe, 0x804040c0, 0x058f8f8a, 0x3f9292ad, 0x219d9dbc, 0x70383848, 0xf1f5f504,
    0x63bcbcdf, 0x77b6b6c1, 0xafdada75, 0x42212163, 0x20101030, 0xe5ffff1a, 0xfdf3f30e, 0xbfd2d26d,
    0x81cdcd4c, 0x180c0c14, 0x26131335, 0xc3ecec2f, 0xbe5f5fe1, 0x359797a2, 0x884444cc, 0x2e171739,
    0x93c4c457, 0x55a7a7f2, 0xfc7e7e82, 0x7a3d3d47, 0xc86464ac, 0xba5d5de7, 0x3219192b, 0xe6737395,
    0xc06060a0, 0x19818198, 0x9e4f4fd1, 0xa3dcdc7f, 0x44222266, 0x542a2a7e, 0x3b9090ab, 0x0b888883,
    0x8c4646ca, 0xc7eeee29, 0x6bb8b8d3, 0x2814143c, 0xa7dede79, 0xbc5e5ee2, 0x160b0b1d, 0xaddbdb76,
    0xdbe0e03b, 0x64323256, 0x743a3a4e, 0x140a0a1e, 0x924949db, 0x0c06060a, 0x4824246c, 0xb85c5ce4,
    0x9fc2c25d, 0xbdd3d36e, 0x43acacef, 0xc46262a6, 0x399191a8, 0x319595a4, 0xd3e4e437, 0xf279798b,
    0xd5e7e732, 0x8bc8c843, 0x6e373759, 0xda6d6db7, 0x018d8d8c, 0xb1d5d564, 0x9c4e4ed2, 0x49a9a9e0,
    0xd86c6cb4, 0xac5656fa, 0xf3f4f407, 0xcfeaea25, 0xca6565af, 0xf47a7a8e, 0x47aeaee9, 0x10080818,
    0x6fbabad5, 0xf0787888, 0x4a25256f, 0x5c2e2e72, 0x381c1c24, 0x57a6a6f1, 0x73b4b4c7, 0x97c6c651,
    0xcbe8e823, 0xa1dddd7c, 0xe874749c, 0x3e1f1f21, 0x964b4bdd, 0x61bdbddc, 0x0d8b8b86, 0x0f8a8a85,
    0xe0707090, 0x7c3e3e42, 0x71b5b5c4, 0xcc6666aa, 0x904848d8, 0x06030305, 0xf7f6f601, 0x1c0e0e12,
    0xc26161a3, 0x6a35355f, 0xae5757f9, 0x69b9b9d0, 0x17868691, 0x99c1c158, 0x3a1d1d27, 0x279e9eb9,
    0xd9e1e138, 0xebf8f813, 0x2b9898b3, 0x22111133, 0xd26969bb, 0xa9d9d970, 0x078e8e89, 0x339494a7,
    0x2d9b9bb6, 0x3c1e1e22, 0x15878792, 0xc9e9e920, 0x87cece49, 0xaa5555ff, 0x50282878, 0xa5dfdf7a,
    0x038c8c8f, 0x59a1a1f8, 0x09898980, 0x1a0d0d17, 0x65bfbfda, 0xd7e6e631, 0x844242c6, 0xd06868b8,
    0x824141c3, 0x299999b0, 0x5a2d2d77, 0x1e0f0f11, 0x7bb0b0cb, 0xa85454fc, 0x6dbbbbd6, 0x2c16163a};

/* AES-128 of one block of four big-endian words, rk the 44 round-key words (uniform), te the threadgroup table. */
static inline void aes_encrypt(threadgroup const u32 *te, constant u32 *rk, u32 i0, u32 i1, u32 i2, u32 i3,
                               thread u32 *out) {
    u32 s0 = i0 ^ rk[0], s1 = i1 ^ rk[1], s2 = i2 ^ rk[2], s3 = i3 ^ rk[3];
    for (int r = 1; r < 10; r++) {
        constant u32 *k = rk + 4 * r;
        const u32 t0 = te[s0 >> 24] ^ ROR32(te[(s1 >> 16) & 0xffu], 8) ^ ROR32(te[(s2 >> 8) & 0xffu], 16)
                       ^ ROR32(te[s3 & 0xffu], 24) ^ k[0];
        const u32 t1 = te[s1 >> 24] ^ ROR32(te[(s2 >> 16) & 0xffu], 8) ^ ROR32(te[(s3 >> 8) & 0xffu], 16)
                       ^ ROR32(te[s0 & 0xffu], 24) ^ k[1];
        const u32 t2 = te[s2 >> 24] ^ ROR32(te[(s3 >> 16) & 0xffu], 8) ^ ROR32(te[(s0 >> 8) & 0xffu], 16)
                       ^ ROR32(te[s1 & 0xffu], 24) ^ k[2];
        const u32 t3 = te[s3 >> 24] ^ ROR32(te[(s0 >> 16) & 0xffu], 8) ^ ROR32(te[(s1 >> 8) & 0xffu], 16)
                       ^ ROR32(te[s2 & 0xffu], 24) ^ k[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
#define AES_SB(x) ((te[(x) & 0xffu] >> 16) & 0xffu)
    out[0] = ((AES_SB(s0 >> 24) << 24) ^ (AES_SB(s1 >> 16) << 16) ^ (AES_SB(s2 >> 8) << 8) ^ AES_SB(s3)) ^ rk[40];
    out[1] = ((AES_SB(s1 >> 24) << 24) ^ (AES_SB(s2 >> 16) << 16) ^ (AES_SB(s3 >> 8) << 8) ^ AES_SB(s0)) ^ rk[41];
    out[2] = ((AES_SB(s2 >> 24) << 24) ^ (AES_SB(s3 >> 16) << 16) ^ (AES_SB(s0 >> 8) << 8) ^ AES_SB(s1)) ^ rk[42];
    out[3] = ((AES_SB(s3 >> 24) << 24) ^ (AES_SB(s0 >> 16) << 16) ^ (AES_SB(s1 >> 8) << 8) ^ AES_SB(s2)) ^ rk[43];
#undef AES_SB
}

/* Mode 4's nonce of try k: E0(c0) ^ E1(c0) || E0(c1) ^ E1(c1), c_i = LE64(k) || LE64(i), as big-endian words.
 * The two keys' round keys are in the table at ctab[19] (E0's 44 words, then E1's). */
static inline void aes_nonce_of(threadgroup const u32 *te, constant u32 *ctab, u64 k, thread u32 *out) {
    constant u32 *k0 = ctab + ctab[19];
    constant u32 *k1 = k0 + 44;
    const u32 c0 = bswap((u32)k), c1 = bswap((u32)(k >> 32));
    u32 a[4], b[4];
    for (u32 i = 0u; i < 2u; i++) {
        const u32 c2 = i << 24;
        aes_encrypt(te, k0, c0, c1, c2, 0u, a);
        aes_encrypt(te, k1, c0, c1, c2, 0u, b);
        for (u32 x = 0u; x < 4u; x++) out[4u * i + x] = a[x] ^ b[x];
    }
}

/* A pins try from the 32 bytes its digests' slot holds (`outs`, big-endian words): positions o0 first through the
 * two filters, then the cold check of every position, reported as `mode`. Modes 4 and 5. */
static inline void pins_try(device const u32 *job, device const u32 *tab, constant u32 *cjob, constant u32 *ctab,
                            u32 o0, u32 h, u32 order, u32 near_off, thread const u32 *outs, u64 k, u32 mode,
                            device atomic_uint *cnt, device u32 *hits, u32 cap) {
    u32 z1_top, z0_top;
    if (FC_SPEC) {
        z1_top = template_digest_top_spec(cjob, ctab, 1u + o0, FC_Q1, FC_R1, FC_SPILL1, FC_NB1, outs);
        z0_top = template_digest_top_spec(cjob, ctab, 2u + o0, FC_Q2, FC_R2, FC_SPILL2, FC_NB2, outs);
    } else {
        u32 z1_w[8], z0_w[8];
        template_digest_generic(cjob, ctab, 1u + o0, outs, z1_w);
        template_digest_generic(cjob, ctab, 2u + o0, outs, z0_w);
        z1_top = z1_w[0]; z0_top = z0_w[0];
    }
    if (near_top16(tab, near_off, z0_top, z1_top) && near_top32(job, ctab, o0, z0_top, z1_top)) {
        int kid = pins_verify_cold(job, tab, cjob, ctab, o0, h, order, outs);
        if (kid >= 0) report(job, cnt, hits, cap, k, (u32)kid, mode);
    }
}

/* Mode 4, fresh-aligned: mode 1 with the AES nonce. The table is mode 1's, the round keys in place of the seed's
 * rounds. The threadgroup copies the AES table before any thread may return. */
kernel void lqsb_pins_aligned(device const u32 *job [[buffer(0)]], device const u32 *tab [[buffer(1)]],
                              constant Args &a [[buffer(2)]], device atomic_uint *cnt [[buffer(3)]],
                              device u32 *hits [[buffer(4)]],
                              constant u32 *cjob [[buffer(5)]], constant u32 *ctab [[buffer(6)]],
                              uint idx [[thread_position_in_grid]],
                              uint lid [[thread_index_in_threadgroup]],
                              uint lsize [[threads_per_threadgroup]]) {
    threadgroup u32 te[256];
    for (u32 i = lid; i < 256u; i += lsize) te[i] = AES_TE0[i];
    threadgroup_barrier(mem_flags::mem_threadgroup);
    const u32 stride = a.stride > 0u ? a.stride : 1u;
    const u64 off0 = (u64)idx * stride;
    if (off0 >= a.count) return;
    const u32 todo = (u32)min((u64)stride, (u64)a.count - off0);
    const u32 h = ctab[17], order = ctab[18] >> 2;
    const u32 o0 = FC_SPEC ? FC_O0 : cjob[order];
    const u32 near_off = ctab[12];
    for (u32 it = 0u; it < todo; it++) {
        const u64 k = a.base + off0 + it;
        u32 nonce[8], outs[8];
        aes_nonce_of(te, ctab, k, nonce);
        if (FC_SPEC) {
            template_digest_spec(cjob, ctab, 0u, FC_Q0, FC_R0, FC_SPILL0, FC_NB0, nonce, outs);
        } else {
            template_digest_generic(cjob, ctab, 0u, nonce, outs);
        }
        pins_try(job, tab, cjob, ctab, o0, h, order, near_off, outs, k, 4u, cnt, hits, a.cap);
    }
}

/* Mode 5, two-level: one epoch of 2^32 tries. The digests' slot is the last 32 bytes of each preimage, the job's
 * value with nLockTime (bytes 24 .. 28, little-endian) set to j ^ mask for try j; descriptor 0 is not read. */
kernel void lqsb_pins_epoch(device const u32 *job [[buffer(0)]], device const u32 *tab [[buffer(1)]],
                            constant Args &a [[buffer(2)]], device atomic_uint *cnt [[buffer(3)]],
                            device u32 *hits [[buffer(4)]],
                            constant u32 *cjob [[buffer(5)]], constant u32 *ctab [[buffer(6)]],
                            uint idx [[thread_position_in_grid]]) {
    const u32 stride = a.stride > 0u ? a.stride : 1u;
    const u64 off0 = (u64)idx * stride;
    if (off0 >= a.count) return;
    const u32 todo = (u32)min((u64)stride, (u64)a.count - off0);
    const u32 h = ctab[17], order = ctab[18] >> 2;
    const u32 o0 = FC_SPEC ? FC_O0 : cjob[order];
    const u32 near_off = ctab[12];
    const u32 val = ctab[16] >> 2;
    u32 v[8];
    for (u32 x = 0u; x < 8u; x++) v[x] = bswap(cjob[val + x]);
    const u32 mask = cjob[val + 8u];
    for (u32 it = 0u; it < todo; it++) {
        const u64 k = a.base + off0 + it;
        v[6] = bswap((u32)k ^ mask);
        pins_try(job, tab, cjob, ctab, o0, h, order, near_off, v, k, 5u, cnt, hits, a.cap);
    }
}

/* ============================================================ mode 3: legacy subset */

/* The subset of a rank, in lexicographic order: c[0] < ... < c[P - 1], indices into pos. */
template <int P>
static void subset_unrank(device const u32 *tab, int n, u64 r, thread int *c) {
    device const u32 *bn = tab + tab[26];
    int x = 0;
    for (int i = 0; i < P; i++) {
        const int left = P - 1 - i;
        while (1) {
            const u32 at = 2u * (u32)((n - 1 - x) * (P + 1) + left);
            const u64 b = (u64)bn[at] | ((u64)bn[at + 1] << 32);
            if (r < b) break;
            r -= b;
            x++;
        }
        c[i] = x++;
    }
}

__attribute__((noinline))
static void subset_check_cold(device const u32 *job, device const u32 *tab, constant u32 *ctab,
                              thread const u32 *st, u64 rank,
                              device atomic_uint *cnt, device u32 *hits, u32 cap) {
    u32 zs[8];
    outer(st, zs);
    u64 z1[4], z0[4];
    limbs(zs, z1);
    for (int i = 0; i < 4; i++) z0[i] = (u64)ctab[32 + 2 * i] | ((u64)ctab[33 + 2 * i] << 32);
    int kid = check_full(job, tab, 0u, z0, z1);
    if (kid >= 0) report(job, cnt, hits, cap, rank, (u32)kid, 3u);
}

/* The end of a try, from the hash state at q: the shared blocks (uniform constant reads!), outer_top, 2-stage filter. */
static inline void subset_end(device const u32 *job, device const u32 *tab, constant u32 *ctab,
                              thread const u32 *at_q, u64 rank,
                              device atomic_uint *cnt, device u32 *hits, u32 cap) {
    u32 st[8];
    for (int x = 0; x < 8; x++) st[x] = at_q[x];
    const u32 n_post = FC_SPEC ? FC_NPOST : ctab[25];
    constant u32 *post_kw = ctab + ctab[30];
    for (u32 o = 0; o < n_post; o++) compress_kw_const(st, post_kw + 64u * o);
    const u32 z1_top = outer_top(st);
    const u32 z0_top = ctab[39];
    if (near_top16(tab, ctab[12], z0_top, z1_top) && near_top32(job, ctab, 0u, z0_top, z1_top)) {
        subset_check_cold(job, tab, ctab, st, rank, cnt, hits, cap);
    }
}

/* `run` consecutive ranks a thread, each resumed from the first deletion that differs from the rank before. */
template <int P>
static void subset_runs(device const u32 *job, device const u32 *tab, constant u32 *ctab,
                        u64 base, u32 count, u32 run, u64 first,
                        device atomic_uint *cnt, device u32 *hits, u32 cap) {
    if (first >= count) return;
    const u64 last = first + run < count ? first + run : count;
    const int n_ent = (int)ctab[16];
    const u32 cofs = ctab[18], q = ctab[19];
    device const uchar *code = (device const uchar *)job + ctab[21];
    device const u32 *pos = job + (ctab[22] >> 2);
    device const u32 *mid = job + (ctab[23] >> 2);
    device const u32 *mid_at = job + (ctab[24] >> 2);
    device const u32 *bw = tab + ctab[27];
    const u32 stride = ctab[28];
    device const u32 *full_kw = tab + ctab[29];
    int c[P];
    subset_unrank<P>(tab, n_ent, base + first, c);
    int dm[P];
    #pragma unroll
    for (int k = 0; k < P; k++) dm[k] = (int)(cofs + pos[c[k]]) - k * PUSH;
    u32 S[P][8];
    u32 sb[P];
    #pragma unroll
    for (int x = 0; x < 8; x++) S[0][x] = mid[8 * c[0] + x];
    sb[0] = mid_at[c[0]];
    int j0 = 0;
    for (u64 r = first;;) {
        u32 st[8];
        u32 m = 0u;
        /* Explicit constant-index load from S/sb so S[P][8] stays in registers instead of spilling. */
        #pragma unroll
        for (int k = 0; k < P; k++) {
            if (k == j0) {
                #pragma unroll
                for (int x = 0; x < 8; x++) st[x] = S[k][x];
                m = sb[k];
            }
        }
        for (; m < q; m += 64u) {
            #pragma unroll
            for (int k = 0; k < P; k++)
                if (k >= j0 && (u32)dm[k] >= m && (u32)dm[k] < m + 64u) {
                    #pragma unroll
                    for (int x = 0; x < 8; x++) S[k][x] = st[x];
                    sb[k] = m;
                }
            if (dm[P - 1] <= (int)m) {
                compress_kw_dev(st, full_kw + 64u * (m >> 6));
                continue;
            }
            u32 w[16];
            #pragma unroll
            for (int wi = 0; wi < 16; wi++) {
                int at = (int)m + 4 * wi, n = 0, split = 0;
                #pragma unroll
                for (int k = 0; k < P; k++) {
                    n += dm[k] <= at;
                    split |= dm[k] > at && dm[k] < at + 4;
                }
                if (!split) {
                    u32 bo = (u32)(at - (int)cofs + n * PUSH);
                    w[wi] = bw[(bo & 3u) * stride + (bo >> 2)];
                } else {
                    u32 v = 0;
                    for (int b = 0; b < 4; b++) {
                        int nb = 0;
                        #pragma unroll
                        for (int k = 0; k < P; k++) nb += dm[k] <= at + b;
                        v = (v << 8) | code[at + b - (int)cofs + nb * PUSH];
                    }
                    w[wi] = v;
                }
            }
            compress_scalar(st, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7],
                            w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15]);
        }
        #pragma unroll
        for (int k = 0; k < P; k++)
            if (k >= j0 && (u32)dm[k] >= q) {
                #pragma unroll
                for (int x = 0; x < 8; x++) S[k][x] = st[x];
                sb[k] = q;
            }
        subset_end(job, tab, ctab, st, base + r, cnt, hits, cap);
        if (++r == last) break;
        int i = P - 1;
        while (c[i] == n_ent - P + i) i--;
        c[i]++;
        #pragma unroll
        for (int k = 1; k < P; k++)
            if (k > i) c[k] = c[k - 1] + 1;
        #pragma unroll
        for (int k = 0; k < P; k++)
            if (k >= i) dm[k] = (int)(cofs + pos[c[k]]) - k * PUSH;
        j0 = i;
    }
}

#define SUBSET_KERNEL(P)                                                                                            \
    kernel void lqsb_subset_##P(device const u32 *job [[buffer(0)]], device const u32 *tab [[buffer(1)]],           \
                                constant Args &a [[buffer(2)]], device atomic_uint *cnt [[buffer(3)]],              \
                                device u32 *hits [[buffer(4)]],                                                     \
                                constant u32 *cjob [[buffer(5)]], constant u32 *ctab [[buffer(6)]],                 \
                                uint idx [[thread_position_in_grid]]) {                                             \
        (void)cjob;                                                                                                 \
        subset_runs<P>(job, tab, ctab, a.base, a.count, a.run, (u64)idx * a.run, cnt, hits, a.cap);                 \
    }
SUBSET_KERNEL(3) SUBSET_KERNEL(4) SUBSET_KERNEL(5)

/* The table layout this source reads; the backend compares it with Rust's before registering. */
kernel void lqsb_table_version(device u32 *out [[buffer(0)]], uint idx [[thread_position_in_grid]]) {
    if (idx == 0) out[0] = TABLE_VERSION;
}
