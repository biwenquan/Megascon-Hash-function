/*
The software is provided by the Institute of Commercial Cryptography Standards
(ICCS), and is used for algorithm submissions in the Next-generation Commercial
Cryptographic Algorithms Program (NGCC).

ICCS doesn't represent or warrant that the operation of the software will be
uninterrupted or error-free in all cases. ICCS will take no responsibility for
the use of the software or the results thereof, if the software is used for any
other purposes.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "CryptHash_AlgorithmInstance.h"

#define ULL unsigned long long

#include "CryptHash_AlgorithmInstance.h"
// #include "megascon_f.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define ULL unsigned long long

// Initial value of the word x_{7,3} (Sect. 2.5, Table 2); all the other words of IV are zero
#define IV_X73 0x030310030004c000ULL

typedef struct __attribute__((aligned(64))) {
    uint64_t w[8][4];
} State2048;

static const unsigned BIT_PERM[8] = {1, 7, 5, 2, 4, 6, 0, 3};

static const unsigned A[8] = { 1,  2,  4,  7, 26, 49, 55, 58 };
static const unsigned B[8] = { 3,  5, 15,  9, 46,  6, 19, 47 };
static const unsigned C[8] = {14, 23, 17, 12, 13, 50, 56, 61 };
static const unsigned D[8] = {36, 60, 24, 40, 37, 25, 57, 28 };

static inline uint64_t rotl64(uint64_t x, unsigned r)
{
    r &= 63;
    return r ? ((x << r) | (x >> (64 - r))) : x;
}

static inline uint64_t round_constant(unsigned round)
{
    uint64_t x = 0x9e3779b97f4a7c15ULL ^ (uint64_t)round;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static void chichi_scalar(State2048 *s)
{
    uint64_t x[8][4];
    memcpy(x, s->w, sizeof(x));

    for (int j = 0; j < 4; j++) {
        s->w[0][j] = x[0][j] ^ (~x[1][j] & x[2][j]);
        s->w[1][j] = x[4][j] ^ (~x[2][j] & x[0][j]);
        s->w[2][j] = x[3][j] ^ (~x[0][j] & x[1][j]);
        s->w[3][j] = ~x[1][j] ^ (~x[4][j] & ~x[5][j]);
        s->w[4][j] = x[2][j] ^ (~x[5][j] & x[6][j]);
        s->w[5][j] = x[5][j] ^ (~x[6][j] & x[7][j]);
        s->w[6][j] = x[6][j] ^ (~x[7][j] & x[3][j]);
        s->w[7][j] = x[7][j] ^ (~x[3][j] & x[4][j]);
    }
}

static void bitperm_scalar(State2048 *s)
{
    uint64_t t[8][4];

    for (int old = 0; old < 8; old++) {
        int nw = (int)BIT_PERM[old];
        for (int j = 0; j < 4; j++) {
            t[nw][j] = s->w[old][j];
        }
    }

    for (int r = 0; r < 8; r++) {
        for (int j = 0; j < 4; j++) {
            s->w[r][j] = t[r][j];
        }
    }
}

static void row_mix_one_scalar(uint64_t x[4], unsigned a, unsigned b,
                               unsigned c, unsigned d)
{
    uint64_t t[4] = {x[0], x[1], x[2], x[3]};

    x[0] = t[0] ^ rotl64(t[1], a) ^ rotl64(t[2], b) ^
           rotl64(t[3], c) ^ rotl64(t[0], d);
    x[1] = t[1] ^ rotl64(t[2], a) ^ rotl64(t[3], b) ^
           rotl64(t[0], c) ^ rotl64(t[1], d);
    x[2] = t[2] ^ rotl64(t[3], a) ^ rotl64(t[0], b) ^
           rotl64(t[1], c) ^ rotl64(t[2], d);
    x[3] = t[3] ^ rotl64(t[0], a) ^ rotl64(t[1], b) ^
           rotl64(t[2], c) ^ rotl64(t[3], d);
}

static void row_mix_scalar(State2048 *s)
{
    for (int i = 0; i < 8; i++) {
        row_mix_one_scalar(s->w[i], A[i], B[i], C[i], D[i]);
    }
}

static void add_constant_scalar(State2048 *s, unsigned round)
{
    s->w[0][0] ^= round_constant(round);
}

void permute2048_scalar(State2048 *s, unsigned rounds)
{
    for (unsigned r = 0; r < rounds; r++) {
        chichi_scalar(s);
        bitperm_scalar(s);
        row_mix_scalar(s);
        add_constant_scalar(s, r);
    }
}

/* The state is a string of 256 bytes. The word x_{i,j} is the little-endian
   integer formed by the bytes 8(4i+j) .. 8(4i+j)+7 (Sect. 2.4 of the
   specification), independently of the endianness of the platform. */
static uint64_t load64_le(const unsigned char *p)
{
    uint64_t x = 0;
    for (int i = 7; i >= 0; i--) {
        x = (x << 8) | p[i];
    }
    return x;
}

static void store64_le(unsigned char *p, uint64_t x)
{
    for (int i = 0; i < 8; i++) {
        p[i] = (unsigned char)(x >> (8 * i));
    }
}

void permutation(unsigned char *state, unsigned rounds)
{
    State2048 s;
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 4; j++) {
            s.w[i][j] = load64_le(state + 8 * (4 * i + j));
        }
    }
    permute2048_scalar(&s, rounds);
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 4; j++) {
            store64_le(state + 8 * (4 * i + j), s.w[i][j]);
        }
    }
}

/// @brief The hash function based on F-sponge construction
/// @param[in] hash The hash length in BYTES (should be equal to 96)
/// @param[in] rate The rate in BYTES (should be equal to 152)
/// @param[in] input The base address of message
/// @param[in] input_len_bits The length of message in BITS
/// @param[in] output_len_bits The length of digest in BITS (should be equal to hash)
/// @param[out] output The base address of digest
/// @return 0 for success, -1 for error
int hash_Fsponge(int hash, int rate, const unsigned char *input, ULL input_len_bits, int output_len_bits, unsigned char *output){
    if (rate != 152 || hash != 96 || output_len_bits != hash * 8 || input_len_bits > (UINT64_MAX - 8*rate)){
        //printf("Invalid rate or hash length\n");
        return -1;
    }
    unsigned char state[256];
    // initialization: I <- IV (domain separation)
    memset(state, 0, sizeof(state));
    store64_le(state + 248, IV_X73);
    // padding
    ULL padded_input_len_bits = ((input_len_bits + rate*8) / (rate*8)) * rate*8;
    ULL padded_input_len = padded_input_len_bits / 8;
    unsigned char *padded_input = (unsigned char *)malloc(padded_input_len);
    if (padded_input == NULL) {
        return -1;
    }
    memset(padded_input, 0, padded_input_len);
    ULL full_bytes = input_len_bits / 8;
    int remaining_bits = input_len_bits % 8;
    if (full_bytes > 0) {
        memcpy(padded_input, input, full_bytes);
    }
    // padding M || 1 || 0^*: bits are numbered from the least significant bit of each byte
    if (remaining_bits > 0) {
        // the interface stores the last remaining_bits bits of the message in the high-order
        // bits of the last byte: move them to the low-order bits, then append the bit 1
        padded_input[full_bytes] = (unsigned char)((input[full_bytes] >> (8 - remaining_bits)) | (1u << remaining_bits));
    } else {
        padded_input[full_bytes] = 0x01; // for whole bytes, the padding appends the byte 0x01
    }
    // absorbing phase
    ULL blocks = padded_input_len / rate;
    unsigned char forward[256];
    memset(forward, 0, sizeof(forward));
    for (ULL i = 0; i < blocks; i++) {
        for (int j = 0; j < rate; j++) {
            state[j] ^= padded_input[i * rate + j];
        }
        if (i == blocks - 1) {
            state[248] ^= 0x01; // last block: xor the constant 1 (x_{7,3} ^= 1)
        }
        memcpy(forward + rate, state + rate, 256 - rate);
        permutation(state, 16);
        // feedforward
        for (int j = rate; j < 256; j++) {
            state[j] ^= forward[j];
        }
    }
    // squeezing phase
    for (int i = 0; i < hash; i ++){
        output[i] = state[256 - hash + i];
    }
    free(padded_input);
    return 0;
}

int CryptHash(int digest_len_bits, const unsigned char *msg, unsigned long long msg_len_bits, unsigned char *digest)
{
    if(digest_len_bits != DIGEST_BIT_LENGTH) {
        return -1;
    }
    return hash_Fsponge(digest_len_bits / 8, 152, msg, msg_len_bits, digest_len_bits, digest);
}
