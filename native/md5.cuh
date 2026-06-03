#pragma once
#include <stdint.h>

__host__ __device__ inline uint32_t rol(uint32_t x, uint32_t n) {
  return (x << n) | (x >> (32 - n));
}

/* MD5 одного блока 64 байт; len <= 55 (достаточно для паролей НИР). */
__host__ __device__ void md5_digest(const uint8_t* msg, int len, uint8_t out[16]) {
  uint32_t h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476;

  uint8_t block[64];
#pragma unroll
  for (int i = 0; i < 64; ++i) block[i] = 0;
  for (int i = 0; i < len; ++i) block[i] = msg[i];
  block[len] = 0x80;
  uint64_t bitlen = (uint64_t)len * 8;
  block[56] = (uint8_t)(bitlen);
  block[57] = (uint8_t)(bitlen >> 8);
  block[58] = (uint8_t)(bitlen >> 16);
  block[59] = (uint8_t)(bitlen >> 24);
  block[60] = (uint8_t)(bitlen >> 32);
  block[61] = (uint8_t)(bitlen >> 40);
  block[62] = (uint8_t)(bitlen >> 48);
  block[63] = (uint8_t)(bitlen >> 56);

  uint32_t w[16];
#pragma unroll
  for (int i = 0; i < 16; ++i) {
    w[i] = (uint32_t)block[i * 4] | ((uint32_t)block[i * 4 + 1] << 8) |
           ((uint32_t)block[i * 4 + 2] << 16) | ((uint32_t)block[i * 4 + 3] << 24);
  }

  uint32_t a = h0, b = h1, c = h2, d = h3;
  const uint32_t k[64] = {
      0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
      0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
      0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
      0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
      0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
      0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
      0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
      0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
      0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
      0xeb86d391};
  const uint32_t s[64] = {
      7,  12, 17, 22, 7,  12, 17, 22, 7,  12, 17, 22, 7,  12, 17, 22, 5,  9,  14, 20, 5,  9,
      14, 20, 5,  9,  14, 20, 5,  9,  14, 20, 4,  11, 16, 23, 4,  11, 16, 23, 4,  11, 16, 23,
      4,  11, 16, 23, 6,  10, 15, 21, 6,  10, 15, 21, 6,  10, 15, 21, 6,  10, 15, 21};

  for (int i = 0; i < 64; ++i) {
    uint32_t f, g;
    if (i < 16) {
      f = (b & c) | ((~b) & d);
      g = i;
    } else if (i < 32) {
      f = (d & b) | ((~d) & c);
      g = (5 * i + 1) & 15;
    } else if (i < 48) {
      f = b ^ c ^ d;
      g = (3 * i + 5) & 15;
    } else {
      f = c ^ (b | (~d));
      g = (7 * i) & 15;
    }
    uint32_t temp = d;
    d = c;
    c = b;
    b = b + rol(a + f + k[i] + w[g], s[i]);
    a = temp;
  }

  h0 += a;
  h1 += b;
  h2 += c;
  h3 += d;

  out[0] = (uint8_t)(h0);
  out[1] = (uint8_t)(h0 >> 8);
  out[2] = (uint8_t)(h0 >> 16);
  out[3] = (uint8_t)(h0 >> 24);
  out[4] = (uint8_t)(h1);
  out[5] = (uint8_t)(h1 >> 8);
  out[6] = (uint8_t)(h1 >> 16);
  out[7] = (uint8_t)(h1 >> 24);
  out[8] = (uint8_t)(h2);
  out[9] = (uint8_t)(h2 >> 8);
  out[10] = (uint8_t)(h2 >> 16);
  out[11] = (uint8_t)(h2 >> 24);
  out[12] = (uint8_t)(h3);
  out[13] = (uint8_t)(h3 >> 8);
  out[14] = (uint8_t)(h3 >> 16);
  out[15] = (uint8_t)(h3 >> 24);
}

__device__ int digest_eq(const uint8_t d[16], const uint8_t* t) {
#pragma unroll
  for (int i = 0; i < 16; ++i)
    if (d[i] != t[i]) return 0;
  return 1;
}
