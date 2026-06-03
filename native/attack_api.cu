#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>

#include "attack_api.cuh"
#include "md5.cuh"

__device__ void nir_md5_salted(
    int mode,
    const char* pw,
    int pw_len,
    const char* salt,
    int salt_len,
    uint8_t* dig) {
  uint8_t msg[MAX_MSG_LEN];
  int n = 0;

  if (mode == NIR_MD5_PASS_SALT) {
    for (int i = 0; i < pw_len && n < MAX_MSG_LEN; ++i) msg[n++] = (uint8_t)pw[i];
    for (int i = 0; i < salt_len && n < MAX_MSG_LEN; ++i) msg[n++] = (uint8_t)salt[i];
  } else {
    for (int i = 0; i < salt_len && n < MAX_MSG_LEN; ++i) msg[n++] = (uint8_t)salt[i];
    for (int i = 0; i < pw_len && n < MAX_MSG_LEN; ++i) msg[n++] = (uint8_t)pw[i];
  }
  md5_digest(msg, n, dig);
}

static int g_smd5_mode = 0;
static int g_smd5_n_salts = 0;
static uint8_t* g_smd5_d_digests = nullptr;
static char* g_smd5_d_salt_blob = nullptr;
static int* g_smd5_d_salt_off = nullptr;
static int* g_smd5_d_salt_len = nullptr;
static int* g_smd5_d_pw_hit = nullptr;
static char* g_smd5_d_cracked_pw = nullptr;
static int* g_smd5_d_cracked_pw_len = nullptr;
static int* g_smd5_d_batch_new_hits = nullptr;

static int check_cuda(cudaError_t e, const char* what) {
  if (e != cudaSuccess) {
    fprintf(stderr, "CUDA error %s: %s\n", what, cudaGetErrorString(e));
    return -1;
  }
  return 0;
}

__global__ void salted_md5_kernel(
    int mode,
    int n_salts,
    int pw_start,
    int n_pw_chunk,
    const uint8_t* __restrict__ digests,
    const char* __restrict__ salt_blob,
    const int* __restrict__ salt_off,
    const int* __restrict__ salt_len,
    const char* __restrict__ pw_blob,
    const int* __restrict__ pw_off,
    const int* __restrict__ pw_len,
    int* __restrict__ pw_hit,
    char* __restrict__ cracked_pw,
    int* __restrict__ cracked_pw_len,
    int* __restrict__ batch_new_hits) {
  size_t tid = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
  size_t total = (size_t)n_pw_chunk * (size_t)n_salts;
  if (tid >= total) return;

  int pw_local = (int)(tid / (size_t)n_salts);
  int salt_idx = (int)(tid % (size_t)n_salts);
  int pw_idx = pw_start + pw_local;

  if (pw_hit[salt_idx] >= 0) return;

  int off = pw_off[pw_idx];
  int plen = pw_len[pw_idx];
  if (plen <= 0 || plen > MAX_PW_LEN) return;

  char pw[MAX_PW_LEN];
  for (int k = 0; k < plen; ++k) pw[k] = pw_blob[off + k];

  int soff = salt_off[salt_idx];
  int slen = salt_len[salt_idx];
  if (slen <= 0 || slen > MAX_SALT_LEN) return;

  char salt[MAX_SALT_LEN];
  for (int k = 0; k < slen; ++k) salt[k] = salt_blob[soff + k];

  uint8_t dig[16];
  nir_md5_salted(mode, pw, plen, salt, slen, dig);
  if (!digest_eq_len(dig, digests + salt_idx * 16, 16)) return;

  int expected = -1;
  if (atomicCAS(&pw_hit[salt_idx], expected, pw_idx) != expected) return;

  cracked_pw_len[salt_idx] = plen;
  char* dst = cracked_pw + (size_t)salt_idx * (size_t)MAX_PW_LEN;
  for (int k = 0; k < plen; ++k) dst[k] = pw[k];
  if (batch_new_hits) atomicAdd(batch_new_hits, 1);
}

extern "C" int nir_cuda_available() {
  int n = 0;
  return cudaGetDeviceCount(&n) == cudaSuccess && n > 0;
}

extern "C" void nir_salted_md5_clear() {
  if (g_smd5_d_digests) cudaFree(g_smd5_d_digests);
  if (g_smd5_d_salt_blob) cudaFree(g_smd5_d_salt_blob);
  if (g_smd5_d_salt_off) cudaFree(g_smd5_d_salt_off);
  if (g_smd5_d_salt_len) cudaFree(g_smd5_d_salt_len);
  if (g_smd5_d_pw_hit) cudaFree(g_smd5_d_pw_hit);
  if (g_smd5_d_cracked_pw) cudaFree(g_smd5_d_cracked_pw);
  if (g_smd5_d_cracked_pw_len) cudaFree(g_smd5_d_cracked_pw_len);
  if (g_smd5_d_batch_new_hits) cudaFree(g_smd5_d_batch_new_hits);
  g_smd5_d_digests = nullptr;
  g_smd5_d_salt_blob = nullptr;
  g_smd5_d_salt_off = nullptr;
  g_smd5_d_salt_len = nullptr;
  g_smd5_d_pw_hit = nullptr;
  g_smd5_d_cracked_pw = nullptr;
  g_smd5_d_cracked_pw_len = nullptr;
  g_smd5_d_batch_new_hits = nullptr;
  g_smd5_mode = 0;
  g_smd5_n_salts = 0;
}

extern "C" int nir_salted_md5_set(
    int mode,
    const uint8_t* host_digests,
    const char* host_salt_blob,
    const int* host_salt_off,
    const int* host_salt_len,
    int n_salts) {
  nir_salted_md5_clear();
  if (n_salts <= 0) return 0;
  if (mode != NIR_MD5_PASS_SALT && mode != NIR_MD5_SALT_PASS) return -1;

  for (int i = 0; i < n_salts; ++i) {
    if (host_salt_len[i] < 0 || host_salt_len[i] > MAX_SALT_LEN) return -1;
  }

  size_t salt_blob_sz = 0;
  if (n_salts > 0) {
    salt_blob_sz = (size_t)host_salt_off[n_salts - 1] + (size_t)host_salt_len[n_salts - 1];
  }

  if (check_cuda(cudaMalloc(&g_smd5_d_digests, (size_t)n_salts * 16), "smd5 dig")) return -1;
  if (salt_blob_sz > 0) {
    if (check_cuda(cudaMalloc(&g_smd5_d_salt_blob, salt_blob_sz), "smd5 salt blob")) return -1;
    if (check_cuda(
            cudaMemcpy(g_smd5_d_salt_blob, host_salt_blob, salt_blob_sz, cudaMemcpyHostToDevice),
            "smd5 cpy salt blob"))
      return -1;
  }
  if (check_cuda(cudaMalloc(&g_smd5_d_salt_off, (size_t)n_salts * sizeof(int)), "smd5 off")) return -1;
  if (check_cuda(cudaMalloc(&g_smd5_d_salt_len, (size_t)n_salts * sizeof(int)), "smd5 len")) return -1;
  if (check_cuda(cudaMalloc(&g_smd5_d_pw_hit, (size_t)n_salts * sizeof(int)), "smd5 hit")) return -1;
  if (check_cuda(cudaMalloc(&g_smd5_d_cracked_pw, (size_t)n_salts * MAX_PW_LEN), "smd5 cpw")) return -1;
  if (check_cuda(cudaMalloc(&g_smd5_d_cracked_pw_len, (size_t)n_salts * sizeof(int)), "smd5 cplen"))
    return -1;
  if (check_cuda(cudaMalloc(&g_smd5_d_batch_new_hits, sizeof(int)), "smd5 batch ctr")) return -1;

  if (check_cuda(
          cudaMemcpy(g_smd5_d_digests, host_digests, (size_t)n_salts * 16, cudaMemcpyHostToDevice),
          "smd5 cpy dig"))
    return -1;
  if (check_cuda(
          cudaMemcpy(g_smd5_d_salt_off, host_salt_off, (size_t)n_salts * sizeof(int), cudaMemcpyHostToDevice),
          "smd5 cpy off"))
    return -1;
  if (check_cuda(
          cudaMemcpy(g_smd5_d_salt_len, host_salt_len, (size_t)n_salts * sizeof(int), cudaMemcpyHostToDevice),
          "smd5 cpy len"))
    return -1;

  int neg1 = -1;
  if (check_cuda(cudaMemset(g_smd5_d_pw_hit, neg1, (size_t)n_salts * sizeof(int)), "smd5 hit init"))
    return -1;
  if (check_cuda(cudaMemset(g_smd5_d_cracked_pw_len, 0, (size_t)n_salts * sizeof(int)), "smd5 cplen init"))
    return -1;

  g_smd5_mode = mode;
  g_smd5_n_salts = n_salts;
  return 0;
}

extern "C" int nir_salted_md5_attack_batch(
    const char* host_pw_blob,
    const int* host_pw_off,
    const int* host_pw_len,
    int n_pw) {
  if (g_smd5_n_salts <= 0 || !g_smd5_d_digests) return -1;
  if (n_pw <= 0) return 0;

  int batch_new = 0;
  for (int i = 0; i < n_pw; ++i) {
    if (host_pw_len[i] < 0 || host_pw_len[i] > MAX_PW_LEN) return -1;
  }

  size_t blob_sz = (size_t)host_pw_off[n_pw - 1] + (size_t)host_pw_len[n_pw - 1];
  char* d_blob = nullptr;
  int* d_off = nullptr;
  int* d_len = nullptr;

  if (check_cuda(cudaMalloc(&d_blob, blob_sz), "smd5 pw blob")) return -1;
  if (check_cuda(cudaMalloc(&d_off, (size_t)n_pw * sizeof(int)), "smd5 pw off")) goto fail;
  if (check_cuda(cudaMalloc(&d_len, (size_t)n_pw * sizeof(int)), "smd5 pw len")) goto fail;
  if (check_cuda(cudaMemcpy(d_blob, host_pw_blob, blob_sz, cudaMemcpyHostToDevice), "smd5 cpy blob")) goto fail;
  if (check_cuda(cudaMemcpy(d_off, host_pw_off, (size_t)n_pw * sizeof(int), cudaMemcpyHostToDevice), "smd5 cpy off"))
    goto fail;
  if (check_cuda(cudaMemcpy(d_len, host_pw_len, (size_t)n_pw * sizeof(int), cudaMemcpyHostToDevice), "smd5 cpy len"))
    goto fail;
  if (check_cuda(cudaMemset(g_smd5_d_batch_new_hits, 0, sizeof(int)), "smd5 batch ctr zero")) goto fail;

  {
    const int threads = 256;
    const size_t max_pw_per_launch = (size_t)1 << 20;
    for (int pw_start = 0; pw_start < n_pw;) {
      int pw_chunk = n_pw - pw_start;
      if ((size_t)pw_chunk > max_pw_per_launch) pw_chunk = (int)max_pw_per_launch;
      size_t grid_threads = (size_t)pw_chunk * (size_t)g_smd5_n_salts;
      int blocks = (int)((grid_threads + (size_t)threads - 1) / (size_t)threads);
      salted_md5_kernel<<<blocks, threads>>>(
          g_smd5_mode,
          g_smd5_n_salts,
          pw_start,
          pw_chunk,
          g_smd5_d_digests,
          g_smd5_d_salt_blob,
          g_smd5_d_salt_off,
          g_smd5_d_salt_len,
          d_blob,
          d_off,
          d_len,
          g_smd5_d_pw_hit,
          g_smd5_d_cracked_pw,
          g_smd5_d_cracked_pw_len,
          g_smd5_d_batch_new_hits);
      if (check_cuda(cudaGetLastError(), "smd5 launch")) goto fail;
      if (check_cuda(cudaDeviceSynchronize(), "smd5 sync")) goto fail;
      pw_start += pw_chunk;
    }
  }

  if (check_cuda(
          cudaMemcpy(&batch_new, g_smd5_d_batch_new_hits, sizeof(int), cudaMemcpyDeviceToHost),
          "smd5 batch ctr read"))
    goto fail;

  cudaFree(d_blob);
  cudaFree(d_off);
  cudaFree(d_len);
  return batch_new;

fail:
  if (d_blob) cudaFree(d_blob);
  if (d_off) cudaFree(d_off);
  if (d_len) cudaFree(d_len);
  return -1;
}

extern "C" int nir_salted_md5_get_results(
    int* host_found,
    int* host_pw_lens,
    char* host_pw_buf,
    int n_salts) {
  if (g_smd5_n_salts <= 0 || n_salts != g_smd5_n_salts) return -1;
  if (check_cuda(
          cudaMemcpy(host_found, g_smd5_d_pw_hit, (size_t)n_salts * sizeof(int), cudaMemcpyDeviceToHost),
          "smd5 get hit"))
    return -1;
  if (check_cuda(
          cudaMemcpy(host_pw_lens, g_smd5_d_cracked_pw_len, (size_t)n_salts * sizeof(int), cudaMemcpyDeviceToHost),
          "smd5 get plen"))
    return -1;
  if (check_cuda(
          cudaMemcpy(host_pw_buf, g_smd5_d_cracked_pw, (size_t)n_salts * MAX_PW_LEN, cudaMemcpyDeviceToHost),
          "smd5 get pw"))
    return -1;
  return 0;
}
