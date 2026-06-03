#pragma once

enum NirMode {
  NIR_MD5_PASS_SALT = 10,
  NIR_MD5_SALT_PASS = 11,
};

#define MAX_PW_LEN 63
#define MAX_SALT_LEN 51
#define MAX_MSG_LEN 120

__device__ inline int digest_eq_len(const uint8_t* d, const uint8_t* t, int len) {
  for (int i = 0; i < len; ++i)
    if (d[i] != t[i]) return 0;
  return 1;
}

#ifdef __cplusplus
extern "C" {
#endif
int nir_cuda_available(void);
int nir_salted_md5_set(
    int mode,
    const uint8_t* host_digests,
    const char* host_salt_blob,
    const int* host_salt_off,
    const int* host_salt_len,
    int n_salts);
void nir_salted_md5_clear(void);
int nir_salted_md5_attack_batch(
    const char* host_pw_blob,
    const int* host_pw_off,
    const int* host_pw_len,
    int n_pw);
int nir_salted_md5_get_results(
    int* host_found,
    int* host_pw_lens,
    char* host_pw_buf,
    int n_salts);
#ifdef __cplusplus
}
#endif
