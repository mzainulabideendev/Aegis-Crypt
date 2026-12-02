#ifndef AEGISCRYPT_H
#define AEGISCRYPT_H
#include <stddef.h>
#include <stdint.h>
#define AEGIS_MLKEM768_PUBLIC_KEY_LEN 1184
#define AEGIS_MLKEM768_PRIVATE_KEY_LEN 2400
#define AEGIS_X25519_KEY_LEN 32
#define AEGIS_RECIPIENT_ID_LEN 16
#ifdef __cplusplus
extern "C" {
#endif
uint32_t aegis_api_version(void);
int32_t aegis_encrypt_file_password(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, uint32_t);
int32_t aegis_decrypt_file_password(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t);
int32_t aegis_encrypt_file_recipient(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t[16], const uint8_t[1184], const uint8_t[32], uint32_t);
int32_t aegis_decrypt_file_recipient(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t[16], const uint8_t[2400], const uint8_t[32]);
#ifdef __cplusplus
}
#endif
#endif
