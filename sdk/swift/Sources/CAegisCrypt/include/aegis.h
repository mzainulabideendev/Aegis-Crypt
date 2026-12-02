#ifndef AEGISCRYPT_H
#define AEGISCRYPT_H
#include <stddef.h>
#include <stdint.h>
#define AEGIS_API_MAJOR 1
#define AEGIS_API_MINOR 1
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
typedef uint8_t (*aegis_progress_callback)(uint64_t, uint64_t, void *);
typedef uint8_t (*aegis_folder_progress_callback)(uint64_t, uint64_t, uint64_t, uint64_t, void *);
int32_t aegis_encrypt_file_password_with_progress(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, uint32_t, aegis_progress_callback, void *);
int32_t aegis_decrypt_file_password_with_progress(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, aegis_progress_callback, void *);
int32_t aegis_encrypt_folder_password_with_progress(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, uint32_t, aegis_folder_progress_callback, void *);
int32_t aegis_decrypt_folder_password_with_progress(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, aegis_folder_progress_callback, void *);
int32_t aegis_encrypt_file_recipient(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t[16], const uint8_t[1184], const uint8_t[32], uint32_t);
int32_t aegis_decrypt_file_recipient(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t[16], const uint8_t[2400], const uint8_t[32]);
#ifdef __cplusplus
}
#endif
#endif
