#ifndef AEGISCRYPT_H
#define AEGISCRYPT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AEGIS_API_MAJOR 1
#define AEGIS_API_MINOR 1
#define AEGIS_MLKEM768_PUBLIC_KEY_LEN 1184
#define AEGIS_MLKEM768_PRIVATE_KEY_LEN 2400
#define AEGIS_X25519_KEY_LEN 32
#define AEGIS_RECIPIENT_ID_LEN 16
#define AEGIS_MAX_PASSWORD_LEN 1024
#define AEGIS_MAX_PATH_LEN 32768
#define AEGIS_DEFAULT_CHUNK_SIZE 1048576u

typedef enum aegis_status {
    AEGIS_SUCCESS = 0,
    AEGIS_INVALID_ARGUMENT = 1,
    AEGIS_IO_FAILURE = 2,
    AEGIS_OUTPUT_EXISTS = 3,
    AEGIS_AUTHENTICATION_FAILURE = 4,
    AEGIS_RESOURCE_LIMIT = 5,
    AEGIS_UNSUPPORTED_PROFILE = 6,
    AEGIS_CRYPTO_FAILURE = 7,
    AEGIS_PUBLICATION_DURABILITY_FAILURE = 8,
    AEGIS_OPERATION_CANCELLED = 9,
    AEGIS_INTERNAL_FAILURE = 255
} aegis_status;

typedef uint8_t (*aegis_progress_callback)(
    uint64_t bytes_processed, uint64_t total_bytes, void *context);
typedef uint8_t (*aegis_folder_progress_callback)(
    uint64_t files_completed, uint64_t files_total,
    uint64_t bytes_processed, uint64_t total_bytes, void *context);

/* Version is returned as (major << 16) | minor. */
uint32_t aegis_api_version(void);
const char *aegis_status_name(int32_t status);

/*
 * Paths are UTF-8 byte sequences (no NUL terminator required). A zero
 * chunk_size selects the secure default (1 MiB); otherwise the format accepts
 * 64 KiB multiples from 64 KiB through 4 MiB.
 */
int32_t aegis_encrypt_file_password(
    const uint8_t *input, size_t input_len,
    const uint8_t *output, size_t output_len,
    const uint8_t *password, size_t password_len,
    uint32_t chunk_size);

int32_t aegis_decrypt_file_password(
    const uint8_t *input, size_t input_len,
    const uint8_t *output, size_t output_len,
    const uint8_t *password, size_t password_len);

int32_t aegis_encrypt_file_password_with_progress(
    const uint8_t *input, size_t input_len,
    const uint8_t *output, size_t output_len,
    const uint8_t *password, size_t password_len,
    uint32_t chunk_size, aegis_progress_callback progress, void *context);

int32_t aegis_decrypt_file_password_with_progress(
    const uint8_t *input, size_t input_len,
    const uint8_t *output, size_t output_len,
    const uint8_t *password, size_t password_len,
    aegis_progress_callback progress, void *context);

/*
 * Folder operations keep each container/file atomic. If cancelled or a later
 * file fails, already completed outputs remain; the folder is incomplete.
 * The callback returns nonzero to continue. total_bytes is UINT64_MAX until
 * all files complete.
 */
int32_t aegis_encrypt_folder_password_with_progress(
    const uint8_t *input, size_t input_len,
    const uint8_t *output, size_t output_len,
    const uint8_t *password, size_t password_len,
    uint32_t chunk_size, aegis_folder_progress_callback progress, void *context);

int32_t aegis_decrypt_folder_password_with_progress(
    const uint8_t *input, size_t input_len,
    const uint8_t *output, size_t output_len,
    const uint8_t *password, size_t password_len,
    aegis_folder_progress_callback progress, void *context);

int32_t aegis_encrypt_file_recipient(
    const uint8_t *input, size_t input_len,
    const uint8_t *output, size_t output_len,
    const uint8_t recipient_id[AEGIS_RECIPIENT_ID_LEN],
    const uint8_t mlkem_public_key[AEGIS_MLKEM768_PUBLIC_KEY_LEN],
    const uint8_t x25519_public_key[AEGIS_X25519_KEY_LEN],
    uint32_t chunk_size);

int32_t aegis_decrypt_file_recipient(
    const uint8_t *input, size_t input_len,
    const uint8_t *output, size_t output_len,
    const uint8_t recipient_id[AEGIS_RECIPIENT_ID_LEN],
    const uint8_t mlkem_private_key[AEGIS_MLKEM768_PRIVATE_KEY_LEN],
    const uint8_t x25519_private_key[AEGIS_X25519_KEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif
