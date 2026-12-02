#pragma once

#include "aegis.h"

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aegiscrypt {

class Error : public std::runtime_error {
public:
    explicit Error(aegis_status status)
        : std::runtime_error(aegis_status_name(static_cast<int32_t>(status))),
          status_(status) {}
    aegis_status status() const noexcept { return status_; }

private:
    aegis_status status_;
};

inline void check(int32_t result) {
    if (result != AEGIS_SUCCESS)
        throw Error(static_cast<aegis_status>(result));
}

inline void encrypt_file(
    std::string_view input, std::string_view output,
    const std::vector<std::uint8_t>& password, std::uint32_t chunk_size = 0) {
    check(aegis_encrypt_file_password(
        reinterpret_cast<const std::uint8_t*>(input.data()), input.size(),
        reinterpret_cast<const std::uint8_t*>(output.data()), output.size(),
        password.data(), password.size(), chunk_size));
}

inline void decrypt_file(
    std::string_view input, std::string_view output,
    const std::vector<std::uint8_t>& password) {
    check(aegis_decrypt_file_password(
        reinterpret_cast<const std::uint8_t*>(input.data()), input.size(),
        reinterpret_cast<const std::uint8_t*>(output.data()), output.size(),
        password.data(), password.size()));
}

inline void encrypt_file_for_recipient(
    std::string_view input, std::string_view output,
    const std::vector<std::uint8_t>& recipient_id,
    const std::vector<std::uint8_t>& mlkem_public_key,
    const std::vector<std::uint8_t>& x25519_public_key,
    std::uint32_t chunk_size = 0) {
    if (recipient_id.size() != AEGIS_RECIPIENT_ID_LEN ||
        mlkem_public_key.size() != AEGIS_MLKEM768_PUBLIC_KEY_LEN ||
        x25519_public_key.size() != AEGIS_X25519_KEY_LEN)
        throw std::invalid_argument("invalid recipient key lengths");
    check(aegis_encrypt_file_recipient(
        reinterpret_cast<const std::uint8_t*>(input.data()), input.size(),
        reinterpret_cast<const std::uint8_t*>(output.data()), output.size(),
        recipient_id.data(), mlkem_public_key.data(), x25519_public_key.data(), chunk_size));
}

inline void decrypt_file_for_recipient(
    std::string_view input, std::string_view output,
    const std::vector<std::uint8_t>& recipient_id,
    const std::vector<std::uint8_t>& mlkem_private_key,
    const std::vector<std::uint8_t>& x25519_private_key) {
    if (recipient_id.size() != AEGIS_RECIPIENT_ID_LEN ||
        mlkem_private_key.size() != AEGIS_MLKEM768_PRIVATE_KEY_LEN ||
        x25519_private_key.size() != AEGIS_X25519_KEY_LEN)
        throw std::invalid_argument("invalid recipient key lengths");
    check(aegis_decrypt_file_recipient(
        reinterpret_cast<const std::uint8_t*>(input.data()), input.size(),
        reinterpret_cast<const std::uint8_t*>(output.data()), output.size(),
        recipient_id.data(), mlkem_private_key.data(), x25519_private_key.data()));
}

} // namespace aegiscrypt
