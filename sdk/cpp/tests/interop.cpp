#include "aegis.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

int main(int argc, char** argv) {
    if (argc != 2)
        return 2;
    const fs::path root(argv[1]);
    const auto load_vector = [&root](const std::string& name) {
        std::ifstream vector_file(root / "tests/vectors" / name);
        std::string hex((std::istreambuf_iterator<char>(vector_file)), {});
        hex.erase(std::remove_if(hex.begin(), hex.end(), [](unsigned char ch) {
            return std::isspace(ch) != 0;
        }), hex.end());
        std::vector<std::uint8_t> bytes;
        bytes.reserve(hex.size() / 2);
        for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
            bytes.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
        return bytes;
    };

    const auto temp = fs::temp_directory_path() / "aegis-cpp-interop";
    fs::create_directories(temp);
    const auto input = temp / "fixture.agc";
    const auto output = temp / "plain.bin";
    const std::vector<std::uint8_t> password{'v','e','c','t','o','r',' ','p','a','s','s','w','o','r','d'};
    const std::vector<std::pair<std::string, std::vector<std::uint8_t>>> vectors{
        {"aegis-file-v1-password-empty.hex", {}},
        {"aegis-file-v1-password-one-byte.hex", {0x41}},
    };

    try {
        for (const auto& vector : vectors) {
            const auto encoded = load_vector(vector.first);
            std::ofstream(input, std::ios::binary | std::ios::trunc).write(
                reinterpret_cast<const char*>(encoded.data()), static_cast<std::streamsize>(encoded.size()));
            aegiscrypt::decrypt_file(input.string(), output.string(), password);
            std::ifstream clear_file(output, std::ios::binary);
            const std::vector<std::uint8_t> clear(
                (std::istreambuf_iterator<char>(clear_file)), {});
            if (clear != vector.second)
                return 3;
            fs::remove(output);
        }

        auto encoded = load_vector("aegis-file-v1-password-empty.hex");
        encoded.back() ^= 1;
        std::ofstream(input, std::ios::binary | std::ios::trunc).write(
            reinterpret_cast<const char*>(encoded.data()), static_cast<std::streamsize>(encoded.size()));
        try {
            aegiscrypt::decrypt_file(input.string(), output.string(), password);
            return 4;
        } catch (const aegiscrypt::Error& error) {
            if (error.status() != AEGIS_AUTHENTICATION_FAILURE || fs::exists(output))
                return 5;
        }
    } catch (...) {
        return 6;
    }

    fs::remove_all(temp);
    return 0;
}
