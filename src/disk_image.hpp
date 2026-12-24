#pragma once

#include "bundle.hpp"

void create_disk_image(Source& source, const std::filesystem::path& output, const std::string& identity,
                       bool resume, const VerifiedBundle* allocation);
uint64_t verify_disk_image(const std::filesystem::path& bundle);
void restore_disk_image(const std::filesystem::path& bundle, const std::filesystem::path& output);
