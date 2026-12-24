#pragma once

#include <filesystem>

bool generate_ntfs_index(const std::filesystem::path& bundle, const std::filesystem::path& output, bool audit = false);
