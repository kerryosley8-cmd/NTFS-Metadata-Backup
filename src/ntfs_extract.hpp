#pragma once

#include "bundle.hpp"

bool restore_file_version(const std::filesystem::path& root, const std::filesystem::path& output);

bool extract_ntfs(const VerifiedBundle& bundle, Source& live, const std::filesystem::path& output,
                  const std::wstring& selected_path, std::optional<uint64_t> selected_partition, bool recovery = false);
