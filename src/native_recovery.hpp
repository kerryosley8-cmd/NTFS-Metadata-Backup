#pragma once

#include <filesystem>

void restore_relative_reparse(const std::filesystem::path& metadata, const std::filesystem::path& root,
                              const std::filesystem::path& output);
void export_efs(const std::filesystem::path& file, const std::filesystem::path& output);
void import_efs(const std::filesystem::path& bundle, const std::filesystem::path& output);
