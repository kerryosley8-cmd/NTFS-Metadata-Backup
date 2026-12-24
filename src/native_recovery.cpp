#include "native_recovery.hpp"

#include "bundle.hpp"

#include <windows.h>

#include <algorithm>
#include <fstream>
#include <format>
#include <stdexcept>

namespace {
namespace fs = std::filesystem;

void windows_check(DWORD code, std::string_view operation) {
    if (code != ERROR_SUCCESS) throw std::runtime_error(std::format("{} (Win32 error {})", operation, code));
}

DWORD local_path(const fs::path& input) {
    const auto path = fs::absolute(input).lexically_normal();
    if (path.root_name().native().size() != 2 || path.root_name().native()[1] != L':') {
        throw std::runtime_error("a local drive path is required");
    }
    if (GetDriveTypeW(path.root_path().c_str()) == DRIVE_REMOTE) throw std::runtime_error("a local drive path is required");
    auto current = path.root_path();
    auto flags = GetFileAttributesW(current.c_str());
    for (const auto& part : path.relative_path()) {
        if (part.native().find(L':') != std::wstring::npos) throw std::runtime_error("alternate stream paths are not recovery destinations");
        current /= part;
        flags = GetFileAttributesW(current.c_str());
        if (flags == INVALID_FILE_ATTRIBUTES) windows_check(GetLastError(), "inspect recovery path");
        if (flags & FILE_ATTRIBUTE_REPARSE_POINT) throw std::runtime_error("recovery path traverses a reparse point");
    }
    if (flags == INVALID_FILE_ATTRIBUTES) windows_check(GetLastError(), "inspect recovery path");
    return flags;
}

void new_output(const fs::path& path) {
    if (path.filename().empty() || path.filename().native().find(L':') != std::wstring::npos ||
        !fs::is_directory(path.parent_path()) || fs::exists(fs::symlink_status(path))) throw std::runtime_error("output must be a new local path");
    local_path(path.parent_path());
}

uint64_t le(std::span<const unsigned char> data, size_t offset, size_t width) {
    if (offset > data.size() || width > data.size() - offset) throw std::runtime_error("truncated reparse buffer");
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i) value |= uint64_t{data[offset + i]} << (8 * i);
    return value;
}

void under(const fs::path& root, const fs::path& path) {
    auto current = fs::absolute(path).lexically_normal();
    while (true) {
        if (fs::exists(current) && fs::equivalent(current, root)) return;
        const auto parent = current.parent_path();
        if (parent == current || parent.empty()) break;
        current = parent;
    }
    throw std::runtime_error("symbolic link and target must stay within the restore root");
}

class EfsContext {
public:
    EfsContext(const fs::path& path, ULONG flags) {
        windows_check(OpenEncryptedFileRawW(path.c_str(), flags, &context), "open encrypted-file recovery context");
    }
    ~EfsContext() { CloseEncryptedFileRaw(context); }
    EfsContext(const EfsContext&) = delete;
    EfsContext& operator=(const EfsContext&) = delete;
    PVOID context = nullptr;
};

DWORD WINAPI export_callback(PBYTE bytes, PVOID context, ULONG length) noexcept {
    auto& file = *static_cast<std::ofstream*>(context);
    file.write(reinterpret_cast<const char*>(bytes), length);
    return file ? ERROR_SUCCESS : ERROR_WRITE_FAULT;
}

DWORD WINAPI import_callback(PBYTE bytes, PVOID context, PULONG length) noexcept {
    auto& file = *static_cast<std::ifstream*>(context);
    file.read(reinterpret_cast<char*>(bytes), *length);
    if (file.bad() || (file.fail() && !file.eof())) return ERROR_READ_FAULT;
    *length = static_cast<ULONG>(file.gcount());
    return ERROR_SUCCESS;
}

fs::path staging_for(const fs::path& output) {
    new_output(output);
    auto staging = output;
    staging += L".partial";
    if (!CreateDirectoryW(staging.c_str(), nullptr)) windows_check(GetLastError(), "create new recovery staging directory");
    return staging;
}
} // namespace

void restore_relative_reparse(const fs::path& metadata, const fs::path& root, const fs::path& output) {
    local_path(metadata);
    if (!(local_path(root) & FILE_ATTRIBUTE_DIRECTORY)) throw std::runtime_error("restore root must be a local directory");
    new_output(output);
    under(root, output.parent_path());
    const auto size = fs::file_size(metadata);
    if (size < 20 || size > MAXIMUM_REPARSE_DATA_BUFFER_SIZE) throw std::runtime_error("invalid reparse metadata size");
    std::ifstream file(metadata, std::ios::binary);
    Bytes raw(static_cast<size_t>(size));
    if (!file.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(size))) throw std::runtime_error("cannot read reparse metadata");
    if (le(raw, 0, 4) != IO_REPARSE_TAG_SYMLINK || le(raw, 4, 2) + 8 != size || le(raw, 16, 4) != 1) {
        throw std::runtime_error("only relative symbolic-link metadata can be reconstructed");
    }
    const auto start = 20 + le(raw, 8, 2);
    const auto length = le(raw, 10, 2);
    if ((start | length) & 1 || !length || start > size || length > size - start) {
        throw std::runtime_error("invalid relative symbolic-link name bounds");
    }
    std::wstring name;
    for (uint64_t pos = start; pos < start + length; pos += 2) name.push_back(static_cast<wchar_t>(le(raw, static_cast<size_t>(pos), 2)));
    const fs::path relative(name);
    if (relative.has_root_path() || name.find(L'\0') != std::wstring::npos || name.find(L':') != std::wstring::npos) {
        throw std::runtime_error("unsafe relative symbolic-link target");
    }
    const auto target = (output.parent_path() / relative).lexically_normal();
    under(root, target);
    const auto attributes = local_path(target);
    const auto safe_target = target.lexically_relative(output.parent_path());
    const auto flags = attributes & FILE_ATTRIBUTE_DIRECTORY ? SYMBOLIC_LINK_FLAG_DIRECTORY : 0;
    if (!CreateSymbolicLinkW(output.c_str(), safe_target.c_str(), flags | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        auto error = GetLastError();
        if (error == ERROR_INVALID_PARAMETER || error == ERROR_PRIVILEGE_NOT_HELD) {
            if (CreateSymbolicLinkW(output.c_str(), safe_target.c_str(), flags)) return;
            error = GetLastError();
        }
        windows_check(error, "recreate relative symbolic link");
    }
}

void export_efs(const fs::path& file, const fs::path& output) {
    constexpr std::wstring_view prefix = LR"(\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy)";
    DWORD attributes = 0;
    if (file.native().starts_with(prefix)) {
        const auto& path = file.native();
        const auto split = path.find_first_not_of(L"0123456789", prefix.size());
        if (split == prefix.size() || split == std::wstring::npos || path[split] != L'\\' ||
            path.find(L':') != std::wstring::npos) throw std::runtime_error("invalid snapshot file");
        auto current = fs::path(path.substr(0, split));
        for (const auto& part : fs::path(path.substr(split + 1))) {
            if (part.empty() || part == L".." || part == L".") throw std::runtime_error("unsafe snapshot path");
            current /= part;
            attributes = GetFileAttributesW(current.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || attributes & FILE_ATTRIBUTE_REPARSE_POINT)
                throw std::runtime_error("missing or unsafe EFS snapshot object");
        }
    } else attributes = local_path(file);
    if (!(attributes & FILE_ATTRIBUTE_ENCRYPTED) || attributes & FILE_ATTRIBUTE_DIRECTORY) {
        throw std::runtime_error("EFS export requires a local, encrypted regular file");
    }
    const auto staging = staging_for(output);
    const auto payload = staging / "encrypted.raw";
    {
        EfsContext source(file, 0);
        std::ofstream out(payload, std::ios::binary);
        if (!out) throw std::runtime_error("cannot create encrypted payload archive");
        windows_check(ReadEncryptedFileRaw(export_callback, &out, source.context), "export EFS ciphertext and metadata");
        out.close();
        if (!out) throw std::runtime_error("cannot close EFS payload archive");
    }
    std::ofstream manifest(staging / "sha256.txt", std::ios::binary);
    manifest << sha256_file(payload) << '\n';
    manifest.close();
    if (!manifest) throw std::runtime_error("cannot publish EFS archive hash");
    if (!MoveFileExW(staging.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH)) windows_check(GetLastError(), "publish EFS backup");
}

void import_efs(const fs::path& bundle, const fs::path& output) {
    const auto payload = bundle / "encrypted.raw";
    const auto checksum = bundle / "sha256.txt";
    if ((local_path(payload) | local_path(checksum)) & FILE_ATTRIBUTE_DIRECTORY || fs::file_size(checksum) != 65) {
        throw std::runtime_error("invalid EFS archive");
    }
    std::ifstream manifest(checksum, std::ios::binary);
    std::string hash;
    std::getline(manifest, hash);
    if (hash != sha256_file(payload)) throw std::runtime_error("EFS archive SHA-256 mismatch");
    const auto staging = staging_for(output);
    const auto target = staging / "restored.efs";
    {
        EfsContext dest(target, CREATE_FOR_IMPORT);
        std::ifstream raw(payload, std::ios::binary);
        if (!raw) throw std::runtime_error("cannot read encrypted payload archive");
        windows_check(WriteEncryptedFileRaw(import_callback, &raw, dest.context), "restore EFS ciphertext and metadata");
    }
    if (!(local_path(target) & FILE_ATTRIBUTE_ENCRYPTED)) throw std::runtime_error("restored file is not marked encrypted");
    if (!MoveFileExW(target.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH)) windows_check(GetLastError(), "publish restored EFS file");
    fs::remove(staging);
}
