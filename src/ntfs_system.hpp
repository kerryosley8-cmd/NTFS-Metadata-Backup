#pragma once

#include "layout.hpp"

#include <functional>
#include <optional>
#include <span>

namespace ntfs_system {
using ByteView = std::span<const unsigned char>;

struct DirectoryEntry {
    std::u16string name;
    uint64_t reference;
    uint64_t parent;
    unsigned name_space;
};

struct DirectoryNode {
    std::vector<DirectoryEntry> entries;
    std::vector<uint64_t> children;
};

using StreamRead = std::function<Bytes(uint64_t, size_t)>;
using NodeVisitor = std::function<void(const DirectoryNode&, std::optional<uint64_t>)>;

struct FileIdentity {
    uint64_t reference;
    bool directory;
    struct StandardInformation {
        uint64_t created;
        uint64_t modified;
        uint64_t mft_changed;
        uint64_t accessed;
        uint64_t attributes;
    };
    std::optional<StandardInformation> standard;
};

struct FileRecordHeader {
    uint64_t reference;
    uint64_t base_reference;
    size_t attributes;
    size_t used;
    uint64_t flags;
};

std::optional<DirectoryNode> directory_node(ByteView bytes, std::optional<uint64_t> vcn = std::nullopt);
std::string walk_directory(ByteView root, uint64_t cluster, uint32_t sector,
    const StreamRead& allocation, const StreamRead& bitmap, const NodeVisitor& visit);
std::optional<FileIdentity> file_identity(Bytes bytes, uint64_t slot);
std::optional<FileRecordHeader> fix_file_record(Bytes& bytes, uint64_t slot);
std::optional<uint64_t> restart_page_size(ByteView header);
std::string restart_page_status(Bytes page);
} // namespace ntfs_system
