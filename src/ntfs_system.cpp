#include "ntfs_system.hpp"

#include <algorithm>
#include <bit>
#include <format>
#include <ranges>
#include <set>
#include <string_view>

namespace ntfs_system {
namespace {
uint64_t le(ByteView bytes, size_t offset, size_t width) {
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i) value |= uint64_t{bytes[offset + i]} << (8 * i);
    return value;
}

bool magic(ByteView bytes, std::string_view name) {
    return bytes.size() >= name.size() && std::ranges::equal(bytes.first(name.size()), name);
}

bool fixup(Bytes& bytes, size_t header_size, size_t payload_offset) {
    constexpr size_t stride = 512;
    if (bytes.empty() || bytes.size() % stride != 0) return false;
    const auto offset = le(bytes, 4, 2);
    const auto count = le(bytes, 6, 2);
    if (offset < header_size || count != bytes.size() / stride + 1 ||
        offset + count * 2 > std::min(payload_offset, stride - 2)) return false;
    const auto marker = le(bytes, static_cast<size_t>(offset), 2);
    for (size_t i = 1; i < count; ++i) {
        const auto tail = i * stride - 2;
        if (le(bytes, tail, 2) != marker) return false;
        std::copy_n(bytes.data() + offset + 2 * i, 2, bytes.data() + tail);
    }
    return true;
}
} // namespace

std::optional<DirectoryNode> directory_node(ByteView bytes, std::optional<uint64_t> vcn) {
    const size_t header = vcn ? 24 : 16;
    if (bytes.size() < header + 16) return {};
    Bytes fixed;
    if (vcn) {
        if (!magic(bytes, "INDX") || le(bytes, 16, 8) != *vcn) return {};
        const auto entry_offset = le(bytes, header, 4);
        fixed.assign(bytes.begin(), bytes.end());
        if (entry_offset > bytes.size() - header || !fixup(fixed, header + 16, header + static_cast<size_t>(entry_offset))) return {};
        bytes = fixed;
    } else if (le(bytes, 0, 4) != 0x30) {
        return {};
    }
    const auto data = bytes.subspan(header);
    const auto first = le(data, 0, 4);
    const auto used = le(data, 4, 4);
    const auto allocated = le(data, 8, 4);
    if (first < 16 || first > used || used > allocated || allocated > data.size()) return {};
    DirectoryNode result;
    size_t pos = static_cast<size_t>(first);
    while (used - pos >= 16) {
        const auto length = static_cast<size_t>(le(data, pos + 8, 2));
        const auto key_length = static_cast<size_t>(le(data, pos + 10, 2));
        const auto flags = le(data, pos + 12, 2);
        const size_t trailer = (flags & 1) ? 8 : 0;
        if ((flags & ~uint64_t{3}) || length < 16 + trailer || length % 8 != 0 ||
            length > used - pos || key_length > length - 16 - trailer) return {};
        if (trailer) result.children.push_back(le(data, pos + length - trailer, trailer));
        if (flags & 2) return key_length == 0 ? std::optional{std::move(result)} : std::nullopt;
        if (key_length < 66) return {};
        const auto key = data.subspan(pos + 16, key_length);
        const auto chars = key[64];
        if (chars == 0 || chars > (key.size() - 66) / 2) return {};
        if (key[65] > 3) return {};
        DirectoryEntry entry{{}, le(data, pos, 8), le(key, 0, 8), key[65]};
        for (size_t i = 0; i < chars; ++i) entry.name.push_back(static_cast<char16_t>(le(key, 66 + i * 2, 2)));
        result.entries.push_back(std::move(entry));
        pos += length;
    }
    return {};
}

std::string walk_directory(ByteView root, uint64_t cluster, uint32_t sector,
    const StreamRead& allocation, const StreamRead& bitmap, const NodeVisitor& visit) {
    auto node = directory_node(root);
    if (!node || ((root[28] & 1) != 0) != !node->children.empty()) return "invalid directory index root";
    const auto length = le(root, 8, 4);
    if (length < 512 || length > 2 * 1024 * 1024 || !std::has_single_bit(length)) return "invalid directory index block size";
    visit(*node, std::nullopt);
    auto pending = std::move(node->children);
    const auto unit = length < cluster ? sector : cluster;
    std::set<uint64_t> visited;
    while (!pending.empty()) {
        const auto vcn = pending.back();
        pending.pop_back();
        if (vcn > UINT64_MAX / unit || !visited.insert(vcn).second) return std::format("INDX VCN {} is invalid or repeated", vcn);
        const auto offset = vcn * unit;
        if (offset % length != 0) return std::format("INDX VCN {} is misaligned", vcn);
        const auto index = offset / length;
        const auto bit = bitmap(index / 8, 1);
        if (bit.empty() || !(bit[0] & (1u << (index % 8)))) {
            return std::format("INDX VCN {} is marked unallocated or its bitmap is unreadable", vcn);
        }
        const auto data = allocation(offset, static_cast<size_t>(length));
        node = directory_node(data, vcn);
        if (!node) return std::format("INDX VCN {} failed USA or index structure validation", vcn);
        visit(*node, vcn);
        pending.insert(pending.end(), node->children.begin(), node->children.end());
    }
    return {};
}

std::optional<FileRecordHeader> fix_file_record(Bytes& bytes, uint64_t slot) {
    if (bytes.size() < 512 || !magic(bytes, "FILE")) return {};
    const auto attrs = static_cast<size_t>(le(bytes, 20, 2));
    const auto flags = le(bytes, 22, 2);
    const auto usa = le(bytes, 4, 2);
    const auto used = le(bytes, 24, 4);
    if (!(flags & 1) || le(bytes, 28, 4) != bytes.size() || attrs > used || used > bytes.size() ||
        (usa >= 48 && le(bytes, 44, 4) != slot) || !fixup(bytes, 42, attrs)) return {};
    return FileRecordHeader{slot | (le(bytes, 16, 2) << 48), le(bytes, 32, 8), attrs,
        static_cast<size_t>(used), flags};
}

std::optional<FileIdentity> file_identity(Bytes bytes, uint64_t slot) {
    const auto header = fix_file_record(bytes, slot);
    if (!header || header->base_reference != 0) return {};
    const auto attrs = header->attributes;
    const auto used = header->used;
    FileIdentity identity{header->reference, (header->flags & 2) != 0, std::nullopt};
    // Standard information is the first attribute when present.
    if (used - attrs >= 24 && le(bytes, attrs, 4) == 0x10 && bytes[attrs + 8] == 0) {
        const auto length = le(bytes, attrs + 4, 4);
        const auto value_length = le(bytes, attrs + 16, 4);
        const auto start = le(bytes, attrs + 20, 2);
        if (length <= used - attrs && start >= 24 && start <= length &&
            value_length >= 36 && value_length <= length - start) {
            const auto data = attrs + static_cast<size_t>(start);
            identity.standard = FileIdentity::StandardInformation{le(bytes, data, 8), le(bytes, data + 8, 8),
                le(bytes, data + 16, 8), le(bytes, data + 24, 8), le(bytes, data + 32, 4)};
        }
    }
    return identity;
}

std::optional<uint64_t> restart_page_size(ByteView header) {
    if (header.size() < 30 || (!magic(header, "RSTR") && !magic(header, "CHKD"))) return {};
    const auto size = le(header, 16, 4);
    const auto log_page = le(header, 20, 4);
    if (size < 512 || size > 65536 || !std::has_single_bit(size) ||
        log_page < 512 || log_page > 65536 || !std::has_single_bit(log_page)) return {};
    return size;
}

std::string restart_page_status(Bytes page) {
    if (page.empty()) return "unreadable";
    if (std::ranges::all_of(page, [](auto byte) { return byte == 0xff; })) return "uninitialized";
    if (restart_page_size(page) != page.size()) return "invalid-header";
    if (magic(page, "CHKD") && le(page, 6, 2) == 0) return "chkdsk-no-usa";
    const auto area = static_cast<size_t>(le(page, 24, 2));
    if (area < 30 || area > page.size() - 8 || area % 8 != 0) return "invalid-header";
    return fixup(page, 30, area) ? "usa-valid" : "usa-invalid";
}
} // namespace ntfs_system
