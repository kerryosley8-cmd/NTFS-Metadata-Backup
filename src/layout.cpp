#include "layout.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>

namespace {
using View = std::span<const unsigned char>;

uint64_t le(View bytes, size_t offset, size_t width) {
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i) {
        value |= uint64_t(bytes[offset + i]) << (8 * i);
    }
    return value;
}

uint32_t crc32(View bytes) {
    static const auto table = [] {
        std::array<uint32_t, 256> entries{};
        for (uint32_t i = 0; i < entries.size(); ++i) {
            uint32_t value = i;
            for (int bit = 0; bit < 8; ++bit) {
                value = (value >> 1) ^ ((value & 1) ? 0xedb88320u : 0u);
            }
            entries[i] = value;
        }
        return entries;
    }();
    uint32_t state = 0xffffffffu;
    for (const auto byte : bytes) {
        state = (state >> 8) ^ table[(state ^ byte) & 0xff];
    }
    return ~state;
}

std::string guid(View bytes) {
    return std::format("{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        le(bytes, 0, 4), le(bytes, 4, 2), le(bytes, 6, 2), bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
}

std::string gpt_name(View bytes) {
    std::wstring name;
    for (size_t i = 0; i < 72; i += 2) {
        const auto character = static_cast<wchar_t>(le(bytes, i, 2));
        if (character == 0) break;
        name.push_back(character);
    }
    char buffer[144]{};
    const auto count = WideCharToMultiByte(CP_UTF8, 0, name.data(),
        static_cast<int>(name.size()), buffer, sizeof(buffer), nullptr, nullptr);
    return {buffer, static_cast<size_t>(count)};
}

bool zero(View bytes) {
    return std::ranges::all_of(bytes, [](auto byte) { return byte == 0; });
}

bool signature(View bytes, const char* expected, size_t length) {
    return bytes.size() >= length && std::memcmp(bytes.data(), expected, length) == 0;
}

View capture(Source& source, Layout& layout, const std::string& name, uint64_t lba, size_t length) {
    const auto offset = lba * source.sector;
    try {
        auto data = source.read(offset, length);
        if (data.size() != length) throw std::runtime_error("short read");
        return layout.blocks.emplace_back(Block{name, offset, std::move(data)}).data;
    } catch (const std::runtime_error& error) {
        layout.issues.push_back({name, error.what(), true, offset, length});
        return {};
    }
}

struct Gpt {
    std::string id;
    uint64_t first_usable;
    uint64_t last_usable;
    uint64_t entry_count;
    uint64_t entry_size;
    View entries;
    std::vector<Partition> partitions;
};

std::optional<Gpt> read_gpt(Source& source, Layout& layout, View header, uint64_t lba,
                            uint64_t last, const std::string& copy) {
    if (header.empty()) return {};
    const auto size = le(header, 12, 4);
    auto invalid = [&](const char* message) -> std::optional<Gpt> {
        layout.issues.push_back({copy, message});
        return {};
    };
    if (!signature(header, "EFI PART", 8) || size < 92 || size > header.size()) {
        return invalid("invalid GPT signature or header size");
    }
    Bytes crc_header(header.begin(), header.begin() + static_cast<ptrdiff_t>(size));
    std::fill_n(crc_header.begin() + 16, 4, static_cast<unsigned char>(0));
    const auto own_lba = le(header, 24, 8);
    const auto alternate = le(header, 32, 8);
    const auto entries_lba = le(header, 72, 8);
    const auto expected_entries_crc = le(header, 88, 4);
    Gpt result{guid(header.subspan(56, 16)), le(header, 40, 8), le(header, 48, 8),
        le(header, 80, 4), le(header, 84, 4), {}, {}};
    const auto header_crc_ok = crc32(crc_header) == le(header, 16, 4);
    if (!header_crc_ok) layout.issues.push_back({copy, "GPT header CRC mismatch"});
    constexpr uint64_t max_array = 32 * 1024 * 1024;
    if (own_lba != lba || alternate != (lba == 1 ? last : 1) ||
        result.first_usable < 2 || result.first_usable > result.last_usable || result.last_usable >= last ||
        result.entry_size < 128 || (result.entry_size & (result.entry_size - 1)) != 0 ||
        result.entry_count == 0 || result.entry_count > max_array / result.entry_size) {
        return invalid("invalid or unsupported GPT header geometry");
    }
    const auto bytes = result.entry_size * result.entry_count;
    const auto sectors = (bytes + source.sector - 1) / source.sector;
    if ((lba == 1 && (entries_lba < 2 || entries_lba >= result.first_usable ||
                      sectors > result.first_usable - entries_lba)) ||
        (lba == last && (entries_lba <= result.last_usable || entries_lba >= last ||
                         sectors > last - entries_lba))) {
        return invalid("GPT entry array outside reserved space");
    }
    const auto captured = capture(source, layout, copy + "-entries", entries_lba,
                                  static_cast<size_t>(sectors * source.sector));
    if (captured.empty()) return {};
    result.entries = captured.first(static_cast<size_t>(bytes));
    if (crc32(result.entries) != expected_entries_crc) return invalid("GPT entry array CRC mismatch");
    if (!header_crc_ok) return {};
    std::set<std::string> ids;
    for (size_t offset = 0; offset < result.entries.size(); offset += static_cast<size_t>(result.entry_size)) {
        const auto entry = result.entries.subspan(offset, 128);
        if (zero(entry.first(16))) continue;
        Partition partition{le(entry, 32, 8), le(entry, 40, 8), guid(entry.first(16)),
            guid(entry.subspan(16, 16)), gpt_name(entry.subspan(56, 72)), le(entry, 48, 8)};
        if (partition.first < result.first_usable || partition.last > result.last_usable ||
            partition.first > partition.last || zero(entry.subspan(16, 16)) || !ids.insert(partition.id).second) {
            return invalid("invalid GPT partition range or identity");
        }
        result.partitions.push_back(std::move(partition));
    }
    return result;
}

struct MbrEntry {
    unsigned char type;
    uint64_t start;
    uint64_t count;
    bool empty;
};

MbrEntry mbr_entry(View sector, size_t index) {
    const auto entry = sector.subspan(446 + index * 16, 16);
    return {entry[4], le(entry, 8, 4), le(entry, 12, 4), zero(entry)};
}

bool extended(unsigned char type) {
    return type == 0x05 || type == 0x0f || type == 0x85;
}

bool mbr_magic(View bytes) {
    return bytes[510] == 0x55 && bytes[511] == 0xaa;
}

bool fits(MbrEntry entry, uint64_t limit) {
    return entry.type != 0 && entry.start > 0 && entry.start < limit &&
           entry.count > 0 && entry.count <= limit - entry.start;
}

void add_mbr(Layout& layout, MbrEntry entry, uint64_t base) {
    layout.partitions.push_back({base + entry.start, base + entry.start + entry.count - 1,
        std::format("{:02x}", entry.type), {}, {}, 0});
}

void read_ebr(Source& source, Layout& layout, MbrEntry container) {
    auto current = container.start;
    const auto end = container.start + container.count;
    std::set<uint64_t> seen;
    std::vector<Partition> logical;
    while (seen.size() < 4096 && seen.insert(current).second) {
        const auto name = std::format("ebr-{}", current);
        const auto sector = capture(source, layout, name, current, source.sector);
        if (sector.empty()) break;
        const auto record = mbr_entry(sector, 0);
        const auto link = mbr_entry(sector, 1);
        if (!mbr_magic(sector) || !mbr_entry(sector, 2).empty || !mbr_entry(sector, 3).empty ||
            (!record.empty && (!fits(record, end - current) || extended(record.type)))) {
            layout.issues.push_back({name, "invalid EBR record"});
            break;
        }
        if (!record.empty) {
            add_mbr(layout, record, current);
            logical.push_back(layout.partitions.back());
        }
        if (link.empty) {
            for (const auto& part : logical) {
                const auto ebr = seen.lower_bound(part.first);
                if (ebr != seen.end() && *ebr <= part.last) {
                    layout.issues.push_back({name, "logical partition overlaps EBR"});
                }
            }
            return;
        }
        if (!extended(link.type) || !fits(link, container.count)) {
            layout.issues.push_back({name, "invalid EBR link"});
            break;
        }
        current = container.start + link.start;
    }
    layout.issues.push_back({"ebr-chain", "incomplete, cyclic or oversized EBR chain"});
}

void check_overlaps(Layout& layout, std::vector<Partition> ranges) {
    std::ranges::sort(ranges, {}, &Partition::first);
    for (size_t i = 1; i < ranges.size(); ++i) {
        if (ranges[i].first <= ranges[i - 1].last) {
            layout.issues.push_back({"partitions", "overlapping partition extents"});
            return;
        }
    }
}
} // namespace

Layout read_layout(Source& source) {
    const auto total = source.size / source.sector;
    const auto last = total - 1;
    Layout layout;
    const auto mbr = capture(source, layout, "lba0", 0, source.sector);
    const bool protective = !mbr.empty() && mbr_magic(mbr) &&
        (mbr_entry(mbr, 0).type == 0xee || mbr_entry(mbr, 1).type == 0xee ||
         mbr_entry(mbr, 2).type == 0xee || mbr_entry(mbr, 3).type == 0xee);

    // Read both standard GPT header locations even if the protective MBR is damaged.
    const auto primary = capture(source, layout, "gpt-primary-header", 1, source.sector);
    const auto backup = capture(source, layout, "gpt-backup-header", last, source.sector);
    if (protective || signature(primary, "EFI PART", 8) || signature(backup, "EFI PART", 8)) {
        layout.style = "gpt";
        if (!protective) layout.issues.push_back({"lba0", "missing protective MBR"});
        const auto a = read_gpt(source, layout, primary, 1, last, "gpt-primary");
        const auto b = read_gpt(source, layout, backup, last, last, "gpt-backup");
        if (a || b) {
            const auto& selected = a ? *a : *b;
            layout.id = selected.id;
            layout.partitions = selected.partitions;
        }
        if (a && b && (a->id != b->id || a->first_usable != b->first_usable ||
                       a->last_usable != b->last_usable || a->entry_count != b->entry_count ||
                       a->entry_size != b->entry_size || !std::ranges::equal(a->entries, b->entries))) {
            layout.issues.push_back({"gpt", "primary and backup GPT disagree"});
        }
    } else {
        // GPT probes are outside MBR scope. Keep them if LBA 0 cannot identify the layout.
        if (mbr.empty() || !mbr_magic(mbr)) {
            layout.issues.push_back({"lba0", "unrecognized partition table"});
            return layout;
        }
        layout.blocks.resize(1);
        layout.issues.clear();
        layout.style = "mbr";
        layout.id = std::format("{:08x}", le(mbr, 440, 4));
        std::vector<Partition> primary_ranges;
        for (size_t i = 0; i < 4; ++i) {
            const auto entry = mbr_entry(mbr, i);
            if (entry.empty) continue;
            if (!fits(entry, total)) {
                layout.issues.push_back({"lba0", "invalid MBR partition extent"});
                continue;
            }
            primary_ranges.push_back({entry.start, entry.start + entry.count - 1, {}, {}, {}, 0});
            if (extended(entry.type)) read_ebr(source, layout, entry);
            else add_mbr(layout, entry, 0);
        }
        check_overlaps(layout, std::move(primary_ranges));
    }
    check_overlaps(layout, layout.partitions);
    layout.complete = layout.issues.empty();
    return layout;
}
