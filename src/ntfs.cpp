#include "ntfs.hpp"
#include "ntfs_system.hpp"
#include "ntfs_streams.hpp"

#include <windows.h>

#include <algorithm>
#include <bit>
#include <format>
#include <map>
#include <ranges>
#include <set>
#include <stdexcept>
#include <string_view>

namespace {
using View = std::span<const unsigned char>;
constexpr uint32_t list_type = 0x20;
constexpr uint32_t volume_name_type = 0x60;
constexpr uint32_t volume_info_type = 0x70;
constexpr uint32_t data_type = 0x80;
constexpr uint32_t index_root_type = 0x90;
constexpr uint32_t index_allocation_type = 0xa0;
constexpr uint32_t bitmap_type = 0xb0;
constexpr uint64_t slot_mask = (uint64_t{1} << 48) - 1;
constexpr uint64_t chunk_size = 4 * 1024 * 1024;
constexpr uint64_t max_list_size = 4 * 1024 * 1024;

class StructureError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

uint64_t le(View data, size_t off, size_t count) {
    if (off > data.size() || count > data.size() - off) throw StructureError("truncated field");
    uint64_t result = 0;
    for (size_t i = 0; i < count; ++i) result |= uint64_t(data[off + i]) << (i * 8);
    return result;
}

bool magic(View data, size_t offset, std::string_view expected) {
    return offset <= data.size() && expected.size() <= data.size() - offset &&
        std::ranges::equal(data.subspan(offset, expected.size()), expected);
}

struct AttributeKey {
    uint32_t type;
    std::u16string name;
    AttributeKey(uint32_t kind, std::u16string value = {}) : type(kind), name(std::move(value)) {}
    auto operator<=>(const AttributeKey&) const = default;
};

bool captured_attribute(const AttributeKey& key, bool extended) {
    if (key.name.empty()) {
        return key.type == data_type || key.type == bitmap_type || key.type == list_type ||
               key.type == volume_name_type || key.type == volume_info_type;
    }
    if (key.type == data_type) {
        return key.name == u"$Bad" || key.name == u"$SDS" ||
            (extended && (key.name == u"$J" || key.name == u"$Max"));
    }
    return (key.name == u"$SDH" || key.name == u"$SII" ||
           (extended && (key.name == u"$I30" || key.name == u"$O" || key.name == u"$Q" || key.name == u"$R"))) &&
           (key.type == index_root_type || key.type == index_allocation_type || key.type == bitmap_type);
}

std::u16string attribute_name(View bytes, size_t start, size_t chars, size_t min_offset) {
    if (chars == 0) return {};
    if (start < min_offset || start > bytes.size() || chars > (bytes.size() - start) / 2) {
        throw StructureError("invalid attribute name range");
    }
    std::u16string name;
    for (size_t i = 0; i < chars; ++i) name.push_back(static_cast<char16_t>(le(bytes, start + 2 * i, 2)));
    return name;
}

std::string volume_label(View bytes) {
    if (bytes.size() % 2 != 0) throw StructureError("volume label is not aligned to UTF-16 code units");
    if (bytes.empty()) return {};
    std::wstring name;
    for (size_t i = 0; i < bytes.size(); i += 2) name.push_back(static_cast<wchar_t>(le(bytes, i, 2)));
    const auto count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(),
        static_cast<int>(name.size()), nullptr, 0, nullptr, nullptr);
    if (!count) throw StructureError("invalid UTF-16 volume label");
    std::string utf8(count, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(), static_cast<int>(name.size()),
            utf8.data(), count, nullptr, nullptr)) throw StructureError("invalid UTF-16 volume label");
    return utf8;
}

uint64_t unit_size(unsigned char value, uint64_t unit) {
    if (value >= 0xe0) return uint64_t{1} << (256 - value);
    if (!std::has_single_bit(value)) throw StructureError("invalid NTFS size encoding");
    return value * unit;
}

NtfsGeometry geometry(View sector, uint32_t sector_size, uint64_t partition_sectors) {
    if (!magic(sector, 3, "NTFS    ") || le(sector, 510, 2) != 0xaa55 || le(sector, 11, 2) != sector_size) {
        throw StructureError("invalid NTFS boot signature or logical sector size");
    }
    const auto spc = unit_size(sector[13], 1);
    const auto cluster = spc * sector_size;
    const auto sectors = le(sector, 40, 8);
    const auto max_lcn = sectors / spc;
    const auto mft = le(sector, 48, 8);
    const auto mirror = le(sector, 56, 8);
    const auto record = unit_size(sector[64], cluster);
    const auto index = unit_size(sector[68], cluster);
    if (sectors > partition_sectors || cluster > 2 * 1024 * 1024 || record < 512 || record > 65536 ||
        index < 512 || index > 2 * 1024 * 1024 || mft == 0 || mirror == 0 || mft == mirror ||
        mft >= max_lcn || mirror >= max_lcn || record > (max_lcn - std::max(mft, mirror)) * cluster) {
        throw StructureError("invalid or unsupported NTFS volume geometry");
    }
    return {sectors, cluster, record, index, mft, mirror, le(sector, 72, 8)};
}

struct Run {
    uint64_t vcn;
    std::optional<uint64_t> lcn;
    uint64_t count;
};

struct Attribute {
    AttributeKey key{0};
    uint64_t id = 0;
    uint64_t first = 0;
    bool resident = false;
    Bytes value;
    std::vector<Run> runs;
    uint64_t allocated = 0;
    uint64_t logical = 0;
    uint64_t initialized = 0;
    std::optional<uint64_t> physical_bytes;
};

std::vector<Run> read_runs(View attr, uint64_t first, uint64_t max_lcn, uint64_t max_vcn,
                          size_t payload_start, bool sparse) {
    const auto last = le(attr, 24, 8);
    auto pos = static_cast<size_t>(le(attr, 32, 2));
    const auto unit = le(attr, 34, 1);
    const bool sparse_unit = (le(attr, 12, 2) & 0x8000) != 0 && unit == 4;
    if (pos < payload_start || pos >= attr.size() || (unit != 0 && !sparse_unit)) {
        throw StructureError("invalid nonresident attribute header");
    }
    if (last == UINT64_MAX && first == 0 && attr[pos] == 0 && le(attr, 40, 8) == 0) return {};
    if (last < first || last >= (sparse ? max_vcn : max_lcn)) throw StructureError("invalid nonresident VCN range");
    std::vector<Run> runs;
    auto vcn = first;
    uint64_t lcn = 0;
    while (pos < attr.size()) {
        const auto tag = attr[pos++];
        if (tag == 0) {
            if (vcn != last + 1) throw StructureError("mapping pairs do not cover declared VCN range");
            return runs;
        }
        const size_t count_size = tag & 15;
        const size_t delta_size = tag >> 4;
        if (!count_size || count_size > 8 || delta_size > 8 || (!delta_size && !sparse)) {
            throw StructureError("invalid or sparse mapping pair in critical stream");
        }
        const auto count = le(attr, pos, count_size);
        pos += count_size;
        if (!count || count > last + 1 - vcn) throw StructureError("invalid mapping pair length");
        if (!delta_size) {
            runs.push_back({vcn, std::nullopt, count});
            vcn += count;
            continue;
        }
        auto delta = le(attr, pos, delta_size);
        const bool negative = (attr[pos + delta_size - 1] & 0x80) != 0;
        pos += delta_size;
        if (negative) {
            if (delta_size < 8) delta |= UINT64_MAX << (delta_size * 8);
            const auto magnitude = uint64_t{0} - delta;
            if (magnitude > lcn) throw StructureError("negative LCN");
            lcn -= magnitude;
        } else {
            if (delta >= max_lcn - lcn) throw StructureError("LCN outside volume");
            lcn += delta;
        }
        if (count > max_lcn - lcn) {
            throw StructureError("invalid run length or extent outside volume");
        }
        runs.push_back({vcn, lcn, count});
        vcn += count;
    }
    throw StructureError("missing mapping-pairs terminator");
}

struct Record {
    uint64_t slot;
    uint64_t sequence;
    uint64_t base;
    std::vector<Attribute> attributes;
};

Record parse_record(Bytes data, uint64_t slot, uint64_t max_lcn, uint64_t cluster, bool extended, std::string& status) {
    if (!magic(data, 0, "FILE")) throw StructureError("missing FILE signature");
    status = "usa-invalid";
    const auto usa = le(data, 4, 2);
    const auto usa_count = le(data, 6, 2);
    const auto first = le(data, 20, 2);
    constexpr size_t stride = 512;
    if (usa < 42 || usa_count < 2 || usa_count != data.size() / stride + 1 ||
        usa + usa_count * 2 > std::min<uint64_t>(first, stride - 2)) {
        throw StructureError("invalid update sequence array bounds");
    }
    const auto marker = le(data, static_cast<size_t>(usa), 2);
    for (size_t i = 1; i < usa_count; ++i) {
        const auto tail = i * stride - 2;
        if (le(data, tail, 2) != marker) throw StructureError("update sequence array mismatch");
        std::copy_n(data.data() + usa + i * 2, 2, data.data() + tail);
    }
    status = "usa-valid";
    const auto occupied = le(data, 24, 4);
    if (!(le(data, 22, 2) & 1) || le(data, 28, 4) != data.size() || occupied > data.size() ||
        first > occupied || first % 8 != 0 || (usa >= 48 && le(data, 44, 4) != slot)) {
        throw StructureError("invalid or misplaced in-use FILE record");
    }
    Record record{slot, le(data, 16, 2), le(data, 32, 8), {}};
    for (size_t pos = static_cast<size_t>(first); pos + 4 <= occupied;) {
        const auto type = static_cast<uint32_t>(le(data, pos, 4));
        if (type == 0xffffffff) return record;
        if (occupied - pos < 16) throw StructureError("truncated attribute header");
        const auto length = static_cast<size_t>(le(data, pos + 4, 4));
        if (length < 16 || length > occupied - pos || length % 8 != 0) throw StructureError("invalid attribute length");
        const auto attr = View(data).subspan(pos, length);
        pos += length;
        if (!captured_attribute(AttributeKey{type}, extended) && type != index_root_type && type != index_allocation_type) continue;
        const auto flags = le(attr, 12, 2);
        const auto named_offset = static_cast<size_t>(le(attr, 10, 2));
        const auto header = attr[8] == 0 ? size_t{24} : (flags & 0x8000 ? size_t{72} : size_t{64});
        auto key = AttributeKey{type, attribute_name(attr, named_offset, attr[9], header)};
        if (!captured_attribute(key, extended)) continue;
        const auto payload_start = key.name.empty() ? header : named_offset + 2 * key.name.size();
        const bool allow_sparse = type == data_type && (key.name == u"$Bad" ||
            ((key.name == u"$SDS" || key.name == u"$J") && flags == 0x8000));
        if (flags != 0 && !(flags == 0x8000 && allow_sparse && attr[8] == 1)) {
            throw StructureError("unsupported flags in critical attribute");
        }
        Attribute parsed;
        parsed.key = std::move(key);
        parsed.id = le(attr, 14, 2);
        parsed.resident = attr[8] == 0;
        if (parsed.resident) {
            const auto size = static_cast<size_t>(le(attr, 16, 4));
            const auto off = static_cast<size_t>(le(attr, 20, 2));
            if (off < payload_start || off > attr.size() || size > attr.size() - off) throw StructureError("invalid resident value range");
            parsed.value.assign(attr.begin() + off, attr.begin() + off + size);
            parsed.allocated = parsed.logical = parsed.initialized = size;
        } else {
            if (attr[8] != 1 || length < header) throw StructureError("invalid nonresident attribute");
            parsed.first = le(attr, 16, 8);
            parsed.runs = read_runs(attr, parsed.first, max_lcn, INT64_MAX / cluster, payload_start, allow_sparse);
            if (parsed.first == 0) {
                parsed.allocated = le(attr, 40, 8);
                parsed.logical = le(attr, 48, 8);
                parsed.initialized = le(attr, 56, 8);
                if (flags & 0x8000) parsed.physical_bytes = le(attr, 64, 8);
            }
        }
        record.attributes.push_back(std::move(parsed));
    }
    throw StructureError("missing attribute terminator");
}

struct Stream {
    bool head = false;
    bool resident = false;
    Bytes value;
    uint64_t allocated = 0;
    uint64_t logical = 0;
    uint64_t initialized = 0;
    std::optional<uint64_t> declared_physical_bytes;
    std::map<uint64_t, Run> runs;
    std::map<uint64_t, uint64_t> physical;

    void add(const Attribute& attr, uint64_t cluster, uint64_t max_lcn) {
        if (attr.first == 0) {
            const auto max_allocated = attr.physical_bytes ? uint64_t{INT64_MAX} : max_lcn * cluster;
            if (head || attr.allocated > max_allocated || attr.initialized > attr.logical ||
                attr.logical > attr.allocated || (!attr.resident && attr.allocated % cluster != 0)) {
                throw StructureError("conflicting or invalid critical stream size");
            }
        }
        if ((attr.resident && !runs.empty()) || (head && resident)) throw StructureError("mixed or duplicate resident stream");
        const auto overlaps = [](const auto& ranges, const Run& run) {
            const auto lcn = *run.lcn;
            const auto after = ranges.lower_bound(lcn);
            return (after != ranges.end() && lcn + run.count > after->first) ||
                   (after != ranges.begin() && std::prev(after)->second > lcn);
        };
        const auto limit = (head ? allocated : attr.allocated) / cluster;
        if (attr.first == 0 && !runs.empty() && runs.rbegin()->first + runs.rbegin()->second.count > limit) {
            throw StructureError("existing extent exceeds stream allocation");
        }
        std::map<uint64_t, uint64_t> pending;
        for (const auto& run : attr.runs) {
            const auto after = runs.lower_bound(run.vcn);
            if ((head || attr.first == 0) && run.vcn + run.count > limit) {
                throw StructureError("extent exceeds stream allocation");
            }
            if ((after != runs.end() && run.vcn + run.count > after->first) ||
                (after != runs.begin() && std::prev(after)->first + std::prev(after)->second.count > run.vcn) ||
                (run.lcn && (overlaps(physical, run) || overlaps(pending, run)))) {
                throw StructureError("overlapping critical stream extents");
            }
            if (run.lcn) pending.emplace(*run.lcn, *run.lcn + run.count);
        }
        for (const auto& run : attr.runs) {
            runs.emplace(run.vcn, run);
        }
        physical.merge(pending);
        if (attr.first == 0) {
            head = true;
            resident = attr.resident;
            value = attr.value;
            allocated = attr.allocated;
            logical = attr.logical;
            initialized = attr.initialized;
            declared_physical_bytes = attr.physical_bytes;
        }
    }

    uint64_t prefix(uint64_t cluster) const {
        if (resident) return logical;
        uint64_t next = 0;
        for (const auto& [vcn, run] : runs) {
            if (vcn != next) break;
            next += run.count;
        }
        return next * cluster;
    }

    bool complete(uint64_t cluster) const {
        return head && (resident || (runs.empty() ? allocated == 0 : (prefix(cluster) == allocated &&
            (runs.rbegin()->first + runs.rbegin()->second.count) * cluster == allocated)));
    }
};

struct ListEntry {
    AttributeKey key;
    uint64_t first;
    uint64_t reference;
    uint64_t id;
    auto operator<=>(const ListEntry&) const = default;
};

std::vector<ListEntry> parse_list(View data, bool complete, bool extended) {
    std::vector<ListEntry> entries;
    for (size_t pos = 0; pos < data.size();) {
        const auto tail = data.subspan(pos);
        if (tail.size() < 26 && !complete) break;
        if (tail.size() >= 4 && le(tail, 0, 4) == 0xffffffff) break;
        const auto length = static_cast<size_t>(le(tail, 4, 2));
        if (length < 26 || length % 8 != 0) throw StructureError("invalid attribute-list entry length");
        if (length > tail.size() && !complete) break;
        if (length > tail.size()) throw StructureError("truncated attribute-list entry");
        const auto entry = tail.first(length);
        auto key = AttributeKey{static_cast<uint32_t>(le(entry, 0, 4)), attribute_name(entry, entry[7], entry[6], 26)};
        if (captured_attribute(key, extended)) {
            entries.push_back({std::move(key), le(entry, 8, 8), le(entry, 16, 8), le(entry, 24, 2)});
        }
        pos += length;
    }
    return entries;
}

struct File {
    std::map<AttributeKey, Stream> streams;
    uint64_t reference = 0;
};

class Collector {
public:
    Collector(Source& input, const Partition& partition, const NtfsSink& sink)
        : source(input), write(sink), base(partition.first * input.sector),
          partition_sectors(partition.last - partition.first + 1) {}

    NtfsCapture run(NtfsScope scope);

private:
    Bytes read(std::string_view object, uint64_t volume_offset, size_t length);
    Bytes mapped_read(const Stream& stream, uint64_t start, size_t length, std::string_view object);
    void block(std::string path, View bytes, std::optional<uint64_t> offset, const std::string& stream,
               uint64_t stream_offset = 0, bool mapped = false);
    bool save_stream(const Stream& stream, const std::string& name, const std::string& dir);
    std::optional<Record> evidence(View bytes, uint64_t slot, const std::string& origin);
    File resolve(Record initial, const Stream* mft);
    void boot();
    void collect_mft(NtfsScope scope);
    std::optional<File> system_file(const Stream& mft, uint64_t slot, const std::string& name,
                                   std::optional<uint64_t> reference = std::nullopt);
    void collect_system(const Stream& mft, uint64_t slot, const std::string& name, const std::string& dir,
                        std::optional<uint64_t> expected_lcn = std::nullopt, uint64_t minimum_initialized = 0,
                        bool check_restart = false);
    void collect_system_core(const Stream& mft);
    void collect_named_system(const Stream& mft);
    void collect_named_index(const File& file, const std::u16string& key, const std::string& name, const std::string& dir,
                             std::string_view kind = "security index");
    void collect_volume_info(const Stream& mft);
    void collect_reserved(const Stream& mft);
    void collect_extend(const Stream& mft);
    bool visit_directory(const File& file, std::string_view name,
        const std::function<void(const ntfs_system::DirectoryNode&, std::optional<uint64_t>)>& visit);
    void collect_directories(const Stream& mft, const Stream& bitmap);
    void collect_directory(View raw, const Stream& mft, uint64_t slot);
    void collect_file_list(View raw, uint64_t slot);
    void collect_restart_pages(const Stream& log);
    void issue(const std::string& object, std::string_view message) {
        result.issues.push_back({prefix + object, std::string(message)});
    }

    Source& source;
    const NtfsSink& write;
    uint64_t base;
    uint64_t partition_sectors;
    uint64_t cluster = 0;
    uint64_t record_size = 0;
    uint64_t max_lcn = 0;
    bool extended = false;
    std::string prefix = std::format("volumes/lba-{}/", base / source.sector);
    NtfsCapture result;
};

Bytes Collector::read(std::string_view object, uint64_t volume_offset, size_t length) {
    const auto end = partition_sectors * source.sector;
    if (volume_offset > end || length > end - volume_offset) throw StructureError("read extends beyond partition");
    const auto alignment = source.read_alignment();
    const auto aligned = volume_offset / alignment * alignment;
    const auto skip = static_cast<size_t>(volume_offset - aligned);
    const auto aligned_length = (skip + length + alignment - 1) / alignment * alignment;
    try {
        auto data = source.read(base + aligned, aligned_length);
        if (data.size() != aligned_length) throw std::runtime_error("short read");
        if (skip == 0 && length == data.size()) return data;
        return {data.begin() + skip, data.begin() + skip + length};
    } catch (const std::runtime_error& error) {
        result.issues.push_back({prefix + std::string(object), error.what(), true, base + aligned, aligned_length});
        return {};
    }
}

void Collector::block(std::string path, View bytes, std::optional<uint64_t> offset, const std::string& stream,
                      uint64_t stream_offset, bool mapped) {
    write({prefix + std::move(path), bytes, offset ? std::optional{base + *offset} : std::nullopt, stream,
        stream_offset, offset, mapped ? std::optional{stream_offset / cluster} : std::nullopt,
        mapped && offset ? std::optional{*offset / cluster} : std::nullopt, 0, base / source.sector});
}

Bytes Collector::mapped_read(const Stream& stream, uint64_t start, size_t length, std::string_view object) {
    Bytes value;
    value.reserve(length);
    while (value.size() < length) {
        const auto pos = start + value.size();
        auto next = stream.runs.upper_bound(pos / cluster);
        if (next == stream.runs.begin()) return {};
        const auto& run = std::prev(next)->second;
        const auto within = pos - run.vcn * cluster;
        if (!run.lcn || within >= run.count * cluster) return {};
        const auto available = static_cast<size_t>(std::min<uint64_t>(length - value.size(), run.count * cluster - within));
        auto segment = read(object, *run.lcn * cluster + within, available);
        if (segment.empty()) return {};
        value.insert(value.end(), segment.begin(), segment.end());
    }
    return value;
}

bool Collector::save_stream(const Stream& stream, const std::string& name, const std::string& dir) {
    bool complete = stream.complete(cluster);
    uint64_t sparse_bytes = 0;
    uint64_t physical_bytes = 0;
    if (!complete) issue(name, "incomplete stream mapping");
    if (stream.resident) {
        block(dir + "/resident-value.bin", stream.value, std::nullopt, name);
    }
    for (const auto& [vcn, run] : stream.runs) {
        if (!run.lcn) {
            const auto length = run.count * cluster;
            sparse_bytes += length;
            write({{}, {}, std::nullopt, name, vcn * cluster, std::nullopt, vcn, std::nullopt, length,
                   base / source.sector});
            continue;
        }
        physical_bytes += run.count * cluster;
        for (uint64_t done = 0; done < run.count * cluster;) {
            const auto len = static_cast<size_t>(std::min(chunk_size, run.count * cluster - done));
            const auto physical = *run.lcn * cluster + done;
            const auto logical = vcn * cluster + done;
            const auto bytes = read(name, physical, len);
            if (bytes.empty()) complete = false;
            else block(std::format("{}/{:016x}.bin", dir, logical), bytes, physical, name, logical, true);
            done += len;
        }
    }
    if (stream.declared_physical_bytes && *stream.declared_physical_bytes != physical_bytes) {
        complete = false;
        issue(name, "sparse stream physical size does not match allocated runs");
    }
    result.streams.push_back({name, stream.allocated, stream.logical, stream.initialized, stream.resident, complete,
        sparse_bytes, stream.declared_physical_bytes});
    return complete;
}

std::optional<Record> Collector::evidence(View bytes, uint64_t slot, const std::string& origin) {
    if (bytes.empty()) return {};
    std::string status = "invalid-signature";
    try {
        auto record = parse_record(Bytes(bytes.begin(), bytes.end()), slot, max_lcn, cluster, extended, status);
        result.records.push_back({origin, slot, record.sequence, "valid"});
        return record;
    } catch (const StructureError& error) {
        result.records.push_back({origin, slot, 0, status});
        issue(origin, error.what());
        return {};
    }
}

File Collector::resolve(Record initial, const Stream* mft) {
    File file;
    const auto base_reference = initial.slot | (initial.sequence << 48);
    file.reference = base_reference;
    for (const auto& attr : initial.attributes) file.streams[attr.key].add(attr, cluster, max_lcn);
    if (!file.streams.contains(list_type)) return file;

    std::map<uint64_t, Record> records;
    records.emplace(initial.slot, std::move(initial));
    std::set<ListEntry> resolved;
    std::set<ListEntry> rejected;
    auto& list = file.streams.at(list_type);
    while (true) {
        if (!list.head || list.logical > max_list_size || list.initialized != list.logical) {
            issue("attribute-list", "invalid or oversized attribute list");
            break;
        }
        const auto length = static_cast<size_t>(std::min(list.prefix(cluster), list.logical));
        const auto data = list.resident ? list.value : mapped_read(list, 0, length, "attribute-list");
        if (data.size() != length) break;
        bool progress = false;
        size_t pending = 0;
        try {
            for (const auto& entry : parse_list(data, length == list.logical, extended)) {
                if (resolved.contains(entry) || rejected.contains(entry)) continue;
                const auto slot = entry.reference & slot_mask;
                const auto origin = std::format("record-{}", slot);
                const auto* mapping = mft;
                if (!mapping && file.streams.contains(data_type)) mapping = &file.streams.at(data_type);
                if (!records.contains(slot)) {
                    if (!mapping || !mapping->head || mapping->resident ||
                        slot >= mapping->initialized / record_size) {
                        ++pending;
                        continue;
                    }
                    const auto raw = mapped_read(*mapping, slot * record_size, static_cast<size_t>(record_size), origin);
                    if (raw.empty()) {
                        ++pending;
                        continue;
                    }
                    auto record = evidence(raw, slot, origin);
                    if (!record) {
                        rejected.insert(entry);
                        continue;
                    }
                    // Preserve extension evidence before accepting its reference or attributes.
                    block(std::format("mft/records/{}-for-{}.bin", slot, base_reference & slot_mask), raw,
                          std::nullopt, "$MFT::$DATA", slot * record_size);
                    records.emplace(slot, std::move(*record));
                }
                const auto& record = records.at(slot);
                const bool is_base = slot == (base_reference & slot_mask);
                if (record.sequence != entry.reference >> 48 || record.base != (is_base ? 0 : base_reference)) {
                    issue(origin, "attribute-list reference or base record mismatch");
                    rejected.insert(entry);
                    continue;
                }
                const auto matching = [&](const Attribute& attr) {
                    return attr.key == entry.key && attr.first == entry.first &&
                        (entry.first != 0 || attr.id == entry.id);
                };
                const auto attr = std::ranges::find_if(record.attributes, matching);
                if (attr == record.attributes.end() || std::ranges::count_if(record.attributes, matching) != 1) {
                    issue(origin, "attribute-list entry has no unique matching attribute");
                    rejected.insert(entry);
                    continue;
                }
                if (!is_base) file.streams[attr->key].add(*attr, cluster, max_lcn);
                resolved.insert(entry);
                progress = true;
            }
        } catch (const StructureError& error) {
            issue("attribute-list", error.what());
            break;
        }
        if (!progress) {
            if (pending || length != list.logical) issue("attribute-list", "extension records or list extents could not be resolved");
            break;
        }
    }
    return file;
}

void Collector::boot() {
    const auto primary = read("boot/primary", 0, source.sector);
    const auto last_offset = (partition_sectors - 1) * source.sector;
    const auto tail = read("boot/partition-last-sector", last_offset, source.sector);
    const bool seen_ntfs = magic(primary, 3, "NTFS    ") || magic(tail, 3, "NTFS    ");
    if (!seen_ntfs) {
        if (magic(primary, 3, "-FVE-FS-") || magic(tail, 3, "-FVE-FS-")) {
            result.status = "bitlocker";
            issue("boot", "physical BitLocker view; unlocked NTFS required");
        } else if (!result.issues.empty()) {
            result.status = "unreadable";
        }
        return;
    }
    result.status = "ntfs";
    const auto decode = [&](View raw, const std::string& name) -> std::optional<NtfsGeometry> {
        if (raw.empty()) return {};
        try {
            return geometry(raw, source.sector, partition_sectors);
        } catch (const StructureError& error) {
            issue(name, error.what());
            return {};
        }
    };
    if (!primary.empty()) block("boot/primary.bin", primary, 0, "primary-vbr");
    if (!tail.empty()) block("boot/partition-last-sector.bin", tail, last_offset, "partition-last-sector");
    const auto primary_geometry = decode(primary, "boot/primary");
    Bytes backup = tail;
    uint64_t backup_offset = last_offset;
    if (primary_geometry && primary_geometry->sectors < partition_sectors - 1) {
        const auto volume_end = primary_geometry->sectors * source.sector;
        auto candidate = read("boot/backup-at-volume-end", volume_end, source.sector);
        if (!candidate.empty()) block("boot/volume-end-sector.bin", candidate, volume_end, "volume-end-sector");
        if (!magic(tail, 3, "NTFS    ")) {
            backup = std::move(candidate);
            backup_offset = volume_end;
        } else if (magic(candidate, 3, "NTFS    ") && tail != candidate) {
            issue("boot", "conflicting alternate VBR candidates at partition end and volume end");
        }
    }
    const auto backup_geometry = decode(backup, "boot/backup");
    if (!backup.empty()) block("boot/backup.bin", backup, backup_offset, "backup-vbr");
    if (primary_geometry && backup_geometry && primary != backup) issue("boot", "primary and backup VBR differ");
    if (primary_geometry && backup_geometry &&
        (primary_geometry->sectors != backup_geometry->sectors || primary_geometry->serial != backup_geometry->serial ||
         primary_geometry->cluster_size != backup_geometry->cluster_size ||
         primary_geometry->record_size != backup_geometry->record_size || primary_geometry->index_size != backup_geometry->index_size ||
         primary_geometry->mft_lcn != backup_geometry->mft_lcn || primary_geometry->mirror_lcn != backup_geometry->mirror_lcn)) {
        issue("boot", "conflicting VBR geometry or volume identity");
        return;
    }
    result.geometry = primary_geometry ? primary_geometry : backup_geometry;
}

std::optional<File> Collector::system_file(const Stream& mft, uint64_t slot, const std::string& name,
                                           std::optional<uint64_t> reference) {
    if (slot >= mft.initialized / record_size) {
        issue(name, "system record is outside initialized MFT data");
        return {};
    }
    const auto offset = slot * record_size;
    const auto raw = mapped_read(mft, offset, static_cast<size_t>(record_size), name);
    if (raw.empty()) {
        issue(name, "system record cannot be read using known MFT mapping");
        return {};
    }
    block(std::format("mft/records/{}.bin", slot), raw, std::nullopt, "$MFT::$DATA", offset);
    auto record = evidence(raw, slot, name);
    if (!record) return {};
    if (record->base != 0) {
        issue(name, "expected a base record");
        return {};
    }
    if (reference && *reference != (record->slot | (record->sequence << 48))) {
        issue(name, "directory entry file reference sequence does not match MFT record");
        return {};
    }
    try {
        return resolve(std::move(*record), &mft);
    } catch (const StructureError& error) {
        issue(name, error.what());
        return {};
    }
}

void Collector::collect_system(const Stream& mft, uint64_t slot, const std::string& name, const std::string& dir,
                               std::optional<uint64_t> expected_lcn, uint64_t minimum_initialized, bool check_restart) {
    const auto file = system_file(mft, slot, name);
    if (!file) return;
    const auto found = file->streams.find(data_type);
    if (found == file->streams.end() || (expected_lcn && (found->second.runs.empty() ||
        found->second.runs.begin()->first != 0 || found->second.runs.begin()->second.lcn != *expected_lcn))) {
        issue(name, "missing or conflicting system stream start");
    } else {
        save_stream(found->second, name, dir);
        if (found->second.initialized < minimum_initialized) {
            issue(name, "bitmap does not cover volume clusters");
            result.streams.back().complete = false;
        }
        if (check_restart) collect_restart_pages(found->second);
    }
    if (file->streams.contains(list_type)) {
        save_stream(file->streams.at(list_type), name + "/$ATTRIBUTE_LIST", dir + "-attribute-list");
    }
}

void Collector::collect_volume_info(const Stream& mft) {
    const auto file = system_file(mft, 3, "$Volume");
    if (!file) return;
    const auto& streams = file->streams;
    if (const auto label = streams.find(volume_name_type); label != streams.end()) {
        save_stream(label->second, "$Volume::$VOLUME_NAME", "ntfs-system/volume/label");
        try {
            if (!label->second.resident) throw StructureError("expected a resident volume label");
            result.label = volume_label(label->second.value);
        } catch (const StructureError& error) {
            result.streams.back().complete = false;
            issue("$Volume::$VOLUME_NAME", error.what());
        }
    }
    const auto info = streams.find(volume_info_type);
    if (info != streams.end()) {
        save_stream(info->second, "$Volume::$VOLUME_INFORMATION", "ntfs-system/volume/information");
        const auto& raw = info->second.value;
        if (info->second.resident && raw.size() >= 12) {
            result.volume_info = NtfsVolumeInfo{raw[8], raw[9], static_cast<unsigned>(le(raw, 10, 2))};
        } else {
            result.streams.back().complete = false;
        }
    }
    if (!result.volume_info) issue("$Volume::$VOLUME_INFORMATION", "missing or invalid volume information");
    if (streams.contains(list_type)) {
        save_stream(streams.at(list_type), "$Volume::$ATTRIBUTE_LIST", "ntfs-system/volume/attribute-list");
    }
}

void Collector::collect_system_core(const Stream& mft) {
    collect_system(mft, 2, "$LogFile::$DATA", "ntfs-system/logfile", std::nullopt, 0, extended);
    collect_volume_info(mft);
    collect_system(mft, 4, "$AttrDef::$DATA", "ntfs-system/attrdef");
    collect_system(mft, 6, "$Bitmap::$DATA", "ntfs-system/cluster-bitmap", std::nullopt, (max_lcn + 7) / 8);
    collect_system(mft, 10, "$UpCase::$DATA", "ntfs-system/upcase");
}

void Collector::collect_named_index(const File& file, const std::u16string& key, const std::string& name,
                                     const std::string& dir, std::string_view kind) {
    const auto root = file.streams.find({index_root_type, key});
    const auto allocation = file.streams.find({index_allocation_type, key});
    const auto bitmap = file.streams.find({bitmap_type, key});
    bool has_children = false;
    if (root == file.streams.end()) {
        issue(name, std::format("missing {} root", kind));
    } else {
        const auto& stream = root->second;
        save_stream(stream, name + ":$INDEX_ROOT", dir + "/root");
        if (!stream.resident || stream.value.size() < 32) {
            issue(name, std::format("invalid {} root", kind));
            result.streams.back().complete = false;
        } else {
            has_children = (stream.value[28] & 1) != 0;
        }
    }
    if ((allocation == file.streams.end()) != (bitmap == file.streams.end()) ||
        (has_children && allocation == file.streams.end())) {
        issue(name, std::format("{} allocation or bitmap is missing", kind));
    }
    if (allocation != file.streams.end()) {
        save_stream(allocation->second, name + ":$INDEX_ALLOCATION", dir + "/allocation");
        if (allocation->second.resident) {
            issue(name, std::format("{} allocation must be nonresident", kind));
            result.streams.back().complete = false;
        }
    }
    if (bitmap != file.streams.end()) save_stream(bitmap->second, name + ":$BITMAP", dir + "/bitmap");
}

void Collector::collect_named_system(const Stream& mft) {
    if (const auto file = system_file(mft, 8, "$BadClus")) {
        const auto bad = file->streams.find({data_type, u"$Bad"});
        if (bad == file->streams.end()) {
            issue("$BadClus:$Bad", "missing named bad-cluster stream");
        } else {
            save_stream(bad->second, "$BadClus:$Bad", "ntfs-system/badclus/bad");
            if (bad->second.resident || bad->second.logical != max_lcn * cluster) {
                issue("$BadClus:$Bad", "bad-cluster stream size does not match the volume's cluster range");
                result.streams.back().complete = false;
            }
        }
        if (file->streams.contains(data_type)) {
            save_stream(file->streams.at(data_type), "$BadClus::$DATA", "ntfs-system/badclus/unnamed");
        }
        if (file->streams.contains(list_type)) {
            save_stream(file->streams.at(list_type), "$BadClus::$ATTRIBUTE_LIST", "ntfs-system/badclus/attribute-list");
        }
    }
    if (const auto file = system_file(mft, 9, "$Secure")) {
        const auto sds = file->streams.find({data_type, u"$SDS"});
        if (sds == file->streams.end()) issue("$Secure:$SDS", "missing security descriptor stream");
        else save_stream(sds->second, "$Secure:$SDS", "ntfs-system/secure/sds");
        collect_named_index(*file, u"$SDH", "$Secure:$SDH", "ntfs-system/secure/sdh");
        collect_named_index(*file, u"$SII", "$Secure:$SII", "ntfs-system/secure/sii");
        if (file->streams.contains(list_type)) {
            save_stream(file->streams.at(list_type), "$Secure::$ATTRIBUTE_LIST", "ntfs-system/secure/attribute-list");
        }
    }
}

void Collector::collect_reserved(const Stream& mft) {
    for (uint64_t slot = 0; slot < 16; ++slot) {
        const auto name = std::format("mft/reserved/{}", slot);
        const auto offset = slot * record_size;
        if (slot >= mft.initialized / record_size) {
            issue(name, "reserved record lies outside the initialized MFT");
            continue;
        }
        const auto raw = mapped_read(mft, offset, static_cast<size_t>(record_size), name);
        if (raw.empty()) issue(name, "reserved record could not be read");
        else block(name + ".bin", raw, std::nullopt, "$MFT::$DATA", offset);
    }
}

bool Collector::visit_directory(const File& file, std::string_view name,
    const std::function<void(const ntfs_system::DirectoryNode&, std::optional<uint64_t>)>& visit) {
    const auto root = file.streams.find({index_root_type, u"$I30"});
    if (root == file.streams.end() || !root->second.resident) return false;
    const auto read_index = [&](uint32_t type, uint64_t offset, size_t length) {
        const auto stream = file.streams.find({type, u"$I30"});
        if (stream == file.streams.end() || offset > stream->second.initialized ||
            length > stream->second.initialized - offset) return Bytes{};
        if (!stream->second.resident) return mapped_read(stream->second, offset, length, name);
        if (type != bitmap_type) return Bytes{};
        const auto begin = stream->second.value.begin() + static_cast<ptrdiff_t>(offset);
        return Bytes(begin, begin + length);
    };
    const auto problem = ntfs_system::walk_directory(root->second.value, cluster, source.sector,
        [&](uint64_t offset, size_t length) { return read_index(index_allocation_type, offset, length); },
        [&](uint64_t offset, size_t length) { return read_index(bitmap_type, offset, length); }, visit);
    if (!problem.empty()) issue(std::string(name), problem);
    return problem.empty();
}

void Collector::collect_extend(const Stream& mft) {
    const auto dir = system_file(mft, 11, "$Extend");
    std::optional<std::vector<ntfs_system::DirectoryEntry>> entries;
    if (dir) {
        collect_named_index(*dir, u"$I30", "$Extend:$I30", "ntfs-system/extend/i30", "directory index");
        if (dir->streams.contains(list_type)) {
            save_stream(dir->streams.at(list_type), "$Extend::$ATTRIBUTE_LIST", "ntfs-system/extend/attribute-list");
        }
        entries.emplace();
        if (!visit_directory(*dir, "$Extend:$I30", [&](const auto& node, auto) {
            entries->insert(entries->end(), node.entries.begin(), node.entries.end());
        })) entries.reset();
        if (!entries) issue("$Extend", "could not validate directory index for system object discovery");
    }
    struct Object { std::u16string_view key; const char* name; const char* folder; };
    for (const auto& object : {Object{u"$ObjId", "$ObjId", "objid"}, Object{u"$Reparse", "$Reparse", "reparse"},
                               Object{u"$Quota", "$Quota", "quota"}, Object{u"$UsnJrnl", "$UsnJrnl", "usnjrnl"}}) {
        const auto path = std::string("ntfs-system/extend/") + object.folder;
        const auto name = std::string("$Extend/") + object.name;
        auto& report = result.system_objects.emplace_back(NtfsSystemObject{name, "unknown", std::nullopt});
        if (!entries) continue;
        const auto matches = [&](const ntfs_system::DirectoryEntry& item) { return item.name == object.key; };
        const auto match = std::ranges::find_if(*entries, matches);
        if (match == entries->end()) {
            report.status = "absent";
            continue;
        }
        report.reference = match->reference;
        report.status = "incomplete";
        if (std::ranges::count_if(*entries, matches) != 1 || match->parent != dir->reference) {
            issue(name, "ambiguous directory entry or parent reference mismatch");
            continue;
        }
        const auto issue_count = result.issues.size();
        const auto file = system_file(mft, match->reference & slot_mask, name, match->reference);
        if (!file) continue;
        if (object.key == u"$UsnJrnl") {
            for (const auto& [key, label, folder] : {Object{u"$Max", ":$Max", "max"}, Object{u"$J", ":$J", "journal"}}) {
                const auto stream = file->streams.find({data_type, std::u16string(key)});
                if (stream == file->streams.end()) issue(name + label, "missing USN journal stream");
                else save_stream(stream->second, name + label, path + '/' + folder);
            }
        } else {
            const bool quota = object.key == u"$Quota";
            const bool reparse = object.key == u"$Reparse";
            collect_named_index(*file, quota ? u"$Q" : reparse ? u"$R" : u"$O",
                name + (quota ? ":$Q" : reparse ? ":$R" : ":$O"), path + (quota ? "/q" : reparse ? "/r" : "/o"),
                "system index");
            if (quota) collect_named_index(*file, u"$O", name + ":$O", path + "/o", "system index");
        }
        if (file->streams.contains(data_type)) save_stream(file->streams.at(data_type), name + "::$DATA", path + "/unnamed");
        if (file->streams.contains(list_type)) {
            save_stream(file->streams.at(list_type), name + "::$ATTRIBUTE_LIST", path + "/attribute-list");
        }
        if (result.issues.size() == issue_count) report.status = "captured";
    }
}

void Collector::collect_directory(View raw, const Stream& mft, uint64_t slot) {
    const auto label = std::format("directories/record-{}", slot);
    auto record = evidence(raw, slot, label);
    if (!record) return;
    auto& coverage = *result.directory_coverage;
    ++coverage.directories_found;
    const auto issue_count = result.issues.size();
    try {
        const auto file = resolve(std::move(*record), &mft);
        const auto folder = std::format("directories/{:016x}", file.reference);
        const auto name = std::format("$I30@{:016x}", file.reference);
        collect_named_index(file, u"$I30", name, folder, "directory index");
        const auto valid = visit_directory(file, name, [&](const auto& node, auto vcn) {
            std::string rows;
            for (const auto& item : node.entries) {
                // Hex preserves the UTF-16 code units, including names that cannot round-trip through UTF-8.
                std::string utf16;
                for (const auto character : item.name) utf16 += std::format("{:04x}", static_cast<unsigned>(character));
                rows += std::format("{{\"reference\":\"{:016x}\",\"parent\":\"{:016x}\",\"namespace\":{},\"name_utf16\":\"{}\"}}\n",
                    item.reference, item.parent, item.name_space, utf16);
            }
            const auto node_file = vcn ? std::format("{:016x}.jsonl", *vcn) : "root.jsonl";
            block(folder + "/entries/" + node_file,
                View(reinterpret_cast<const unsigned char*>(rows.data()), rows.size()), std::nullopt, name);
        });
        if (!valid) issue(name, "directory tree could not be fully validated");
        if (valid && result.issues.size() == issue_count) ++coverage.directories_complete;
    } catch (const StructureError& error) {
        issue(label, error.what());
    }
}

void Collector::collect_directories(const Stream& mft, const Stream& bitmap) {
    auto& coverage = result.directory_coverage.emplace();
    constexpr uint64_t slots_per_batch = 128;
    const auto slots = mft.initialized / record_size;
    const auto accessible = bitmap.initialized >= (slots + 7) / 8 ? slots : bitmap.initialized * 8;
    bool root_seen = false;
    for (uint64_t first = 0; first < accessible; first += slots_per_batch) {
        const auto count = std::min(slots_per_batch, accessible - first);
        const auto bytes = static_cast<size_t>((count + 7) / 8);
        const auto offset = static_cast<size_t>(first / 8);
        const auto bits = bitmap.resident ? Bytes(bitmap.value.begin() + offset, bitmap.value.begin() + offset + bytes) :
                                           mapped_read(bitmap, offset, bytes, "$MFT::$BITMAP directory scan");
        if (bits.empty()) {
            issue("directories", std::format("MFT bitmap unavailable for slots {} through {}", first, first + count - 1));
            continue;
        }
        if (std::ranges::all_of(bits, [](auto value) { return value == 0; })) continue;
        const auto batch = mapped_read(mft, first * record_size, static_cast<size_t>(count * record_size), "MFT directory scan");
        for (uint64_t index = 0; index < count; ++index) {
            if ((bits[index / 8] & (1u << (index % 8))) == 0) continue;
            const auto slot = first + index;
            const auto individual = batch.empty() ? mapped_read(mft, slot * record_size,
                static_cast<size_t>(record_size), "MFT directory scan") : Bytes{};
            const auto raw = batch.empty() ? View(individual) : View(batch).subspan(static_cast<size_t>(index * record_size),
                                                                                   static_cast<size_t>(record_size));
            if (!magic(raw, 0, "FILE") || !(le(raw, 22, 2) & 1)) {
                issue("directories", std::format("allocated MFT slot {} has no readable in-use FILE header", slot));
                continue;
            }
            ++coverage.records_scanned;
            if (le(raw, 32, 8) != 0) continue;
            collect_file_list(raw, slot);
            if (!(le(raw, 22, 2) & 2)) continue;
            if (slot == 5) root_seen = true;
            collect_directory(raw, mft, slot);
        }
    }
    if (!root_seen) issue("directories", "root directory slot 5 could not be identified");
}

void Collector::collect_file_list(View raw, uint64_t slot) {
    std::string error;
    const auto list = ntfs_streams::nonresident_list(Bytes(raw.begin(), raw.end()), slot, {cluster, max_lcn}, error);
    if (!error.empty()) issue(std::format("file-attribute-lists/{}", slot), error);
    if (!list) return;
    const auto folder = std::format("file-attribute-lists/{:016x}", list->reference);
    for (const auto& run : list->ranges) {
        const auto offset = run.vcn * cluster;
        if (offset >= list->logical_size) break;
        const auto count = static_cast<size_t>(std::min(run.clusters * cluster, list->logical_size - offset));
        const auto volume_offset = *run.lcn * cluster;
        const auto bytes = read(folder, volume_offset, count);
        if (!bytes.empty()) block(std::format("{}/{:016x}.bin", folder, offset), bytes, volume_offset,
                                 std::format("$ATTRIBUTE_LIST@{:016x}", list->reference), offset, true);
    }
}

void Collector::collect_restart_pages(const Stream& log) {
    constexpr std::string_view object = "$LogFile restart page";
    constexpr size_t header_size = 512;
    if (log.resident || log.initialized < 2 * header_size) {
        issue(std::string(object), "journal stream is too short for restart pages");
        return;
    }
    const auto first = mapped_read(log, 0, header_size, object);
    auto size = ntfs_system::restart_page_size(first);
    if (size && *size > log.initialized / 2) size.reset();
    if (!size) {
        for (uint64_t probe = header_size; probe <= 65536 && probe <= log.initialized / 2; probe *= 2) {
            const auto header = mapped_read(log, probe, header_size, object);
            if (ntfs_system::restart_page_size(header) == probe) {
                size = probe;
                break;
            }
        }
    }
    if (!size) {
        const auto status = std::ranges::all_of(first, [](auto byte) { return byte == 0xff; }) && !first.empty()
            ? "uninitialized" : "page-size-unknown";
        result.restart_pages.push_back({0, first.size(), status});
        if (!first.empty()) block("ntfs-system/logfile/restart-header.bin", first, std::nullopt, "$LogFile::$DATA");
        issue(std::string(object), "restart page size could not be established");
        return;
    }
    for (uint64_t offset : {uint64_t{0}, *size}) {
        auto raw = mapped_read(log, offset, static_cast<size_t>(*size), object);
        const auto status = ntfs_system::restart_page_status(raw);
        result.restart_pages.push_back({offset, *size, status});
        if (!raw.empty()) {
            block(std::format("ntfs-system/logfile/restart-{:x}.bin", offset), raw, std::nullopt, "$LogFile::$DATA", offset);
        }
        if (status != "usa-valid" && status != "chkdsk-no-usa") {
            issue(std::string(object), std::format("restart page at stream offset {} is {}", offset, status));
        }
    }
}

void Collector::collect_mft(NtfsScope scope) {
    const auto& geom = *result.geometry;
    const auto offset = geom.mft_lcn * cluster;
    const auto mirror_offset = geom.mirror_lcn * cluster;
    const auto main = read("mft/record-0", offset, static_cast<size_t>(record_size));
    const auto mirror = read("mft/mirror-record-0", mirror_offset, static_cast<size_t>(record_size));
    if (!main.empty()) block("mft/records/0-primary.bin", main, offset, "$MFT::$DATA");
    if (!mirror.empty()) block("mft/records/0-mirror.bin", mirror, mirror_offset, "$MFTMirr::$DATA");
    auto primary = evidence(main, 0, "mft/record-0");
    auto alternate = evidence(mirror, 0, "mft/mirror-record-0");
    const auto anchoring = [&](const std::optional<Record>& record) {
        return record && record->base == 0 && std::ranges::any_of(record->attributes, [&](const Attribute& attr) {
            return attr.key == AttributeKey{data_type} && attr.first == 0 && !attr.runs.empty() &&
                   attr.runs[0].lcn == geom.mft_lcn;
        });
    };
    const auto main_ok = anchoring(primary);
    const auto mirror_ok = anchoring(alternate);
    if (!main_ok) issue("mft/record-0", "primary record does not anchor MFT mapping");
    if (!mirror_ok) issue("mft/mirror-record-0", "mirror record does not anchor MFT mapping");
    if (!main_ok && !mirror_ok) return;
    if (main_ok && mirror_ok && main != mirror) issue("mft", "primary and mirrored record 0 differ");
    auto file = resolve(main_ok ? std::move(*primary) : std::move(*alternate), nullptr);
    const auto& mft = file.streams.at(data_type);
    if (mft.logical % record_size != 0 || mft.initialized % record_size != 0) {
        issue("mft", "MFT sizes do not align to whole record slots");
    }
    save_stream(mft, "$MFT::$DATA", "mft/data");
    if (file.streams.contains(bitmap_type)) {
        const auto& bitmap = file.streams.at(bitmap_type);
        const auto initialized_slots = mft.initialized / record_size;
        if (bitmap.initialized < (initialized_slots + 7) / 8) issue("mft/bitmap", "bitmap does not cover initialized MFT slots");
        save_stream(bitmap, "$MFT::$BITMAP", "mft/bitmap");
    } else {
        issue("mft/bitmap", "missing MFT slot bitmap");
    }
    if (file.streams.contains(list_type)) save_stream(file.streams.at(list_type), "$MFT::$ATTRIBUTE_LIST", "mft/attribute-list");
    collect_system(mft, 1, "$MFTMirr::$DATA", "mft/mirror", geom.mirror_lcn);
    collect_system(mft, 7, "$Boot::$DATA", "boot/data", 0);
    if (scope != NtfsScope::boot_mft) collect_system_core(mft);
    if (scope == NtfsScope::system || extended) collect_named_system(mft);
    if (extended) {
        collect_reserved(mft);
        collect_extend(mft);
    }
    if (scope == NtfsScope::directories && file.streams.contains(bitmap_type)) {
        collect_directories(mft, file.streams.at(bitmap_type));
    }
}

NtfsCapture Collector::run(NtfsScope scope) {
    extended = scope == NtfsScope::system_extended || scope == NtfsScope::directories;
    try {
        boot();
        if (result.geometry) {
            cluster = result.geometry->cluster_size;
            record_size = result.geometry->record_size;
            max_lcn = result.geometry->sectors / (cluster / source.sector);
            collect_mft(scope);
        }
    } catch (const StructureError& error) {
        issue("ntfs", error.what());
    }
    return std::move(result);
}
} // namespace

NtfsCapture capture_ntfs(Source& source, const Partition& partition, const NtfsSink& write, NtfsScope scope) {
    return Collector(source, partition, write).run(scope);
}
