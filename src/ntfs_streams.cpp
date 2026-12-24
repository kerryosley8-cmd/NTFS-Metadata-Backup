#include "ntfs_streams.hpp"

#include <algorithm>
#include <format>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>

namespace ntfs_streams {
namespace {
using View = ntfs_system::ByteView;
constexpr uint32_t list_type = 0x20;
constexpr uint32_t data_type = 0x80;
constexpr uint32_t reparse_type = 0xc0;
constexpr uint16_t sparse_flag = 0x8000;
constexpr uint16_t compression_mask = 0x00ff;
constexpr uint64_t max_list = 4 * 1024 * 1024;

class Invalid : public std::runtime_error { using std::runtime_error::runtime_error; };

uint64_t le(View bytes, size_t offset, size_t width) {
    if (offset > bytes.size() || width > bytes.size() - offset) throw Invalid("truncated attribute field");
    uint64_t result = 0;
    for (size_t i = 0; i < width; ++i) result |= uint64_t{bytes[offset + i]} << (8 * i);
    return result;
}

std::u16string name_at(View bytes, size_t offset, size_t chars, size_t header) {
    if (chars == 0) return {};
    if (offset < header || offset > bytes.size() || chars > (bytes.size() - offset) / 2) {
        throw Invalid("invalid UTF-16 attribute name range");
    }
    std::u16string name;
    for (size_t i = 0; i < chars; ++i) name.push_back(static_cast<char16_t>(le(bytes, offset + 2 * i, 2)));
    return name;
}

struct Attribute { uint32_t type; size_t offset; View bytes; };

std::vector<Attribute> attributes(View bytes, const ntfs_system::FileRecordHeader& header) {
    std::vector<Attribute> result;
    for (size_t offset = header.attributes; header.used - offset >= 4;) {
        const auto type = static_cast<uint32_t>(le(bytes, offset, 4));
        if (type == 0xffffffff) return result;
        if (header.used - offset < 16) throw Invalid("truncated FILE attribute header");
        const auto length = static_cast<size_t>(le(bytes, offset + 4, 4));
        if (length < 16 || length % 8 != 0 || length > header.used - offset) throw Invalid("invalid FILE attribute length");
        if (type == list_type || type == data_type || type == reparse_type) result.push_back({type, offset, bytes.subspan(offset, length)});
        offset += length;
    }
    throw Invalid("missing FILE attribute terminator");
}

struct Segment {
    std::u16string name;
    uint64_t id;
    uint64_t first = 0;
    bool resident;
    uint16_t flags;
    unsigned unit = 0;
    uint64_t reference;
    uint64_t value_offset = 0;
    uint64_t allocated = 0;
    uint64_t logical = 0;
    uint64_t initialized = 0;
    std::optional<uint64_t> physical;
    std::vector<Range> runs;
};

std::vector<Range> mapping_pairs(View data, uint64_t first, uint64_t last, Geometry geometry, bool allow_holes,
                                 bool compressed, uint64_t reference) {
    std::vector<Range> runs;
    if (last == UINT64_MAX && first == 0 && !data.empty() && data.front() == 0) return runs;
    if (first > last || last >= uint64_t{INT64_MAX} / geometry.cluster) throw Invalid("invalid data extent VCN bounds");
    auto vcn = first;
    uint64_t lcn = 0;
    for (size_t pos = 0; pos < data.size();) {
        const auto tag = data[pos++];
        if (tag == 0) {
            if (vcn != last + 1) throw Invalid("mapping pairs do not cover declared VCN bounds");
            return runs;
        }
        const size_t width = tag & 15;
        const size_t delta_width = tag >> 4;
        if (!width || width > 8 || delta_width > 8) throw Invalid("invalid mapping-pair encoding");
        const auto count = le(data, pos, width);
        pos += width;
        if (!count || count > last + 1 - vcn) throw Invalid("mapping-pair length exceeds the VCN range");
        if (!delta_width) {
            if (!allow_holes) throw Invalid("unflagged sparse run in ordinary data stream");
            runs.push_back({vcn, count, std::nullopt, compressed ? Range::State::compressed_hole : Range::State::sparse_zero, reference});
        } else {
            auto delta = le(data, pos, delta_width);
            if (data[pos + delta_width - 1] & 0x80) {
                if (delta_width < 8) delta |= UINT64_MAX << (delta_width * 8);
                const auto magnitude = uint64_t{0} - delta;
                if (magnitude > lcn) throw Invalid("negative mapped LCN");
                lcn -= magnitude;
            } else {
                if (lcn >= geometry.clusters || delta >= geometry.clusters - lcn) throw Invalid("mapped LCN outside volume");
                lcn += delta;
            }
            if (count > geometry.clusters - lcn) throw Invalid("mapped clusters exceed volume bounds");
            runs.push_back({vcn, count, lcn, Range::State::allocated, reference});
        }
        pos += delta_width;
        vcn += count;
    }
    throw Invalid("missing mapping-pair terminator");
}

Segment segment(const Attribute& attr, uint64_t reference, Geometry geometry, bool badclus_extension = false) {
    const auto bytes = attr.bytes;
    const auto form = bytes[8];
    const auto flags = static_cast<uint16_t>(le(bytes, 12, 2));
    const auto compressed = (flags & compression_mask) != 0;
    const auto sparse = (flags & sparse_flag) != 0;
    if (form > 1) throw Invalid("invalid attribute form");
    const auto first = form == 1 ? le(bytes, 16, 8) : 0;
    const auto header = form == 0 ? size_t{24} : ((compressed || sparse) && first == 0 ? size_t{72} : size_t{64});
    if (bytes.size() < header) throw Invalid("truncated data attribute header");
    const auto name_offset = static_cast<size_t>(le(bytes, 10, 2));
    auto name = name_at(bytes, name_offset, bytes[9], header);
    const auto payload = name.empty() ? header : name_offset + name.size() * 2;
    Segment s{std::move(name), le(bytes, 14, 2), first, form == 0, flags, 0, reference, 0, 0, 0, 0, {}, {}};
    if (s.resident) {
        const auto start = le(bytes, 20, 2);
        const auto size = le(bytes, 16, 4);
        if (start < payload || start > bytes.size() || size > bytes.size() - start) throw Invalid("invalid resident value bounds");
        s.value_offset = attr.offset + start;
        s.allocated = s.logical = s.initialized = size;
        return s;
    }
    const auto map_offset = static_cast<size_t>(le(bytes, 32, 2));
    s.unit = bytes[34];
    if (map_offset < payload || map_offset >= bytes.size() || s.unit > 31) throw Invalid("invalid mapping-pair offset or compression unit");
    if (first == 0) {
        s.allocated = le(bytes, 40, 8);
        s.logical = le(bytes, 48, 8);
        s.initialized = le(bytes, 56, 8);
        if (s.allocated > INT64_MAX || s.initialized > s.logical || s.logical > s.allocated || s.allocated % geometry.cluster != 0) {
            throw Invalid("invalid data stream size");
        }
        if (compressed || sparse) {
            s.physical = le(bytes, 64, 8);
            if (*s.physical > s.allocated || *s.physical > geometry.clusters * geometry.cluster ||
                *s.physical % geometry.cluster != 0) throw Invalid("invalid physical stream allocation size");
        }
    }
    const auto last = le(bytes, 24, 8);
    s.runs = mapping_pairs(bytes.subspan(map_offset), first, last, geometry,
        sparse || compressed || (attr.type == data_type && s.name == u"$Bad" &&
            ((reference & slot_mask) == 8 || badclus_extension)), compressed, reference);
    if (s.runs.empty() && (s.allocated != 0 || last != UINT64_MAX)) throw Invalid("empty runlist for nonempty stream");
    return s;
}

void validate_list(const Segment& list, Geometry geometry) {
    if (!list.name.empty() || list.first != 0 || list.flags != 0 || list.logical > max_list || list.initialized != list.logical) {
        throw Invalid("unsupported attribute-list header or size");
    }
    if (!list.resident && !list.runs.empty() &&
        (list.runs.back().vcn + list.runs.back().clusters) != list.allocated / geometry.cluster) {
        throw Invalid("attribute-list mapping does not cover its allocation");
    }
}

struct ListEntry { std::u16string name; uint64_t first; uint64_t reference; uint64_t id; };

std::vector<ListEntry> list_entries(View bytes, uint32_t requested_type = data_type) {
    std::vector<ListEntry> entries;
    for (size_t pos = 0; pos < bytes.size();) {
        const auto tail = bytes.subspan(pos);
        const auto type = le(tail, 0, 4);
        if (type == 0xffffffff) break;
        const auto length = static_cast<size_t>(le(tail, 4, 2));
        if (length < 26 || length % 8 != 0 || length > tail.size()) throw Invalid("invalid attribute-list entry length");
        if (type == requested_type) {
            entries.push_back({name_at(tail.first(length), tail[7], tail[6], 26), le(tail, 8, 8), le(tail, 16, 8), le(tail, 24, 2)});
        }
        pos += length;
    }
    return entries;
}

DataStream merge(std::u16string name, std::vector<Segment>& segments, Geometry geometry) {
    DataStream result;
    result.name = std::move(name);
    std::ranges::sort(segments, {}, &Segment::first);
    const auto& head = segments.front();
    result.resident = head.resident;
    result.flags = head.flags;
    result.compression_unit = head.unit;
    if (head.first != 0) result.complete = false;
    else {
        result.allocated = head.allocated;
        result.logical = head.logical;
        result.initialized = head.initialized;
        result.physical = head.physical;
    }
    if (head.resident) {
        result.resident_record = head.reference;
        result.resident_offset = head.value_offset;
        result.complete = segments.size() == 1;
        return result;
    }
    const auto max_vcn = result.allocated ? *result.allocated / geometry.cluster : UINT64_MAX;
    uint64_t next = 0;
    uint64_t physical_clusters = 0;
    std::map<uint64_t, uint64_t> physical_ranges;
    for (const auto& s : segments) {
        if (s.resident || s.flags != head.flags || (s.unit != head.unit && s.unit != 0) ||
            (&s != &head && (s.first == 0 || s.first < next))) {
            result.complete = false;
            continue;
        }
        for (const auto& run : s.runs) {
            if (run.vcn >= max_vcn || run.clusters > max_vcn - run.vcn) {
                result.complete = false;
                continue;
            }
            if (run.vcn > next) {
                result.ranges.push_back({next, run.vcn - next, {}, Range::State::missing, {}});
                result.complete = false;
            }
            if (run.lcn) {
                const auto begin = *run.lcn;
                const auto end = begin + run.clusters;
                const auto right = physical_ranges.lower_bound(begin);
                if ((right != physical_ranges.end() && right->first < end) ||
                    (right != physical_ranges.begin() && std::prev(right)->second > begin)) {
                    result.ranges.push_back({run.vcn, run.clusters, {}, Range::State::missing, {}});
                    result.complete = false;
                    next = run.vcn + run.clusters;
                    continue;
                }
                physical_ranges.emplace(begin, end);
                physical_clusters += run.clusters;
            }
            result.ranges.push_back(run);
            next = run.vcn + run.clusters;
        }
    }
    if (result.allocated && next < max_vcn) {
        result.ranges.push_back({next, max_vcn - next, {}, Range::State::missing, {}});
        result.complete = false;
    }
    if (result.physical && *result.physical != physical_clusters * geometry.cluster) result.complete = false;
    return result;
}
} // namespace

std::optional<AttributeList> nonresident_list(Bytes bytes, uint64_t slot, Geometry geometry, std::string& issue) {
    const auto header = ntfs_system::fix_file_record(bytes, slot);
    if (!header || header->base_reference != 0) return {};
    try {
        for (const auto& attr : attributes(bytes, *header)) {
            if (attr.type != list_type || attr.bytes[8] == 0) continue;
            auto list = segment(attr, header->reference, geometry);
            validate_list(list, geometry);
            return AttributeList{header->reference, list.logical, std::move(list.runs)};
        }
    } catch (const Invalid& error) {
        issue = error.what();
    }
    return {};
}

std::optional<uint64_t> mft_initialized(Bytes bytes, Geometry geometry) {
    const auto header = ntfs_system::fix_file_record(bytes, 0);
    if (!header || header->base_reference != 0) return {};
    try {
        for (const auto& attr : attributes(bytes, *header)) {
            if (attr.type != data_type || attr.bytes[8] != 1 || attr.bytes[9] != 0 || le(attr.bytes, 16, 8) != 0) continue;
            return segment(attr, header->reference, geometry).initialized;
        }
    } catch (const Invalid&) {
        return {};
    }
    return {};
}

FileStreams read_file(Bytes bytes, uint64_t slot, Geometry geometry, const RecordRead& extension,
                      const ntfs_system::StreamRead& read_list) {
    FileStreams result;
    const auto header = ntfs_system::fix_file_record(bytes, slot);
    if (!header || header->base_reference != 0) {
        result.issues.emplace_back("base FILE record failed validation");
        return result;
    }
    std::map<std::u16string, std::vector<Segment>> grouped;
    std::set<std::u16string> incomplete_names;
    std::optional<Segment> list;
    try {
        for (const auto& attr : attributes(bytes, *header)) {
            try {
                if (attr.type == reparse_type) continue;
                auto s = segment(attr, header->reference, geometry);
                if (attr.type == data_type) grouped[s.name].push_back(std::move(s));
                else if (list) throw Invalid("multiple base attribute lists");
                else list = std::move(s);
            } catch (const Invalid& error) {
                result.issues.push_back(error.what());
            }
        }
    } catch (const Invalid& error) {
        result.issues.push_back(error.what());
    }
    if (list) {
        try {
            validate_list(*list, geometry);
            Bytes list_bytes;
            if (list->resident) {
                const auto first = bytes.begin() + list->value_offset;
                list_bytes.assign(first, first + list->logical);
            } else if (list->logical) {
                list_bytes = read_list(0, static_cast<size_t>(list->logical));
            }
            if (list_bytes.size() != list->logical) throw Invalid("nonresident attribute list unavailable in backup");

            std::map<uint64_t, std::vector<Segment>> extensions;
            std::set<std::tuple<uint64_t, std::u16string, uint64_t>> seen;
            for (const auto& entry : list_entries(list_bytes)) {
                if (entry.reference == header->reference) continue;
                if (!seen.emplace(entry.reference, entry.name, entry.first).second) {
                    incomplete_names.insert(entry.name);
                    result.issues.emplace_back("duplicate data entry in attribute list");
                    continue;
                }
                auto [it, fresh] = extensions.try_emplace(entry.reference);
                const auto ext_slot = entry.reference & slot_mask;
                if (fresh) {
                    auto raw = extension(ext_slot);
                    const auto ext = ntfs_system::fix_file_record(raw, ext_slot);
                    if (ext && ext->reference == entry.reference && ext->base_reference == header->reference) {
                        try {
                            for (const auto& attr : attributes(raw, *ext)) {
                                if (attr.type != data_type) continue;
                                try { it->second.push_back(segment(attr, ext->reference, geometry, slot == 8)); }
                                catch (const Invalid& error) { result.issues.push_back(error.what()); }
                            }
                        } catch (const Invalid& error) {
                            result.issues.push_back(error.what());
                        }
                    }
                }
                const auto matches = [&](const Segment& item) {
                    return item.name == entry.name && item.first == entry.first && (entry.first != 0 || item.id == entry.id);
                };
                const auto found = std::ranges::find_if(it->second, matches);
                if (found == it->second.end() || std::ranges::count_if(it->second, matches) != 1) {
                    incomplete_names.insert(entry.name);
                    result.issues.push_back(std::format("data attribute in extension {:016x} at VCN {} could not be validated",
                        entry.reference, entry.first));
                } else {
                    grouped[entry.name].push_back(*found);
                }
            }
        } catch (const Invalid& error) {
            result.issues.push_back(error.what());
        }
    }
    for (auto& [name, segments] : grouped) {
        auto stream = merge(name, segments, geometry);
        stream.complete = stream.complete && !incomplete_names.contains(name);
        if (!stream.complete) result.issues.emplace_back("data stream has conflicting or missing VCN ranges");
        result.streams.push_back(std::move(stream));
    }
    for (const auto& name : incomplete_names) {
        if (grouped.contains(name)) continue;
        DataStream missing;
        missing.name = name;
        missing.complete = false;
        result.streams.push_back(std::move(missing));
    }
    return result;
}

Bytes read_reparse(Bytes bytes, uint64_t slot, Geometry geometry, const RecordRead& extension,
                   const ntfs_system::StreamRead& read_list, const PhysicalRead& physical) {
    const auto base = ntfs_system::fix_file_record(bytes, slot);
    if (!base || base->base_reference) throw Invalid("invalid base record for reparse data");
    std::vector<Segment> segments;
    std::optional<Segment> list;
    Bytes resident;
    const auto add = [&](Segment s, const Bytes& record) {
        if (!s.name.empty() || s.flags != 0) throw Invalid("invalid reparse attribute name or flags");
        if (s.resident) {
            resident.assign(record.begin() + s.value_offset, record.begin() + s.value_offset + s.logical);
        }
        segments.push_back(std::move(s));
    };
    for (const auto& attr : attributes(bytes, *base)) {
        if (attr.type == reparse_type) add(segment(attr, base->reference, geometry), bytes);
        if (attr.type == list_type) {
            if (list) throw Invalid("multiple base attribute lists");
            list = segment(attr, base->reference, geometry);
        }
    }
    if (list) {
        validate_list(*list, geometry);
        const auto content = list->resident ? Bytes(bytes.begin() + list->value_offset,
            bytes.begin() + list->value_offset + list->logical) : read_list(0, static_cast<size_t>(list->logical));
        if (content.size() != list->logical) throw Invalid("reparse attribute list could not be read");
        for (const auto& entry : list_entries(content, reparse_type)) {
            if (entry.reference == base->reference) continue;
            auto raw = extension(entry.reference & slot_mask);
            const auto header = ntfs_system::fix_file_record(raw, entry.reference & slot_mask);
            if (!header || header->reference != entry.reference || header->base_reference != base->reference) {
                throw Invalid("invalid reparse extension record reference");
            }
            size_t matched = 0;
            for (const auto& attr : attributes(raw, *header)) {
                if (attr.type != reparse_type) continue;
                auto s = segment(attr, header->reference, geometry);
                if (s.name != entry.name || s.first != entry.first || (entry.first == 0 && s.id != entry.id)) continue;
                add(std::move(s), raw);
                ++matched;
            }
            if (matched != 1) throw Invalid("missing or ambiguous reparse attribute in extension record");
        }
    }
    if (segments.empty()) throw Invalid("missing reparse attribute");
    const auto stream = merge({}, segments, geometry);
    if (!stream.complete || !stream.logical || stream.logical != stream.initialized ||
        *stream.logical < 8 || *stream.logical > 16384) throw Invalid("invalid or incomplete reparse attribute size");
    if (!stream.resident) {
        for (const auto& run : stream.ranges) {
            const auto offset = run.vcn * geometry.cluster;
            if (offset >= *stream.logical) break;
            if (!run.lcn) throw Invalid("unmapped reparse attribute");
            const auto count = static_cast<size_t>(std::min(run.clusters * geometry.cluster, *stream.logical - offset));
            auto piece = physical(*run.lcn, 0, count);
            if (piece.size() != count) throw Invalid("short reparse attribute read");
            resident.insert(resident.end(), piece.begin(), piece.end());
        }
    }
    if (resident.size() != stream.logical) throw Invalid("incomplete reparse data");
    const auto tag = le(resident, 0, 4);
    const auto header_size = (tag & 0x80000000) ? 8u : 24u;
    if (tag < 2 || le(resident, 4, 2) + header_size != resident.size()) throw Invalid("invalid reparse data buffer length");
    return resident;
}
} // namespace ntfs_streams
