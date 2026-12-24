#pragma once

#include "ntfs_system.hpp"

namespace ntfs_streams {
constexpr uint64_t slot_mask = (uint64_t{1} << 48) - 1;

struct Geometry { uint64_t cluster; uint64_t clusters; };

struct Range {
    uint64_t vcn;
    uint64_t clusters;
    std::optional<uint64_t> lcn;
    enum class State { allocated, sparse_zero, compressed_hole, missing } state;
    std::optional<uint64_t> record_reference;
};

struct AttributeList {
    uint64_t reference;
    uint64_t logical_size;
    std::vector<Range> ranges;
};

struct DataStream {
    std::u16string name;
    bool resident = false;
    uint16_t flags = 0;
    unsigned compression_unit = 0;
    std::optional<uint64_t> allocated;
    std::optional<uint64_t> logical;
    std::optional<uint64_t> initialized;
    std::optional<uint64_t> physical;
    std::optional<uint64_t> resident_record;
    std::optional<uint64_t> resident_offset;
    bool complete = true;
    std::vector<Range> ranges;
};

struct FileStreams {
    std::vector<DataStream> streams;
    std::vector<std::string> issues;
};

using RecordRead = std::function<Bytes(uint64_t)>;
using PhysicalRead = std::function<Bytes(uint64_t, uint64_t, size_t)>;
std::optional<AttributeList> nonresident_list(Bytes bytes, uint64_t slot, Geometry geometry, std::string& issue);
std::optional<uint64_t> mft_initialized(Bytes bytes, Geometry geometry);
FileStreams read_file(Bytes bytes, uint64_t slot, Geometry geometry, const RecordRead& extension,
    const ntfs_system::StreamRead& read_list);
Bytes read_reparse(Bytes bytes, uint64_t slot, Geometry geometry, const RecordRead& extension,
    const ntfs_system::StreamRead& read_list, const PhysicalRead& physical);
} // namespace ntfs_streams
