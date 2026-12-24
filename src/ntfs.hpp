#pragma once

#include "layout.hpp"

#include <functional>
#include <optional>
#include <span>

struct NtfsGeometry {
    uint64_t sectors;
    uint64_t cluster_size;
    uint64_t record_size;
    uint64_t index_size;
    uint64_t mft_lcn;
    uint64_t mirror_lcn;
    uint64_t serial;
};

struct NtfsBlock {
    std::string path;
    std::span<const unsigned char> bytes;
    std::optional<uint64_t> disk_offset;
    std::string stream;
    uint64_t stream_offset = 0;
    std::optional<uint64_t> volume_offset = std::nullopt;
    std::optional<uint64_t> vcn = std::nullopt;
    std::optional<uint64_t> lcn = std::nullopt;
    uint64_t sparse_length = 0;
    std::optional<uint64_t> partition_start_lba = std::nullopt;
};

struct NtfsStream {
    std::string name;
    uint64_t allocated;
    uint64_t logical;
    uint64_t initialized;
    bool resident;
    bool complete;
    uint64_t sparse_bytes = 0;
    std::optional<uint64_t> declared_physical_bytes = std::nullopt;
};

struct NtfsRecordCheck {
    std::string origin;
    uint64_t slot;
    uint64_t sequence;
    std::string status;
};

enum class NtfsScope { boot_mft, system_core, system, system_extended, directories };

struct NtfsSystemObject {
    std::string name;
    std::string status;
    std::optional<uint64_t> reference;
};

struct NtfsRestartPage {
    uint64_t offset;
    uint64_t length;
    std::string status;
};

struct NtfsDirectoryCoverage {
    uint64_t records_scanned = 0;
    uint64_t directories_found = 0;
    uint64_t directories_complete = 0;
};

struct NtfsVolumeInfo {
    unsigned major;
    unsigned minor;
    unsigned flags;
};

struct NtfsCapture {
    std::string status = "unrecognized";
    std::optional<NtfsGeometry> geometry;
    std::vector<Issue> issues;
    std::vector<NtfsStream> streams;
    std::vector<NtfsRecordCheck> records;
    std::optional<NtfsVolumeInfo> volume_info;
    std::optional<std::string> label;
    std::vector<NtfsSystemObject> system_objects;
    std::vector<NtfsRestartPage> restart_pages;
    std::optional<NtfsDirectoryCoverage> directory_coverage;
};

using NtfsSink = std::function<void(const NtfsBlock&)>;
NtfsCapture capture_ntfs(Source& source, const Partition& partition, const NtfsSink& write, NtfsScope scope);
