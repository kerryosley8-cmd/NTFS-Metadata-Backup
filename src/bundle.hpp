#pragma once

#include "ntfs.hpp"

#include <filesystem>
#include <map>

struct BundleExtent {
    std::string path;
    std::string state;
    std::string hash;
    std::string stream;
    std::optional<uint64_t> offset;
    std::optional<uint64_t> partition;
    std::optional<uint64_t> vcn;
    std::optional<uint64_t> lcn;
    uint64_t length;
    uint64_t stream_offset;
};

struct BundleVolume {
    Partition partition;
    NtfsGeometry geometry;
};

class VerifiedBundle final : public Source {
public:
    explicit VerifiedBundle(std::filesystem::path root);
    Bytes read(uint64_t offset, size_t length) override;
    // Archived streams can end part-way through a sector. No padding was saved.
    uint32_t read_alignment() const override { return 1; }
    Bytes stream(uint64_t partition, const std::string& name, const std::string& folder,
                 uint64_t offset, size_t length, Source* live = nullptr) const;

    std::filesystem::path root;
    std::vector<BundleExtent> extents;
    std::vector<BundleVolume> volumes;
    Layout layout;
    bool intact = true;
    bool complete = true;
    std::vector<std::string> issues;
    std::vector<std::string> baseline_issues;
    std::string scope;

private:
    std::map<uint64_t, size_t> starts;
    std::map<std::string, size_t> paths;
    std::map<std::pair<uint64_t, std::string>, std::map<uint64_t, size_t>> streams;
};

std::string sha256(std::span<const unsigned char> data);
std::string sha256_file(const std::filesystem::path& path);
std::string json_string(std::string_view value);
Bytes aligned_read(Source& source, uint64_t offset, size_t length);
struct VersionEntry {
    std::string volume, path, reference, stream, output, hash;
    bool reparse;
};
bool verify_file_version(const std::filesystem::path& root, std::vector<VersionEntry>* entries = nullptr);
