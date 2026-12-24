#include "layout.hpp"
#include "output_guard.hpp"
#include "bounded_read.hpp"
#include "ntfs.hpp"
#include "ntfs_index.hpp"
#include "bundle.hpp"
#include "ntfs_extract.hpp"
#include "native_recovery.hpp"
#include "disk_image.hpp"

#include <windows.h>
#include <winioctl.h>
#include <bcrypt.h>
#include <ntddstor.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <format>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>

int probe_snapshot(const wchar_t* id, const wchar_t* resolved, const wchar_t* output);
std::unique_ptr<Source> snapshot_view(const std::wstring& device, const Partition& partition, Source& disk);

namespace {
namespace fs = std::filesystem;

std::runtime_error win_error(std::string_view operation, DWORD code = GetLastError()) {
    return std::runtime_error(std::format("{} (Win32 error {})", operation, code));
}

class Handle {
public:
    explicit Handle(HANDLE handle) : value(handle) {
        if (value == INVALID_HANDLE_VALUE) throw win_error("open device or file");
    }
    ~Handle() { CloseHandle(value); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    HANDLE get() const { return value; }
private:
    HANDLE value;
};

std::string utf8(std::wstring_view text) {
    if (text.empty()) return {};
    const auto count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (!count) throw win_error("convert path to UTF-8");
    std::string result(count, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), result.data(), count, nullptr, nullptr)) {
        throw win_error("convert path to UTF-8");
    }
    return result;
}

bool is_physical(std::wstring_view path) {
    constexpr std::wstring_view prefix = LR"(\\.\PhysicalDrive)";
    return path.size() > prefix.size() && _wcsnicmp(path.data(), prefix.data(), prefix.size()) == 0 &&
           std::ranges::all_of(path.substr(prefix.size()), [](auto c) { return c >= L'0' && c <= L'9'; });
}

std::wstring source_path(const std::wstring& path, bool physical) {
    if (!physical && !fs::is_regular_file(path)) throw std::runtime_error("source must be a RAW image file or a PhysicalDrive path");
    return path;
}

struct VirtualMemory {
    explicit VirtualMemory(size_t size) : data(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) {
        if (!data) throw win_error("allocate aligned read buffer");
    }
    ~VirtualMemory() { VirtualFree(data, 0, MEM_RELEASE); }
    void* data;
};

class WinSource final : public Source {
public:
    WinSource(const std::wstring& path, std::optional<uint32_t> requested_sector)
        : physical(is_physical(path)), handle(CreateFileW(source_path(path, physical).c_str(), GENERIC_READ,
              physical ? FILE_SHARE_READ | FILE_SHARE_WRITE : FILE_SHARE_READ, nullptr, OPEN_EXISTING,
              physical ? FILE_FLAG_NO_BUFFERING : FILE_ATTRIBUTE_NORMAL, nullptr)) {
        LARGE_INTEGER length{};
        if (physical) {
            if (requested_sector) throw std::runtime_error("physical source sector size is obtained from the device");
            DWORD returned{};
            alignas(DISK_GEOMETRY_EX) std::array<unsigned char, 1024> buffer{};
            if (!DeviceIoControl(handle.get(), IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0,
                    buffer.data(), static_cast<DWORD>(buffer.size()), &returned, nullptr)) {
                throw win_error("query physical disk geometry");
            }
            if (returned < offsetof(DISK_GEOMETRY_EX, Data)) throw std::runtime_error("short disk geometry response");
            const auto& geometry = *reinterpret_cast<const DISK_GEOMETRY_EX*>(buffer.data());
            length = geometry.DiskSize;
            sector = geometry.Geometry.BytesPerSector;
            STORAGE_DEVICE_NUMBER device{};
            if (!DeviceIoControl(handle.get(), IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0,
                    &device, sizeof(device), &returned, nullptr)) throw win_error("query disk number");
            disk_number = device.DeviceNumber;
            query_storage();
            query_device_evidence();
        } else {
            if (!requested_sector) throw std::runtime_error("RAW images require --sector-size 512 or 4096");
            sector = *requested_sector;
            if (!GetFileSizeEx(handle.get(), &length)) throw win_error("query image length");
        }
        if (sector != 512 && sector != 4096) throw std::runtime_error("unsupported logical sector size");
        if (length.QuadPart < 3LL * sector || length.QuadPart % sector != 0) {
            throw std::runtime_error("source length is too short or is not a whole number of logical sectors");
        }
        size = static_cast<uint64_t>(length.QuadPart);
    }

    void require_offline() const {
        if (!physical) return;
        GET_DISK_ATTRIBUTES attributes{};
        DWORD returned{};
        if (!DeviceIoControl(handle.get(), IOCTL_DISK_GET_DISK_ATTRIBUTES, nullptr, 0,
                &attributes, sizeof(attributes), &returned, nullptr)) throw win_error("query disk offline status");
        if (returned < sizeof(attributes) || !(attributes.Attributes & DISK_ATTRIBUTE_OFFLINE)) {
            throw std::runtime_error("physical disk backup requires an already-offline disk");
        }
    }

    std::string image_identity() const {
        if (physical) return {};
        FILE_ID_INFO id{};
        FILE_BASIC_INFO basic{};
        if (!GetFileInformationByHandleEx(handle.get(), FileIdInfo, &id, sizeof(id)) ||
            !GetFileInformationByHandleEx(handle.get(), FileBasicInfo, &basic, sizeof(basic))) return {};
        const auto id_bytes = std::span(id.FileId.Identifier);
        return std::format("{:016x}-{}-{}-{}", id.VolumeSerialNumber,
            sha256(id_bytes), basic.LastWriteTime.QuadPart, basic.ChangeTime.QuadPart);
    }

    Bytes read(uint64_t offset, size_t length) override {
        if (offset > size || length > size - offset || offset % sector || length % sector || length > MAXDWORD) {
            throw std::runtime_error("read outside source or misaligned");
        }
        if (!physical) return read_once(offset, length);
        unsigned budget = 8;
        try {
            auto reader = [this](uint64_t pos, size_t n) { return read_once(pos, n); };
            return bounded_read(offset, length, sector, budget, retry_reads, reader);
        } catch (const std::runtime_error& error) {
            ++failed_reads;
            throw std::runtime_error(std::format("{}; {} read attempts for requested range", error.what(), 8 - budget));
        }
    }

    const bool physical;
    DWORD disk_number = 0;
    uint32_t physical_sector = 0;
    std::string model;
    std::string serial;
    std::string device_id;
    DWORD device_id_error = 0;
    std::optional<int> bus_type;
    std::optional<DWORD> predict_failure;
    DWORD prediction_error = 0;
    std::string vendor_prediction_hex;
    uint64_t retry_reads = 0;
    uint64_t failed_reads = 0;

private:
    Bytes read_once(uint64_t offset, size_t length) {
        LARGE_INTEGER position{};
        position.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(handle.get(), position, nullptr, FILE_BEGIN)) throw win_error("seek source");
        Bytes result(length);
        if (physical) {
            VirtualMemory buffer(length);
            read_into(buffer.data, length);
            std::copy_n(static_cast<unsigned char*>(buffer.data), length, result.data());
        } else {
            read_into(result.data(), length);
        }
        return result;
    }

    void read_into(void* buffer, size_t length) {
        DWORD received{};
        if (!ReadFile(handle.get(), buffer, static_cast<DWORD>(length), &received, nullptr)) throw win_error("read source");
        if (received != length) throw std::runtime_error(std::format("short read: {} of {} bytes", received, length));
    }

    void query_storage() {
        STORAGE_PROPERTY_QUERY query{StorageAccessAlignmentProperty, PropertyStandardQuery, {}};
        STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR alignment{};
        DWORD returned{};
        if (DeviceIoControl(handle.get(), IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                &alignment, sizeof(alignment), &returned, nullptr) && returned >= sizeof(alignment)) {
            physical_sector = alignment.BytesPerPhysicalSector;
        }
        query.PropertyId = StorageDeviceProperty;
        alignas(STORAGE_DEVICE_DESCRIPTOR) std::array<unsigned char, 4096> buffer{};
        if (!DeviceIoControl(handle.get(), IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                buffer.data(), static_cast<DWORD>(buffer.size()), &returned, nullptr) ||
                returned < offsetof(STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties)) return;
        const auto& device = *reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buffer.data());
        const auto text = [&](DWORD offset) {
            if (!offset || offset >= returned) return std::string{};
            const auto begin = buffer.begin() + offset;
            const auto end = std::find(begin, buffer.begin() + returned, 0);
            if (end == buffer.begin() + returned) return std::string{};
            std::string value;
            for (auto it = begin; it != end; ++it) value += *it >= 32 && *it <= 126 ? static_cast<char>(*it) : '?';
            return value;
        };
        const auto vendor = text(device.VendorIdOffset);
        model = vendor.empty() ? text(device.ProductIdOffset) : vendor + ' ' + text(device.ProductIdOffset);
        serial = text(device.SerialNumberOffset);
        bus_type = static_cast<int>(device.BusType);
    }

    void query_device_evidence() {
        STORAGE_PROPERTY_QUERY query{StorageDeviceUniqueIdProperty, PropertyStandardQuery, {}};
        Bytes buffer(65536);
        DWORD returned = 0;
        if (DeviceIoControl(handle.get(), IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), buffer.data(),
                static_cast<DWORD>(buffer.size()), &returned, nullptr)) {
            STORAGE_DESCRIPTOR_HEADER header{};
            if (returned >= sizeof(header)) std::memcpy(&header, buffer.data(), sizeof(header));
            if (header.Size >= sizeof(header) && header.Size <= returned) device_id = sha256(std::span(buffer).first(header.Size));
            else device_id_error = ERROR_INVALID_DATA;
        } else {
            device_id_error = GetLastError();
        }
        STORAGE_PREDICT_FAILURE response{};
        if (DeviceIoControl(handle.get(), IOCTL_STORAGE_PREDICT_FAILURE, nullptr, 0, &response,
                sizeof(response), &returned, nullptr)) {
            if (returned >= sizeof(response)) {
                predict_failure = response.PredictFailure;
                for (const auto byte : response.VendorSpecific) vendor_prediction_hex += std::format("{:02x}", byte);
            } else prediction_error = ERROR_INVALID_DATA;
        } else {
            prediction_error = GetLastError();
        }
    }

    Handle handle;
};

std::string volume_evidence(const WinSource& source) {
    if (!source.physical) return "{\"status\":\"not-applicable-image\",\"volumes\":[]}\n";
    wchar_t name[MAX_PATH]{};
    const auto find = FindFirstVolumeW(name, static_cast<DWORD>(std::size(name)));
    if (find == INVALID_HANDLE_VALUE) {
        return std::format("{{\"status\":\"enumeration-failed\",\"error\":{},\"volumes\":[]}}\n", GetLastError());
    }
    struct Close { HANDLE find; ~Close() { FindVolumeClose(find); } } close{find};
    std::string json = "[";
    uint64_t unavailable = 0;
    do {
        std::wstring guid(name);
        if (!guid.empty() && guid.back() == L'\\') guid.pop_back();
        const auto handle = CreateFileW(guid.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (handle == INVALID_HANDLE_VALUE) { ++unavailable; continue; }
        const Handle volume(handle);
        alignas(VOLUME_DISK_EXTENTS) std::array<unsigned char, 65536> buffer{};
        DWORD returned = 0;
        constexpr auto header = offsetof(VOLUME_DISK_EXTENTS, Extents);
        if (!DeviceIoControl(volume.get(), IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
            buffer.data(), static_cast<DWORD>(buffer.size()), &returned, nullptr) || returned < header) { ++unavailable; continue; }
        DWORD count = 0;
        std::memcpy(&count, buffer.data(), sizeof(count));
        if (!count || count > (returned - header) / sizeof(DISK_EXTENT)) { ++unavailable; continue; }
        bool member = false;
        std::string ranges = "[";
        for (DWORD index = 0; index < count; ++index) {
            DISK_EXTENT extent{};
            std::memcpy(&extent, buffer.data() + header + index * sizeof(extent), sizeof(extent));
            if (index) ranges += ',';
            member |= extent.DiskNumber == source.disk_number;
            ranges += std::format("{{\"disk_number\":{},\"offset\":{},\"length\":{}}}", extent.DiskNumber,
                extent.StartingOffset.QuadPart, extent.ExtentLength.QuadPart);
        }
        if (member) {
            if (json.size() > 1) json += ',';
            json += std::format("{{\"volume_guid_path\":{},\"cross_disk_or_multi_extent\":{},\"extents\":{}]}}",
                json_string(utf8(name)), count > 1, ranges);
        }
    } while (FindNextVolumeW(find, name, static_cast<DWORD>(std::size(name))));
    const auto errors = GetLastError();
    const auto status = errors != ERROR_NO_MORE_FILES ? "enumeration-incomplete" : json.size() == 1 ? "no-visible-member" : "observed";
    return std::format("{{\"status\":{},\"unavailable_volume_queries\":{},\"volumes\":{}]}}\n",
        json_string(status), unavailable, json);
}

void check_destination(const fs::path& parent, const WinSource& source) {
    if (!fs::is_directory(parent)) throw std::runtime_error("destination parent directory must exist");
    if (!source.physical) return;
    const Handle directory(CreateFileW(parent.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    std::wstring path(32768, L'\0');
    const auto size = GetFinalPathNameByHandleW(directory.get(), path.data(), static_cast<DWORD>(path.size()), VOLUME_NAME_GUID);
    if (!size) throw win_error("resolve destination volume");
    if (size >= path.size() || !path.starts_with(LR"(\\?\Volume{)")) throw std::runtime_error("cannot identify destination volume");
    const auto end = path.find(L'}');
    if (end == std::wstring::npos) throw std::runtime_error("invalid destination volume GUID");
    path.resize(end + 1);
    const Handle volume(CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, 0, nullptr));
    alignas(VOLUME_DISK_EXTENTS) std::array<unsigned char, 65536> buffer{};
    DWORD returned{};
    if (!DeviceIoControl(volume.get(), IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
            buffer.data(), static_cast<DWORD>(buffer.size()), &returned, nullptr)) throw win_error("query destination disk extents");
    const auto& extents = *reinterpret_cast<const VOLUME_DISK_EXTENTS*>(buffer.data());
    constexpr auto header = offsetof(VOLUME_DISK_EXTENTS, Extents);
    if (returned < header || extents.NumberOfDiskExtents == 0 ||
        extents.NumberOfDiskExtents > (returned - header) / sizeof(DISK_EXTENT)) {
        throw std::runtime_error("incomplete destination disk extents");
    }
    for (DWORD i = 0; i < extents.NumberOfDiskExtents; ++i) {
        DISK_EXTENT extent{};
        std::memcpy(&extent, buffer.data() + header + i * sizeof(DISK_EXTENT), sizeof(extent));
        if (extent.DiskNumber == source.disk_number) throw std::runtime_error("destination is on the source physical disk");
    }
}

void write_bytes(const fs::path& path, const char* data, size_t length) {
    if (length > MAXDWORD) throw std::runtime_error("output object exceeds write size limit");
    const Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    DWORD written{};
    if (!WriteFile(file.get(), data, static_cast<DWORD>(length), &written, nullptr)) throw win_error("write bundle");
    if (written != length) throw std::runtime_error("short bundle write");
    if (!FlushFileBuffers(file.get())) throw win_error("flush bundle");
}

void write_text(const fs::path& path, const std::string& value) {
    write_bytes(path, value.data(), value.size());
}

std::string disk_json(const WinSource& source, const Layout& layout) {
    const auto optional_string = [](const std::string& value) {
        return value.empty() ? "null" : json_string(value);
    };
    return std::format("{{\"source\":{},\"style\":{},\"id\":{},\"size\":{},\"logical_sector_size\":{},"
        "\"physical_sector_size\":{},\"total_lba\":{},\"disk_number\":{},\"model\":{},\"serial\":{},\"bus_type\":{},"
        "\"device_id_sha256\":{},\"device_id_win32_error\":{}}}\n",
        json_string(source.physical ? "physical-disk" : "raw-image"), json_string(layout.style), optional_string(layout.id),
        source.size, source.sector, source.physical_sector ? std::to_string(source.physical_sector) : "null",
        source.size / source.sector, source.physical ? std::to_string(source.disk_number) : "null", optional_string(source.model),
        optional_string(source.serial), source.bus_type ? std::to_string(*source.bus_type) : "null",
        optional_string(source.device_id), source.device_id_error ? std::to_string(source.device_id_error) : "null");
}

std::string partitions_json(const Layout& layout, uint32_t sector) {
    std::string result = "[";
    for (const auto& partition : layout.partitions) {
        if (result.size() > 1) result += ',';
        result += std::format("\n  {{\"first_lba\":{},\"last_lba\":{},\"offset\":{},\"size\":{},"
            "\"type\":{},\"id\":{},\"name\":{},\"attributes\":{}}}", partition.first, partition.last,
            partition.first * sector, (partition.last - partition.first + 1) * sector,
            json_string(partition.type), json_string(partition.id), json_string(partition.name), partition.attributes);
    }
    return result + "\n]\n";
}

std::string issue_json(const Issue& issue) {
    auto result = std::format("{{\"object\":{},\"message\":{},\"read_error\":{}",
        json_string(issue.object), json_string(issue.message), issue.read_error);
    if (issue.read_error) result += std::format(",\"disk_offset\":{},\"length\":{}", issue.offset, issue.length);
    return result + '}';
}

std::string volume_json(uint64_t start, const NtfsCapture& volume, uint32_t sector) {
    std::string data = std::format("{{\"partition_start_lba\":{},\"status\":{},\"logical_sector_size\":{}",
                                   start, json_string(volume.status), sector);
    if (volume.geometry) {
        const auto& g = *volume.geometry;
        data += std::format(",\"ntfs_sectors\":{},\"cluster_size\":{},\"record_size\":{},\"index_size\":{},"
            "\"mft_lcn\":{},\"mirror_lcn\":{},\"serial\":\"{:016x}\"", g.sectors, g.cluster_size,
            g.record_size, g.index_size, g.mft_lcn, g.mirror_lcn, g.serial);
    }
    if (volume.label) data += std::format(",\"label\":{}", json_string(*volume.label));
    if (volume.volume_info) {
        const auto& info = *volume.volume_info;
        data += std::format(",\"ntfs_version\":\"{}.{}\",\"volume_flags\":{},\"dirty\":{}",
            info.major, info.minor, info.flags, (info.flags & 1) != 0);
    }
    data += ",\"streams\":[";
    bool first = true;
    for (const auto& stream : volume.streams) {
        if (!std::exchange(first, false)) data += ',';
        data += std::format("{{\"name\":{},\"allocated\":{},\"logical\":{},\"initialized\":{},"
            "\"resident\":{},\"complete\":{},\"sparse_bytes\":{},\"declared_physical_bytes\":{}}}",
            json_string(stream.name), stream.allocated, stream.logical, stream.initialized, stream.resident, stream.complete,
            stream.sparse_bytes, stream.declared_physical_bytes ? std::to_string(*stream.declared_physical_bytes) : "null");
    }
    data += "],\"record_checks\":[";
    first = true;
    for (const auto& record : volume.records) {
        if (!std::exchange(first, false)) data += ',';
        data += std::format("{{\"origin\":{},\"slot\":{},\"sequence\":{},\"status\":{}}}",
            json_string(record.origin), record.slot, record.sequence, json_string(record.status));
    }
    data += ']';
    if (!volume.system_objects.empty()) {
        data += ",\"system_objects\":[";
        first = true;
        for (const auto& object : volume.system_objects) {
            if (!std::exchange(first, false)) data += ',';
            data += std::format("{{\"name\":{},\"status\":{},\"file_reference\":{}}}",
                json_string(object.name), json_string(object.status),
                object.reference ? std::format("\"{:016x}\"", *object.reference) : "null");
        }
        data += ']';
    }
    if (!volume.restart_pages.empty()) {
        data += ",\"restart_pages\":[";
        first = true;
        for (const auto& page : volume.restart_pages) {
            if (!std::exchange(first, false)) data += ',';
            data += std::format("{{\"stream_offset\":{},\"length\":{},\"status\":{}}}",
                page.offset, page.length, json_string(page.status));
        }
        data += ']';
    }
    if (volume.directory_coverage) {
        const auto& coverage = *volume.directory_coverage;
        data += std::format(",\"directory_coverage\":{{\"records_scanned\":{},\"found\":{},\"complete\":{}}}",
            coverage.records_scanned, coverage.directories_found, coverage.directories_complete);
    }
    return data + "}\n";
}

bool write_bundle(const fs::path& destination, WinSource& source, const Layout& layout,
                  std::optional<NtfsScope> scope, std::optional<uint64_t> selected_partition,
                  Source* snapshot = nullptr, const std::string& provenance = {}) {
    auto staging = destination;
    staging += L".partial";
    check_destination(destination.parent_path(), source);
    if (fs::exists(fs::symlink_status(destination)) || !fs::create_directory(staging)) {
        throw std::runtime_error("destination or its .partial directory already exists");
    }
    fs::create_directory(staging / "partition-table");
    write_text(staging / "disk.json", disk_json(source, layout));
    write_text(staging / "partitions.json", partitions_json(layout, source.sector));
    write_text(staging / "volume-extents.json", volume_evidence(source));
    std::string extents;
    std::string errors;
    std::string issues = "[";
    const auto save_block = [&](const NtfsBlock& block) {
        if (snapshot && block.path.find("/entries/") != std::string::npos) return;
        if (block.sparse_length != 0) {
            extents += std::format("{{\"path\":null,\"disk_offset\":null,\"length\":{},\"sha256\":null,"
                "\"state\":\"sparse-zero\",\"stream\":{},\"stream_offset\":{},\"vcn\":{},\"lcn\":null,"
                "\"partition_start_lba\":{}}}\n", block.sparse_length, json_string(block.stream), block.stream_offset,
                block.vcn.value(), block.partition_start_lba.value());
            return;
        }
        const auto path = staging / block.path;
        fs::create_directories(path.parent_path());
        const auto hash = sha256(block.bytes);
        write_bytes(path, reinterpret_cast<const char*>(block.bytes.data()), block.bytes.size());
        Bytes readback(block.bytes.size());
        std::ifstream file(path, std::ios::binary);
        if (!file.read(reinterpret_cast<char*>(readback.data()), static_cast<std::streamsize>(readback.size())) ||
            file.peek() != EOF || file.bad() || sha256(readback) != hash) {
            throw std::runtime_error("output read-back verification failed: " + block.path);
        }
        extents += std::format("{{\"path\":{},\"disk_offset\":{},\"length\":{},\"sha256\":{},\"state\":{}",
            json_string(block.path), block.disk_offset ? std::to_string(*block.disk_offset) : "null",
            block.bytes.size(), json_string(hash), json_string(block.disk_offset ? "read" : "derived"));
        if (!block.stream.empty()) extents += std::format(",\"stream\":{},\"stream_offset\":{}",
            json_string(block.stream), block.stream_offset);
        if (block.volume_offset) extents += std::format(",\"volume_offset\":{}", *block.volume_offset);
        if (snapshot && block.volume_offset) extents += std::format(",\"snapshot_offset\":{}", *block.volume_offset);
        if (block.partition_start_lba) extents += std::format(",\"partition_start_lba\":{}", *block.partition_start_lba);
        if (block.vcn && block.lcn) extents += std::format(",\"vcn\":{},\"lcn\":{}", *block.vcn, *block.lcn);
        extents += "}\n";
    };
    for (const auto& block : layout.blocks) {
        save_block({"partition-table/" + block.name + ".bin", block.data, block.offset, {}});
    }
    const auto add_issue = [&](const Issue& issue) {
        auto entry = issue_json(issue);
        if (issue.read_error) errors += entry + '\n';
        if (issues.size() > 1) issues += ',';
        issues += entry;
    };
    for (const auto& issue : layout.issues) add_issue(issue);
    bool complete = layout.complete;
    std::string volumes = "[";
    std::vector<std::string> controls{"disk.json", "partitions.json", "verify.json", "extents.jsonl", "read-errors.jsonl",
        "device-health.json", "volume-extents.json"};
    if (snapshot) {
        write_text(staging / "snapshot.json", provenance);
        controls.push_back("snapshot.json");
    }
    size_t ntfs_count = 0;
    if (scope && layout.complete) {
        for (const auto& partition : layout.partitions) {
            if (selected_partition && partition.first != *selected_partition) continue;
            auto volume = capture_ntfs(snapshot ? *snapshot : static_cast<Source&>(source), partition, save_block, *scope);
            if (volume.status == "ntfs") ++ntfs_count;
            if (selected_partition && volume.status == "unrecognized") {
                volume.issues.push_back({"ntfs", "selected partition does not have a recognizable NTFS boot sector"});
            }
            if (!volume.issues.empty()) complete = false;
            for (const auto& issue : volume.issues) {
                add_issue(issue);
                std::cerr << issue.object << ": " << issue.message << '\n';
            }
            const auto dir = staging / "volumes" / std::format("lba-{}", partition.first);
            fs::create_directories(dir);
            write_text(dir / "volume.json", volume_json(partition.first, volume, source.sector));
            if (volumes.size() > 1) volumes += ',';
            const auto metadata_path = std::format("volumes/lba-{}/volume.json", partition.first);
            volumes += json_string(metadata_path);
            controls.push_back(metadata_path);
        }
    }
    if (scope && ntfs_count == 0) {
        complete = false;
        const auto message = layout.complete ? "no recognizable NTFS partitions in the requested scope" :
                                               "volume acquisition skipped because partition layout has errors";
        add_issue({"ntfs", message});
        std::cerr << "ntfs: " << message << '\n';
    }
    volumes += ']';
    issues += ']';
    write_text(staging / "extents.jsonl", extents);
    write_text(staging / "read-errors.jsonl", errors);
    write_text(staging / "verify.json", std::format("{{\"block_readback\":\"passed\",\"layout_complete\":{},"
        "\"requested_scope_complete\":{},\"issues\":{}}}\n", layout.complete, complete, issues));
    SYSTEMTIME time{};
    GetSystemTime(&time);
    const auto utc = std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", time.wYear, time.wMonth,
        time.wDay, time.wHour, time.wMinute, time.wSecond);
    write_text(staging / "device-health.json", std::format("{{\"utc\":{},\"status\":{},\"predict_failure\":{},"
        "\"win32_error\":{},\"vendor_prediction_hex\":{},\"read_retry_branches\":{},\"failed_read_ranges\":{}}}\n",
        json_string(utc), json_string(!source.physical ? "not-applicable-image" : source.predict_failure ? "observed" : "unavailable"),
        source.predict_failure ? std::to_string(*source.predict_failure) : "null",
        source.prediction_error ? std::to_string(source.prediction_error) : "null",
        source.vendor_prediction_hex.empty() ? "null" : json_string(source.vendor_prediction_hex), source.retry_reads, source.failed_reads));
    const char* scope_name = "partition-table";
    if (scope == NtfsScope::boot_mft) scope_name = "ntfs-boot-mft";
    if (scope == NtfsScope::system_core) scope_name = "ntfs-system-core";
    if (scope == NtfsScope::system) scope_name = "ntfs-system";
    if (scope == NtfsScope::system_extended) scope_name = "ntfs-system-extended";
    if (scope == NtfsScope::directories) scope_name = "ntfs-directories";
    std::string control_hashes = "{";
    for (const auto& name : controls) {
        if (control_hashes.size() > 1) control_hashes += ',';
        control_hashes += json_string(name) + ':' + json_string(sha256_file(staging / name));
    }
    control_hashes += '}';
    write_text(staging / "manifest.json", std::format("{{\"format_version\":1,\"tool_version\":\"0.11.0\",{}\"scope\":{},"
        "\"utc\":{},\"disk\":\"disk.json\",\"verification\":\"verify.json\",\"extents\":\"extents.jsonl\","
        "\"layout_complete\":{},\"requested_scope_complete\":{},\"volumes\":{},\"control_sha256\":{},\"ntfs_baseline\":false}}\n",
        snapshot ? "\"volume_source\":\"vss\",\"derived_entries\":false," : "",
        json_string(scope_name), json_string(utc), layout.complete, complete, volumes, control_hashes));
    if (snapshot) {
        const auto after = read_layout(source);
        const auto start = *selected_partition * source.sector;
        if (!after.complete || after.blocks.size() != layout.blocks.size() ||
            !std::equal(layout.blocks.begin(), layout.blocks.end(), after.blocks.begin(),
                [](const auto& a, const auto& b) { return a.offset == b.offset && a.data == b.data; }) ||
            source.read(start, source.sector) != snapshot->read(start, source.sector))
            throw std::runtime_error("source layout or volume changed during snapshot capture");
    } else source.require_offline();
    if (!MoveFileExW(staging.c_str(), destination.c_str(), MOVEFILE_WRITE_THROUGH)) throw win_error("publish backup bundle");
    return complete;
}

void scan_devices() {
    std::wstring names(65536, L'\0');
    while (!QueryDosDeviceW(nullptr, names.data(), static_cast<DWORD>(names.size()))) {
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) throw win_error("enumerate device names");
        names.resize(names.size() * 2);
    }
    for (auto name = names.c_str(); *name; name += std::wcslen(name) + 1) {
        const std::wstring path = std::wstring(LR"(\\.\)") + name;
        if (is_physical(path)) std::cout << utf8(path) << '\n';
    }
}

bool backup_files(const fs::path& output, WinSource& source, const Layout& layout, std::optional<uint64_t> partition) {
    check_destination(output.parent_path(), source);
    auto stage = output;
    stage += L".partial";
    if (fs::exists(fs::symlink_status(output)) || !fs::create_directory(stage))
        throw std::runtime_error("file version or staging directory already exists");
    const auto metadata = stage / "metadata";
    if (!write_bundle(metadata, source, layout, NtfsScope::directories, partition)) {
        std::cerr << "metadata incomplete, retained in .partial directory\n";
        return false;
    }
    VerifiedBundle package(metadata);
    const bool complete = extract_ntfs(package, source, stage / "files", {}, partition);
    write_text(stage / "version.json", std::format(
        "{{\"format\":\"ntfs-files-1\",\"complete\":{},\"metadata_sha256\":{},\"report_sha256\":{}}}\n",
        complete, json_string(sha256_file(metadata / "manifest.json")),
        json_string(sha256_file(stage / "files" / "extraction.jsonl"))));
    const auto verified = verify_file_version(stage);
    source.require_offline();
    if (!MoveFileExW(stage.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH)) throw win_error("publish file version");
    return verified;
}

void usage() {
    std::cout << "ntfs-backup scan [--source <device|image> [--sector-size 512|4096]]\n"
                 "ntfs-backup backup-layout --source <device|image> --dest <new-directory>\n"
                 "                         [--sector-size 512|4096] [--disk-id <id>]\n"
                 "ntfs-backup backup --source <device|image> --dest <new-directory>\n"
                 "                   [--sector-size 512|4096] [--disk-id <id>] [--partition-start <LBA>]\n"
                 "                   [--scope boot-mft|system-core|system|system-extended|directories]\n"
                 "ntfs-backup index --bundle <backup-directory> --output <new-sqlite-file>\n"
                 "ntfs-backup verify --bundle <backup-directory>\n"
                 "ntfs-backup recover --bundle <directories-backup> --data-source <device|image> --output <new-directory> [--path /file]\n"
                 "ntfs-backup baseline --bundle <metadata-directory> --output <new-audit-directory>\n"
                 "ntfs-backup extract --bundle <backup-directory> --data-source <device|image> --output <new-directory>\n"
                 "                    [--path /directory/file] [--partition-start <LBA>]\n"
                 "ntfs-backup restore-reparse --metadata <reparse.bin> --root <restore-root> --output <new-link>\n"
                 "ntfs-backup efs-export --file <encrypted-file> --output <new-directory>\n"
                 "ntfs-backup efs-import --bundle <encrypted-backup> --output <new-file>\n"
                 "ntfs-backup image --source <device|image> --output <new-directory> [--sector-size 512|4096]\n"
                 "                  [--allocated-from <metadata-backup>] [--resume] [--disk-id <id>]\n"
                 "ntfs-backup verify-image --bundle <image-archive>\n"
                 "ntfs-backup check-target --source <device> --dest <existing-directory>\n"
                 "ntfs-backup restore-image --bundle <image-archive> --output <new-raw-file>\n"
                 "ntfs-backup vss-probe --snapshot <{GUID}> [--output <volume-image>]\n"
                 "ntfs-backup backup-files --source <device|image> --dest <new-version> [--partition-start <lba>]\n"
                 "ntfs-backup verify-files --bundle <version>\n"
                 "ntfs-backup restore-files --bundle <version> --output <new-directory>\n"
                 "Online tree versions, VSS images and protected material: tools/online.ps1 and tools/vault.ps1\n"
                 "RAW images require --sector-size. Physical backups require an offline disk and --disk-id.\n"
                 "Exit codes: 0 requested scope complete, 1 command/error, 2 incomplete scope.\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 1 || std::wstring_view(argv[1]) == L"--help") {
            usage();
            return 0;
        }
        const std::wstring_view command = argv[1];
        if (command == L"check-target") {
            if (argc != 6 || std::wstring_view(argv[2]) != L"--source" || !is_physical(argv[3]) ||
                std::wstring_view(argv[4]) != L"--dest" || !*argv[5]) throw std::runtime_error("expected device and destination directory");
            WinSource source(argv[3], std::nullopt);
            check_destination(fs::absolute(argv[5]), source);
            std::cout << "{\"separate_device\":true}\n";
            return 0;
        }
        if (command == L"restore-image") {
            if (argc != 6 || std::wstring_view(argv[2]) != L"--bundle" || !*argv[3] ||
                std::wstring_view(argv[4]) != L"--output" || !*argv[5]) throw std::runtime_error("restore-image requires --bundle and --output");
            restore_disk_image(fs::absolute(argv[3]), fs::absolute(argv[5]).lexically_normal());
            return 0;
        }
        if (command == L"restore-files") {
            if (argc != 6 || std::wstring_view(argv[2]) != L"--bundle" || !*argv[3] ||
                std::wstring_view(argv[4]) != L"--output" || !*argv[5])
                throw std::runtime_error("restore-files requires --bundle and --output");
            const auto ok = restore_file_version(fs::canonical(argv[3]), fs::absolute(argv[5]).lexically_normal());
            return ok ? 0 : 2;
        }
        if (command == L"verify-files") {
            if (argc != 4 || std::wstring_view(argv[2]) != L"--bundle" || !*argv[3]) throw std::runtime_error("verify-files requires --bundle");
            const auto complete = verify_file_version(fs::absolute(argv[3]).lexically_normal());
            std::cout << std::format("{{\"integrity\":true,\"coverage_complete\":{}}}\n", complete);
            return complete ? 0 : 2;
        }
        if (command == L"vss-probe") {
            if (argc < 4 || std::wstring_view(argv[2]) != L"--snapshot") throw std::runtime_error("vss-probe requires --snapshot");
            const wchar_t *device = nullptr, *output = nullptr;
            for (int i = 4; i < argc; i += 2) {
                if (i + 1 >= argc || !*argv[i+1]) throw std::runtime_error("missing snapshot argument");
                if (!device && std::wstring_view(argv[i]) == L"--device") device = argv[i+1];
                else if (!output && std::wstring_view(argv[i]) == L"--output") output = argv[i+1];
                else throw std::runtime_error("invalid snapshot argument");
            }
            return probe_snapshot(argv[3], device, output);
        }
        if (command == L"verify-image") {
            if (argc != 4 || std::wstring_view(argv[2]) != L"--bundle" || !*argv[3]) throw std::runtime_error("verify-image requires --bundle");
            const auto verified = verify_disk_image(fs::absolute(argv[3]));
            std::cout << std::format("{{\"integrity\":true,\"chunks\":{}}}\n", verified);
            return 0;
        }
        if (command == L"image") {
            std::map<std::wstring, std::wstring> options;
            bool resume = false;
            for (int i = 2; i < argc;) {
                const std::wstring key = argv[i++];
                if (key == L"--resume" && !resume) { resume = true; continue; }
                if (i >= argc || !*argv[i] || (key != L"--source" && key != L"--output" && key != L"--sector-size" &&
                    key != L"--allocated-from" && key != L"--disk-id") || !options.emplace(key, argv[i++]).second) throw std::runtime_error("invalid image option");
            }
            if (!options.contains(L"--source") || !options.contains(L"--output")) throw std::runtime_error("image requires --source and --output");
            std::optional<VerifiedBundle> allocation;
            if (options.contains(L"--allocated-from")) allocation.emplace(fs::absolute(options.at(L"--allocated-from")));
            std::optional<uint32_t> sector;
            if (options.contains(L"--sector-size")) {
                const auto& value = options.at(L"--sector-size");
                if (value != L"512" && value != L"4096") throw std::runtime_error("--sector-size must be 512 or 4096");
                sector = value == L"512" ? 512 : 4096;
            } else if (allocation && !is_physical(options.at(L"--source"))) sector = allocation->sector;
            WinSource source(options.at(L"--source"), sector);
            source.require_offline();
            if (resume && source.physical) throw std::runtime_error("resuming requires a stable RAW source file");
            if (source.physical || options.contains(L"--disk-id")) {
                const auto id = read_layout(source).id;
                if (id.empty() || !options.contains(L"--disk-id") || utf8(options.at(L"--disk-id")) != id)
                    throw std::runtime_error("--disk-id must match the partition table ID reported by scan");
            }
            const auto output = fs::absolute(options.at(L"--output")).lexically_normal();
            if (output.filename().empty()) throw std::runtime_error("image output must name a directory");
            check_destination(output.parent_path(), source);
            create_disk_image(source, output, source.image_identity(), resume, allocation ? &*allocation : nullptr);
            return 0;
        }
        if (command == L"restore-reparse" || command == L"efs-export" || command == L"efs-import") {
            std::map<std::wstring, fs::path> paths;
            const bool link = command == L"restore-reparse";
            const std::wstring input = link ? L"--metadata" : command == L"efs-export" ? L"--file" : L"--bundle";
            for (int i = 2; i < argc; i += 2) {
                const std::wstring key = argv[i];
                if (i + 1 >= argc || !*argv[i + 1] || (key != input && key != L"--output" && !(link && key == L"--root")) ||
                    !paths.emplace(key, fs::absolute(argv[i + 1]).lexically_normal()).second) {
                    throw std::runtime_error("invalid or duplicate native recovery option");
                }
            }
            if (!paths.contains(input) || !paths.contains(L"--output") || (link && !paths.contains(L"--root"))) {
                throw std::runtime_error("missing native recovery option; see --help");
            }
            if (link) restore_relative_reparse(paths.at(input), paths.at(L"--root"), paths.at(L"--output"));
            else if (command == L"efs-export") export_efs(paths.at(input), paths.at(L"--output"));
            else import_efs(paths.at(input), paths.at(L"--output"));
            return 0;
        }
        if (command == L"baseline") {
            if (argc != 6 || std::wstring_view(argv[2]) != L"--bundle" || !*argv[3] ||
                std::wstring_view(argv[4]) != L"--output" || !*argv[5])
                throw std::runtime_error("baseline requires --bundle and --output");
            const auto root = fs::canonical(argv[3]);
            const auto output = fs::absolute(argv[5]).lexically_normal();
            if (output.filename().empty() || fs::exists(fs::symlink_status(output))) throw std::runtime_error("expected a new audit directory");
            for (auto dir = fs::canonical(output.parent_path()); ; dir = dir.parent_path()) {
                if (same_directory(root, dir)) throw std::runtime_error("audit must be outside the bundle");
                if (dir == dir.root_path()) break;
            }
            const auto hash = sha256_file(root / "manifest.json");
            const VerifiedBundle bundle(root);
            if (!bundle.intact || !bundle.complete || bundle.volumes.empty() || !bundle.baseline_issues.empty()) {
                for (const auto& why : bundle.issues) std::cerr << why << '\n';
                for (const auto& why : bundle.baseline_issues) std::cerr << why << '\n';
                std::cout << "{\"ntfs_baseline\":false}\n";
                return 2;
            }
            auto stage = output;
            stage += L".partial";
            if (!fs::create_directory(stage)) throw std::runtime_error("audit staging directory exists");
            const auto index = stage / "files.sqlite";
            if (!generate_ntfs_index(root, index, true) || sha256_file(root / "manifest.json") != hash) {
                std::cerr << "index audit failed or manifest changed\n";
                std::cout << "{\"ntfs_baseline\":false}\n";
                return 2;
            }
            std::string volumes = "[";
            for (const auto& v : bundle.volumes) {
                if (volumes.size() > 1) volumes += ',';
                volumes += std::format("{{\"first_lba\":{},\"serial\":\"{:016x}\"}}", v.partition.first, v.geometry.serial);
            }
            const auto report = std::format("{{\"ntfs_baseline\":true,\"scope\":\"listed-ntfs-volumes\","
                "\"volumes\":{}],\"manifest_sha256\":{},\"index_sha256\":{}}}\n",
                volumes, json_string(hash), json_string(sha256_file(index)));
            write_text(stage / "baseline.json", report);
            if (!MoveFileExW(stage.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH)) throw win_error("publish audit");
            std::cout << report;
            return 0;
        }
        if (command == L"verify") {
            if (argc != 4 || std::wstring_view(argv[2]) != L"--bundle" || !*argv[3]) {
                throw std::runtime_error("verify requires --bundle");
            }
            const VerifiedBundle bundle(fs::absolute(argv[3]));
            std::cout << std::format("{{\"integrity\":{},\"coverage_complete\":{},\"extent_count\":{},\"issues\":[",
                bundle.intact, bundle.intact && bundle.complete, bundle.extents.size());
            bool first = true;
            for (const auto& issue : bundle.issues) {
                if (!std::exchange(first, false)) std::cout << ',';
                std::cout << json_string(issue);
            }
            std::cout << "]}\n";
            return bundle.intact && bundle.complete ? 0 : 2;
        }
        if (command == L"extract" || command == L"recover") {
            std::map<std::wstring, std::wstring> options;
            for (int i = 2; i < argc; i += 2) {
                const std::wstring name = argv[i];
                if (i + 1 >= argc || !*argv[i + 1] || (name != L"--bundle" && name != L"--data-source" &&
                    name != L"--output" && name != L"--path" && name != L"--partition-start") ||
                    !options.emplace(name, argv[i + 1]).second) throw std::runtime_error("invalid or duplicate extraction option");
            }
            if (!options.contains(L"--bundle") || !options.contains(L"--data-source") || !options.contains(L"--output")) {
                throw std::runtime_error("extract requires --bundle, --data-source and --output");
            }
            const VerifiedBundle bundle(fs::absolute(options.at(L"--bundle")));
            if (!bundle.intact) {
                for (const auto& issue : bundle.issues) std::cerr << issue << '\n';
                return 2;
            }
            auto source_path = options.at(L"--data-source");
            WinSource source(source_path, is_physical(source_path) ? std::nullopt : std::optional{bundle.sector});
            source.require_offline();
            auto output = fs::absolute(options.at(L"--output")).lexically_normal();
            if (output.filename().empty() || output == output.root_path()) throw std::runtime_error("output must name a new directory");
            check_destination(output.parent_path(), source);
            const auto bundle_root = fs::weakly_canonical(bundle.root);
            for (auto parent = fs::weakly_canonical(output.parent_path()); parent.has_relative_path(); parent = parent.parent_path()) {
                if (fs::equivalent(parent, bundle_root)) throw std::runtime_error("extraction output must be outside the backup bundle");
            }
            std::optional<uint64_t> partition;
            if (options.contains(L"--partition-start")) {
                const auto& value = options.at(L"--partition-start");
                if (!std::ranges::all_of(value, [](auto c) { return c >= L'0' && c <= L'9'; })) {
                    throw std::runtime_error("--partition-start requires a decimal LBA");
                }
                partition = std::stoull(value);
            }
            const auto selected = options.contains(L"--path") ? options.at(L"--path") : L"";
            if (command == L"recover") std::cerr << "Read-only recovery: check extraction.jsonl. Candidates are not proof of original contents.\n";
            return extract_ntfs(bundle, source, output, selected, partition, command == L"recover") ? 0 : 2;
        }
        if (command == L"index") {
            fs::path bundle;
            fs::path output;
            for (int i = 2; i < argc; i += 2) {
                if (i + 1 >= argc) throw std::runtime_error("index requires --bundle and --output");
                const std::wstring_view option = argv[i];
                if (option == L"--bundle" && bundle.empty()) bundle = argv[i + 1];
                else if (option == L"--output" && output.empty()) output = argv[i + 1];
                else throw std::runtime_error("unknown or duplicate index option");
            }
            if (bundle.empty() || output.empty() || output.filename().empty()) {
                throw std::runtime_error("index requires --bundle and --output");
            }
            return generate_ntfs_index(fs::absolute(bundle), fs::absolute(output)) ? 0 : 2;
        }
        const bool online = command == L"capture-vss";
        const bool files = command == L"backup-files";
        const bool metadata = files || command == L"backup";
        const bool backup = online || metadata || command == L"backup-layout";
        if (!backup && command != L"scan") throw std::runtime_error("unknown command");
        if (!backup && argc == 2) {
            scan_devices();
            return 0;
        }
        std::map<std::wstring, std::wstring> options;
        for (int i = 2; i < argc; i += 2) {
            const std::wstring name = argv[i];
            if (i + 1 >= argc || (name != L"--source" && name != L"--sector-size" &&
                    !(online && (name == L"--device" || name == L"--snapshot" || name == L"--volume" ||
                        name == L"--provider" || name == L"--created" || name == L"--partition-start")) &&
                    !(backup && (name == L"--dest" || name == L"--disk-id")) &&
                    !(metadata && (name == L"--partition-start" || (!files && name == L"--scope")))) ||
                    !options.emplace(name, argv[i + 1]).second) throw std::runtime_error("invalid or duplicate option");
        }
        if (!options.contains(L"--source") || (backup && !options.contains(L"--dest"))) {
            throw std::runtime_error("missing --source or --dest");
        }
        std::optional<NtfsScope> scope;
        if (metadata) {
            scope = NtfsScope::boot_mft;
            if (options.contains(L"--scope")) {
                const auto& option = options.at(L"--scope");
                if (option == L"system-core") scope = NtfsScope::system_core;
                else if (option == L"system") scope = NtfsScope::system;
                else if (option == L"system-extended") scope = NtfsScope::system_extended;
                else if (option == L"directories") scope = NtfsScope::directories;
                else if (option != L"boot-mft") throw std::runtime_error("unknown --scope; see --help for valid scopes");
            }
        }
        std::optional<uint32_t> sector;
        if (options.contains(L"--sector-size")) {
            const auto& value = options.at(L"--sector-size");
            if (value != L"512" && value != L"4096") throw std::runtime_error("--sector-size must be 512 or 4096");
            sector = value == L"512" ? 512 : 4096;
        }
        WinSource source(options.at(L"--source"), sector);
        if (online && !source.physical) throw std::runtime_error("snapshot metadata requires the original physical disk");
        if (backup && !online) source.require_offline();
        const auto layout = read_layout(source);
        bool complete = layout.complete;
        if (backup) {
            if ((source.physical || options.contains(L"--disk-id")) &&
                (!options.contains(L"--disk-id") || layout.id.empty() || utf8(options.at(L"--disk-id")) != layout.id)) {
                throw std::runtime_error("--disk-id must match the partition table ID reported by scan");
            }
            if (!online) source.require_offline();
            const auto destination = fs::absolute(options.at(L"--dest")).lexically_normal();
            if (destination.filename().empty() || destination == destination.root_path()) {
                throw std::runtime_error("destination must name a new directory");
            }
            std::optional<uint64_t> partition;
            if (options.contains(L"--partition-start")) {
                const auto& value = options.at(L"--partition-start");
                if (value.empty() || !std::ranges::all_of(value, [](auto c) { return c >= L'0' && c <= L'9'; })) {
                    throw std::runtime_error("--partition-start requires a decimal LBA");
                }
                partition = std::stoull(value);
                if (layout.complete && std::ranges::none_of(layout.partitions, [&](const auto& item) { return item.first == *partition; })) {
                    throw std::runtime_error("--partition-start does not identify a partition");
                }
            }
            if (online) {
                for (auto key : {L"--device", L"--snapshot", L"--volume", L"--provider", L"--created"})
                    if (!options.contains(key) || options.at(key).empty()) throw std::runtime_error("missing snapshot provenance");
                if (!layout.complete || !partition) throw std::runtime_error("snapshot requires a complete layout and partition");
                const auto part = std::ranges::find(layout.partitions, *partition, &Partition::first);
                if (part == layout.partitions.end()) throw std::runtime_error("unknown snapshot partition");
                auto view = snapshot_view(options.at(L"--device"), *part, source);
                const auto field = [&](auto key) { return json_string(utf8(options.at(key))); };
                const auto provenance = std::format("{{\"snapshot_id\":{},\"device\":{},\"volume\":{},\"provider\":{},"
                    "\"created_utc\":{},\"first_lba\":{},\"layout_source\":\"live-before-and-after\"}}\n",
                    field(L"--snapshot"), field(L"--device"), field(L"--volume"), field(L"--provider"), field(L"--created"), *partition);
                complete = write_bundle(destination, source, layout, NtfsScope::directories, partition, view.get(), provenance);
            } else complete = files ? backup_files(destination, source, layout, partition)
                             : write_bundle(destination, source, layout, scope, partition);
        } else {
            std::cout << "{\"disk\":" << disk_json(source, layout) << ",\"partitions\":"
                      << partitions_json(layout, source.sector) << "}\n";
        }
        for (const auto& issue : layout.issues) std::cerr << issue.object << ": " << issue.message << '\n';
        return complete ? 0 : 2;
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}
