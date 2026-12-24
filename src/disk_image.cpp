#include "disk_image.hpp"
#include "output_guard.hpp"

#include <windows.h>
#include <winioctl.h>

#include <algorithm>
#include <fstream>
#include <format>
#include <sstream>
#include <stdexcept>

#ifdef NTFS_FAULT_TEST
BOOL test_write(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
#define WriteFile test_write
#endif

namespace {
namespace fs = std::filesystem;
constexpr uint64_t block_size = 4 * 1024 * 1024;

class ImageFile {
public:
    ImageFile(const fs::path& path, bool create, bool readonly = false) : handle(CreateFileW(path.c_str(),
        readonly ? GENERIC_READ : GENERIC_READ | GENERIC_WRITE, readonly ? FILE_SHARE_READ : 0, nullptr,
        create ? CREATE_NEW : OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr)) {
        if (handle == INVALID_HANDLE_VALUE) throw std::runtime_error("cannot open image data or checkpoint file");
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(handle, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            (!readonly && info.nNumberOfLinks != 1)) {
            CloseHandle(handle);
            throw std::runtime_error("unsafe image data or checkpoint file");
        }
    }
    ~ImageFile() { CloseHandle(handle); }
    ImageFile(const ImageFile&) = delete;
    ImageFile& operator=(const ImageFile&) = delete;

    void seek(uint64_t position) {
        LARGE_INTEGER at{};
        at.QuadPart = static_cast<int64_t>(position);
        if (!SetFilePointerEx(handle, at, nullptr, FILE_BEGIN)) throw std::runtime_error("cannot seek image");
    }
    Bytes read(uint64_t offset, size_t length) {
        seek(offset);
        Bytes data(length);
        DWORD count = 0;
        if (!ReadFile(handle, data.data(), static_cast<DWORD>(length), &count, nullptr) || count != length) {
            throw std::runtime_error("short image read");
        }
        return data;
    }
    void write(uint64_t offset, std::span<const unsigned char> bytes) {
        seek(offset);
        DWORD count = 0;
        if (!WriteFile(handle, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size()) {
            throw std::runtime_error("short image write or insufficient destination space");
        }
    }
    void resize(uint64_t position) {
        seek(position);
        if (!SetEndOfFile(handle)) throw std::runtime_error("cannot set image length");
    }
    void flush() {
        if (!FlushFileBuffers(handle)) throw std::runtime_error("cannot flush image or checkpoint file");
    }
    void sparse() {
        DWORD count = 0;
        if (!DeviceIoControl(handle, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &count, nullptr)) {
            throw std::runtime_error("allocated image requires a destination that supports sparse files");
        }
    }
private:
    HANDLE handle;
};

void regular(const fs::path& file) {
    const auto flags = GetFileAttributesW(file.c_str());
    if (flags == INVALID_FILE_ATTRIBUTES || flags & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) {
        throw std::runtime_error("missing or unsafe image archive file");
    }
}

void directory(const fs::path& path) {
    const auto flags = GetFileAttributesW(path.c_str());
    if (flags == INVALID_FILE_ATTRIBUTES || !(flags & FILE_ATTRIBUTE_DIRECTORY) || flags & FILE_ATTRIBUTE_REPARSE_POINT) {
        throw std::runtime_error("invalid image archive directory");
    }
}

std::span<const unsigned char> bytes(std::string_view value) {
    return {reinterpret_cast<const unsigned char*>(value.data()), value.size()};
}

bool zero(std::span<const unsigned char> value) { return std::ranges::all_of(value, [](auto byte) { return byte == 0; }); }

struct Header {
    uint64_t size;
    uint32_t sector;
    bool sparse;
    std::string identity;
    std::string allocation_hash;

    std::string encode() const {
        return std::format("NTFS-BACKUP-IMAGE-1\n{} {} {}\n{}\n{}\n", size, sector, sparse ? "allocated" : "full",
            identity, allocation_hash);
    }
};

Header image_header(const fs::path& path) {
    regular(path);
    if (fs::file_size(path) > 4096) throw std::runtime_error("oversized image header");
    std::ifstream stream(path, std::ios::binary);
    std::string first, geometry, mode, identity, allocation, extra;
    Header header{};
    if (!std::getline(stream, first) || first != "NTFS-BACKUP-IMAGE-1" || !std::getline(stream, geometry) ||
        !std::getline(stream, identity) || !std::getline(stream, allocation) || std::getline(stream, extra)) {
        throw std::runtime_error("malformed image archive header");
    }
    std::istringstream fields(geometry);
    if (!(fields >> header.size >> header.sector >> mode) || fields >> extra || (mode != "full" && mode != "allocated") ||
        (header.sector != 512 && header.sector != 4096) || !header.size || header.size > INT64_MAX || header.size % header.sector) {
        throw std::runtime_error("invalid archive disk geometry");
    }
    header.sparse = mode == "allocated";
    header.identity = std::move(identity);
    header.allocation_hash = std::move(allocation);
    return header;
}

class Allocation {
public:
    Allocation(const VerifiedBundle& package, Source& source) : bundle(package) {
        if (!bundle.intact || !bundle.complete || bundle.volumes.empty() || source.size != bundle.size || source.sector != bundle.sector) {
            throw std::runtime_error("allocated mode requires a verified NTFS metadata backup of the source");
        }
        const auto current = read_layout(source);
        if (!current.complete || current.blocks.size() != bundle.layout.blocks.size()) throw std::runtime_error("image source layout differs from metadata backup");
        for (size_t i = 0; i < current.blocks.size(); ++i) {
            if (current.blocks[i].offset != bundle.layout.blocks[i].offset || current.blocks[i].data != bundle.layout.blocks[i].data) {
                throw std::runtime_error("image source partition bytes differ from metadata backup");
            }
        }
        for (const auto& volume : bundle.volumes) {
            if (bundle.stream(volume.partition.first, "$Bitmap::$DATA", "ntfs-system/cluster-bitmap", 0, 1).empty())
                throw std::runtime_error("allocated mode requires system-core or higher with a cluster bitmap");
        }
        for (const auto& e : bundle.extents) {
            if (!e.offset || !e.length) continue;
            protected_ranges.emplace_back(*e.offset, *e.offset + e.length);
            // The old bitmap sectors can still match after the file has moved.
            if (e.stream == "$Bitmap::$DATA" || e.stream == "primary-vbr" || e.stream == "backup-vbr" ||
                e.stream == "$MFT::$DATA" || e.stream == "$MFTMirr::$DATA" ||
                e.stream == "$MFT::$ATTRIBUTE_LIST" || e.stream == "$Bitmap::$DATA/$ATTRIBUTE_LIST") {
                if (sha256(aligned_read(source, *e.offset, static_cast<size_t>(e.length))) != e.hash) {
                    throw std::runtime_error("source NTFS allocation evidence changed: " + e.path);
                }
            }
        }
        std::ranges::sort(protected_ranges);
        size_t merged = 0;
        for (const auto& range : protected_ranges) {
            if (merged && range.first <= protected_ranges[merged - 1].second) {
                protected_ranges[merged - 1].second = std::max(range.second, protected_ranges[merged - 1].second);
            } else protected_ranges[merged++] = range;
        }
        protected_ranges.resize(merged);
    }

    bool skip(uint64_t offset, uint64_t length) {
        const auto end = offset + length;
        const auto next = std::ranges::lower_bound(protected_ranges, end, {}, &std::pair<uint64_t, uint64_t>::first);
        if (next != protected_ranges.begin() && std::prev(next)->second > offset) return false;
        for (const auto& v : bundle.volumes) {
            const auto base = v.partition.first * bundle.sector;
            const auto cluster = v.geometry.cluster_size;
            const auto clusters = v.geometry.sectors * bundle.sector / cluster;
            if (offset < base || end > base + clusters * cluster) continue;
            const auto first = (offset - base) / cluster;
            const auto last = (end - base - 1) / cluster;
            for (uint64_t i = first / 8; i <= last / 8; ++i) {
                constexpr size_t window = 65536;
                if (cached_volume != v.partition.first || i < cached_offset || i - cached_offset >= bitmap.size()) {
                    cached_offset = i / window * window;
                    cached_volume = v.partition.first;
                    const auto count = std::min<uint64_t>(window, (clusters + 7) / 8 - cached_offset);
                    bitmap = bundle.stream(v.partition.first, "$Bitmap::$DATA", "ntfs-system/cluster-bitmap",
                        cached_offset, static_cast<size_t>(count));
                }
                if (bitmap.empty() || i - cached_offset >= bitmap.size()) return false;
                const auto first_bit = i == first / 8 ? first % 8 : 0;
                const auto last_bit = i == last / 8 ? last % 8 : 7;
                const auto mask = ((1u << (last_bit + 1)) - 1) & ~((1u << first_bit) - 1);
                if (bitmap[static_cast<size_t>(i - cached_offset)] & mask) return false;
            }
            return true;
        }
        return false;
    }

private:
    const VerifiedBundle& bundle;
    std::vector<std::pair<uint64_t, uint64_t>> protected_ranges;
    uint64_t cached_volume = UINT64_MAX;
    uint64_t cached_offset = 0;
    Bytes bitmap;
};

struct Checkpoint { uint64_t offset = 0; uint64_t journal_size = 0; uint64_t chunks = 0; };

Checkpoint check_image(const fs::path& ledger, const Header& header, ImageFile& image, Source* source, bool complete,
                       Allocation* allocation = nullptr) {
    regular(ledger);
    std::ifstream input(ledger, std::ios::binary);
    Checkpoint checkpoint;
    std::string line;
    while (std::getline(input, line)) {
        if (input.eof() && !complete) break; // Trailing torn record carries no committed range.
        if (input.eof() || line.size() > 128 || checkpoint.offset >= header.size) throw std::runtime_error("invalid image checkpoint line");
        std::istringstream row(line);
        uint64_t offset = 0, length = 0;
        std::string hash, extra;
        if (!(row >> offset >> length >> hash) || row >> extra || offset != checkpoint.offset ||
            length != std::min(block_size, header.size - checkpoint.offset) || (!header.sparse && hash == "-")) {
            throw std::runtime_error("invalid image checkpoint range");
        }
        if (source && hash == "-" && (!allocation || !allocation->skip(offset, length)))
            throw std::runtime_error("checkpoint hole overlaps required source data");
        const auto contents = image.read(offset, static_cast<size_t>(length));
        if (hash == "-" ? !zero(contents) : sha256(contents) != hash) throw std::runtime_error("image checkpoint bytes failed verification");
        if (source && hash != "-" && sha256(source->read(offset, static_cast<size_t>(length))) != hash) {
            throw std::runtime_error("source differs from an existing image checkpoint");
        }
        checkpoint.offset += length;
        checkpoint.journal_size += line.size() + 1;
        ++checkpoint.chunks;
    }
    if (input.bad() || (complete && checkpoint.offset != header.size)) throw std::runtime_error("image checkpoint coverage is incomplete");
    return checkpoint;
}
} // namespace

void create_disk_image(Source& source, const fs::path& output, const std::string& identity, bool resume,
                       const VerifiedBundle* allocation) {
    auto stage = output;
    stage += L".partial";
    if (fs::exists(fs::symlink_status(output))) throw std::runtime_error("image output already exists");
    std::optional<Allocation> ranges;
    if (allocation) ranges.emplace(*allocation, source);
    const Header desired{source.size, source.sector, allocation != nullptr, identity,
        allocation ? sha256_file(allocation->root / "manifest.json") : "-"};
    if (resume) {
        directory(stage);
        if (identity.empty() || image_header(stage / "image.info").encode() != desired.encode()) {
            throw std::runtime_error("source or allocation identity differs from the interrupted image");
        }
    } else {
        if (!fs::create_directory(stage)) throw std::runtime_error("image staging directory already exists");
        ImageFile info(stage / "image.info", true);
        info.write(0, bytes(desired.encode()));
        info.flush();
    }
    {
        ImageFile raw(stage / "disk.img", !resume);
        Checkpoint checkpoint;
        if (resume) checkpoint = check_image(stage / "chunks.txt", desired, raw, &source, false, ranges ? &*ranges : nullptr);
        ImageFile ledger(stage / "chunks.txt", !resume);
        if (ranges) raw.sparse();
        raw.resize(checkpoint.offset);
        ledger.resize(checkpoint.journal_size);
        for (auto offset = checkpoint.offset; offset < source.size;) {
            const auto length = std::min(block_size, source.size - offset);
            std::string hash = "-";
            if (ranges && ranges->skip(offset, length)) raw.resize(offset + length);
            else {
                const auto data = source.read(offset, static_cast<size_t>(length));
                if (data.size() != length) throw std::runtime_error("short read while imaging source");
                raw.write(offset, data);
                hash = sha256(data);
            }
            raw.flush();
            const auto row = std::format("{} {} {}\n", offset, length, hash);
            ledger.write(checkpoint.journal_size, bytes(row));
            ledger.flush();
            checkpoint.journal_size += row.size();
            offset += length;
        }
    }
    const auto seal = sha256(bytes(sha256_file(stage / "image.info") + sha256_file(stage / "chunks.txt")));
    {
        ImageFile digest(stage / "archive.sha256", !fs::exists(stage / "archive.sha256"));
        digest.resize(0);
        digest.write(0, bytes(seal));
        digest.flush();
    }
    verify_disk_image(stage);
    if (!MoveFileExW(stage.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH)) throw std::runtime_error("could not publish image archive");
}

uint64_t verify_disk_image(const fs::path& bundle) {
    directory(bundle);
    const auto header = image_header(bundle / "image.info");
    regular(bundle / "chunks.txt");
    const auto seal = bundle / "archive.sha256";
    regular(seal);
    const auto hash = sha256(bytes(sha256_file(bundle / "image.info") + sha256_file(bundle / "chunks.txt")));
    if (fs::file_size(seal) != 64 || ImageFile(seal, false, true).read(0, 64) != Bytes(hash.begin(), hash.end()))
        throw std::runtime_error("image archive header or checkpoint digest mismatch");
    const auto path = bundle / "disk.img";
    regular(path);
    if (fs::file_size(path) != header.size) throw std::runtime_error("image disk size differs from its archive header");
    ImageFile file(path, false, true);
    return check_image(bundle / "chunks.txt", header, file, nullptr, true).chunks;
}

void restore_disk_image(const fs::path& bundle, const fs::path& output) {
    if (output.filename().empty() || output.filename().native().find(L':') != std::wstring::npos ||
        output.root_name().native().size() != 2 || fs::exists(fs::symlink_status(output)))
        throw std::runtime_error("restore-image requires a new local RAW file");
    directory(bundle);
    const auto archive_root = fs::canonical(bundle);
    for (auto dir = fs::canonical(output.parent_path()); ; dir = dir.parent_path()) {
        if (same_directory(archive_root, dir)) throw std::runtime_error("restore outside the image archive");
        if (dir == dir.root_path()) break;
    }
    // Pin the source and the ledger across preflight, transfer and readback.
    ImageFile source(bundle / "disk.img", false, true);
    ImageFile info(bundle / "image.info", false, true);
    ImageFile journal(bundle / "chunks.txt", false, true);
    verify_disk_image(bundle);
    const auto header = image_header(bundle / "image.info");
    auto stage = output;
    stage += L".partial";
    {
        ImageFile target(stage, true);
        if (header.sparse) target.sparse();
        for (uint64_t pos = 0; pos < header.size;) {
            const auto n = static_cast<size_t>(std::min(block_size, header.size - pos));
            const auto data = source.read(pos, n);
            if (header.sparse && zero(data)) target.resize(pos + n);
            else target.write(pos, data);
            pos += n;
        }
        target.flush();
        check_image(bundle / "chunks.txt", header, target, nullptr, true);
    }
    if (!MoveFileExW(stage.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH))
        throw std::runtime_error("cannot publish restored image");
}
