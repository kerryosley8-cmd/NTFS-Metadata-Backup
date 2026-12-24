#include "ntfs_extract.hpp"
#include "output_guard.hpp"

#include "ntfs_index.hpp"
#include "ntfs_streams.hpp"

#include <windows.h>
#include <winioctl.h>
#include <winsqlite/winsqlite3.h>

#include <algorithm>
#include <bit>
#include <cwctype>
#include <fstream>
#include <format>
#include <map>
#include <stdexcept>
#include <string_view>

namespace {
namespace fs = std::filesystem;
constexpr size_t transfer = 1024 * 1024;

class File {
public:
    explicit File(const fs::path& path) : handle(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)) {
        if (handle == INVALID_HANDLE_VALUE) throw std::runtime_error("could not create new output file");
    }
    ~File() { CloseHandle(handle); }
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    void write(std::span<const unsigned char> data) {
        DWORD count = 0;
        if (!WriteFile(handle, data.data(), static_cast<DWORD>(data.size()), &count, nullptr) || count != data.size()) {
            throw std::runtime_error("short or failed output write");
        }
    }
    void zero(uint64_t length) {
        if (!length) return;
        if (!sparse_checked) {
            DWORD returned = 0;
            sparse = DeviceIoControl(handle, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &returned, nullptr) != 0;
            sparse_checked = true;
        }
        if (sparse) {
            LARGE_INTEGER move{};
            move.QuadPart = static_cast<int64_t>(length);
            if (!SetFilePointerEx(handle, move, nullptr, FILE_CURRENT)) throw std::runtime_error("could not extend sparse output");
            return;
        }
        static const Bytes zeros(65536);
        while (length) {
            const auto n = static_cast<size_t>(std::min<uint64_t>(length, zeros.size()));
            write(std::span(zeros).first(n));
            length -= n;
        }
    }
    void finish() {
        if (!SetEndOfFile(handle) || !FlushFileBuffers(handle)) throw std::runtime_error("could not flush output file");
    }
private:
    HANDLE handle;
    bool sparse_checked = false;
    bool sparse = false;
};

std::string utf8(std::wstring_view value) {
    if (value.empty()) return {};
    const auto size = static_cast<int>(value.size());
    const auto n = WideCharToMultiByte(CP_UTF8, 0, value.data(), size, nullptr, 0, nullptr, nullptr);
    if (!n) throw std::runtime_error("could not encode output name");
    std::string result(n, '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, value.data(), size, result.data(), n, nullptr, nullptr)) {
        throw std::runtime_error("could not encode output name");
    }
    return result;
}

bool safe_component(std::wstring_view part) {
    if (part.empty() || part.back() == L'.' || part.back() == L' ' ||
        std::ranges::any_of(part, [](wchar_t ch) { return ch < 32 || std::wstring_view(L"<>:\"/\\|?*").find(ch) != std::wstring_view::npos; })) return false;
    std::wstring stem(part.substr(0, part.find(L'.')));
    while (!stem.empty() && stem.back() == L' ') stem.pop_back();
    for (auto& c : stem) c = static_cast<wchar_t>(std::towupper(c));
    if (stem == L"CON" || stem == L"PRN" || stem == L"AUX" || stem == L"NUL" ||
        stem == L"CONIN$" || stem == L"CONOUT$") return false;
    return stem.size() != 4 || (!stem.starts_with(L"COM") && !stem.starts_with(L"LPT")) ||
        std::wstring_view(L"0123456789\u00b9\u00b2\u00b3").find(stem.back()) == std::wstring_view::npos;
}

fs::path relative_path(std::wstring_view path) {
    if (path.empty() || path.front() != L'/') throw std::runtime_error("invalid path in offline index");
    path.remove_prefix(1);
    fs::path result;
    while (!path.empty()) {
        const auto slash = path.find(L'/');
        const auto part = path.substr(0, slash);
        if (!safe_component(part)) throw std::runtime_error("filename cannot be safely represented on the output filesystem");
        result /= std::wstring(part);
        if (slash == std::wstring_view::npos) break;
        path.remove_prefix(slash + 1);
        if (path.empty()) throw std::runtime_error("invalid trailing path separator");
    }
    if (result.empty()) throw std::runtime_error("missing file name");
    return result;
}

void output_directories(const fs::path& stage, const fs::path& relative) {
    auto next = stage;
    for (const auto& part : relative) {
        next /= part;
        const auto status = GetFileAttributesW(next.c_str());
        if (status == INVALID_FILE_ATTRIBUTES) {
            if (!CreateDirectoryW(next.c_str(), nullptr)) throw std::runtime_error("cannot create output directory");
        } else if ((status & FILE_ATTRIBUTE_REPARSE_POINT) || !(status & FILE_ATTRIBUTE_DIRECTORY)) {
            throw std::runtime_error("unsafe or conflicting output directory");
        }
    }
}

class VolumeReader {
public:
    VolumeReader(const VerifiedBundle& bundle, Source& source, const BundleVolume& volume, bool recovery)
        : bundle(bundle), live(source), volume(volume), recovery(recovery), prefix(std::format("volumes/lba-{}/", volume.partition.first)) {
        bool anchor = false;
        bool boot = false;
        for (const auto& e : bundle.extents) {
            if (!e.path.starts_with(prefix)) continue;
            const auto path = std::string_view(e.path).substr(prefix.size());
            if (e.offset && (path == "boot/primary.bin" || path == "boot/backup.bin" ||
                path == "mft/records/0-primary.bin" || path == "mft/records/0-mirror.bin" || path.starts_with("mft/attribute-list/"))) {
                const bool zero = path == "mft/records/0-primary.bin" || path == "mft/records/0-mirror.bin";
                Bytes current;
                try { current = aligned_read(live, *e.offset, static_cast<size_t>(e.length)); }
                catch (const std::runtime_error&) { if (!recovery || !zero) throw; }
                if (current.empty() || sha256(current) != e.hash) {
                    if (!recovery || !zero || ntfs_system::fix_file_record(current, 0))
                        throw std::runtime_error("source volume or MFT bootstrap differs from backup");
                    ++damaged_anchors;
                }
                if (path == "boot/primary.bin" || path == "boot/backup.bin") boot = true;
                if (path == "mft/records/0-primary.bin" || path == "mft/records/0-mirror.bin") anchor = true;
            } else if (path.starts_with("mft/records/") && (path.ends_with("-for-0.bin") ||
                       (recovery && path.ends_with("-for-6.bin")))) {
                same_stream("$MFT::$DATA", "mft/data", e.stream_offset, static_cast<size_t>(e.length));
            } else if (recovery && e.offset && e.stream == "$Bitmap::$DATA/$ATTRIBUTE_LIST" &&
                       sha256(aligned_read(live, *e.offset, static_cast<size_t>(e.length))) != e.hash) {
                throw std::runtime_error("cluster bitmap attribute mapping differs");
            }
        }
        if (!anchor || !boot) throw std::runtime_error("backup is missing volume identity anchors");
        if (recovery) {
            for (const auto& e : bundle.extents) {
                if (e.partition != volume.partition.first) continue;
                if (e.path.ends_with("/mft/bitmap/resident-value.bin")) resident_mft_bitmap = true;
                if (e.path.ends_with("/ntfs-system/cluster-bitmap/resident-value.bin")) resident_bitmap = true;
            }
        }
    }

    Bytes record(uint64_t slot) const {
        const auto offset = slot * volume.geometry.record_size;
        const auto bit = bundle.stream(volume.partition.first, "$MFT::$BITMAP", "mft/bitmap", slot / 8, 1);
        if (bit.empty() || !(bit[0] & (1u << (slot % 8)))) throw std::runtime_error("MFT slot is unavailable or unallocated");
        const auto live_bit = bundle.stream(volume.partition.first, "$MFT::$BITMAP", "mft/bitmap", slot / 8, 1, &live);
        if (!live_bit.empty() && !(live_bit[0] & (1u << (slot % 8)))) throw std::runtime_error("source MFT slot has been freed");
        if (recovery && live_bit.empty() && !resident_mft_bitmap) throw std::runtime_error("cannot establish MFT allocation");
        return same_stream("$MFT::$DATA", "mft/data", offset, static_cast<size_t>(volume.geometry.record_size));
    }

    ntfs_streams::FileStreams streams(uint64_t reference) const {
        const auto slot = reference & ntfs_streams::slot_mask;
        auto raw = record(slot);
        const auto identity = ntfs_system::file_identity(raw, slot);
        if (!identity || identity->reference != reference || identity->directory) throw std::runtime_error("file reference is stale or not a regular file");
        if (identity->standard && (identity->standard->attributes & 0x400)) {
            throw std::runtime_error("reparse point requires separate handling");
        }
        if (identity->standard && (identity->standard->attributes & 0x4000)) {
            throw std::runtime_error("EFS encrypted file requires its decryption key");
        }
        const auto cluster = volume.geometry.cluster_size;
        const auto sectors_per_cluster = cluster / live.sector;
        const auto key = std::format("{:016x}", reference);
        return ntfs_streams::read_file(std::move(raw), slot, {cluster, volume.geometry.sectors / sectors_per_cluster},
            [&](uint64_t extension) { return record(extension); }, [&](uint64_t offset, size_t size) {
                return same_stream("$ATTRIBUTE_LIST@" + key, "file-attribute-lists/" + key, offset, size);
            });
    }

    Bytes reparse(uint64_t reference) const {
        const auto slot = reference & ntfs_streams::slot_mask;
        auto raw = record(slot);
        const auto identity = ntfs_system::file_identity(raw, slot);
        if (!identity || identity->reference != reference || !identity->standard ||
            !(identity->standard->attributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            throw std::runtime_error("reparse file reference is stale or has no reparse flag");
        }
        const auto cluster = volume.geometry.cluster_size;
        return ntfs_streams::read_reparse(std::move(raw), slot, {cluster, volume.geometry.sectors / (cluster / live.sector)},
            [&](uint64_t extension) { return record(extension); }, [&](uint64_t offset, size_t length) {
                const auto key = std::format("{:016x}", reference);
                return same_stream("$ATTRIBUTE_LIST@" + key, "file-attribute-lists/" + key, offset, length);
            }, [&](uint64_t lcn, uint64_t inside, size_t count) { return data(lcn, inside, count); });
    }

    Bytes data(uint64_t lcn, uint64_t inside, size_t length) const {
        const auto cluster = volume.geometry.cluster_size;
        const auto max = volume.geometry.sectors * live.sector;
        if (lcn >= max / cluster || inside > max - lcn * cluster || length > max - lcn * cluster - inside) {
            throw std::runtime_error("file range is outside its source volume");
        }
        if (recovery && length) {
            if (!bitmap_checked) {
                // A resident bitmap is backed by the exact bytes of record 6.
                record(6);
                bitmap_checked = true;
            }
            const auto first = lcn + inside / cluster;
            const auto last = lcn + (inside + length - 1) / cluster;
            const auto count = static_cast<size_t>(last / 8 - first / 8 + 1);
            const auto bits = bundle.stream(volume.partition.first, "$Bitmap::$DATA", "ntfs-system/cluster-bitmap",
                first / 8, count, resident_bitmap ? nullptr : &live);
            if (bits.size() != count) throw std::runtime_error("cluster allocation unavailable");
            for (auto i = first; i <= last; ++i)
                if (!(bits[i / 8 - first / 8] & (1u << (i % 8)))) throw std::runtime_error("source data cluster is free");
        }
        return aligned_read(live, volume.partition.first * live.sector + lcn * cluster + inside, length);
    }

    const VerifiedBundle& bundle;
    Source& live;
    const BundleVolume& volume;
    unsigned damaged_anchors = 0;
private:
    bool recovery;
    bool resident_mft_bitmap = false, resident_bitmap = false;
    mutable bool bitmap_checked = false;
    Bytes same_stream(const std::string& name, const std::string& folder, uint64_t offset, size_t length) const {
        auto backed = bundle.stream(volume.partition.first, name, folder, offset, length);
        if (backed.size() != length) throw std::runtime_error("required metadata stream range is missing from backup");
        if (backed != bundle.stream(volume.partition.first, name, folder, offset, length, &live)) {
            throw std::runtime_error("source file record or attribute mapping differs from backup");
        }
        return backed;
    }
    std::string prefix;
};

void compressed(File& file, const VolumeReader& reader, const ntfs_streams::DataStream& stream, uint64_t initialized) {
    const auto cluster = reader.volume.geometry.cluster_size;
    if ((stream.flags & 0xff) != 1 || !stream.compression_unit || stream.compression_unit > 12 ||
        (cluster << stream.compression_unit) > 4 * transfer) throw std::runtime_error("unsupported NTFS compression parameters");
    const auto unit = cluster << stream.compression_unit;
    using Lznt = LONG (NTAPI*)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG);
    const auto address = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlDecompressBuffer");
    if (!address) throw std::runtime_error("LZNT1 decoder unavailable");
    // FARPROC and the Windows calling convention have the same representation on supported targets.
    const auto decompress = std::bit_cast<Lznt>(address);
    auto run = stream.ranges.begin();
    for (uint64_t start = 0; start < initialized; start += unit) {
        const auto wanted = std::min(unit, initialized - start);
        const auto end = std::min(start + unit, *stream.allocated);
        Bytes packed;
        bool hole = false;
        for (auto pos = start; pos < end;) {
            while (run != stream.ranges.end() && (run->vcn + run->clusters) * cluster <= pos) ++run;
            if (run == stream.ranges.end() || run->vcn * cluster > pos) throw std::runtime_error("compressed unit is missing a range");
            const auto amount = static_cast<size_t>(std::min(end, (run->vcn + run->clusters) * cluster) - pos);
            if (!run->lcn) hole = true;
            else {
                if (hole) throw std::runtime_error("invalid compressed unit allocation order");
                auto next = reader.data(*run->lcn, pos - run->vcn * cluster, amount);
                packed.insert(packed.end(), next.begin(), next.end());
            }
            pos += amount;
        }
        if (packed.empty()) file.zero(wanted);
        else if (!hole) file.write(std::span(packed).first(static_cast<size_t>(wanted)));
        else {
            Bytes decoded(static_cast<size_t>(unit));
            ULONG actual = 0;
            constexpr USHORT lznt1 = 2;
            if (decompress(lznt1, decoded.data(), static_cast<ULONG>(decoded.size()), packed.data(),
                static_cast<ULONG>(packed.size()), &actual) != 0 || actual < wanted) {
                throw std::runtime_error("LZNT1 unit failed decompression or is short");
            }
            file.write(std::span(decoded).first(static_cast<size_t>(wanted)));
        }
    }
}

void copy_stream(File& file, const VolumeReader& reader, const ntfs_streams::DataStream& stream) {
    if (!stream.complete || !stream.logical || !stream.initialized || !stream.allocated) {
        throw std::runtime_error("file stream mapping is incomplete");
    }
    if (stream.flags & 0x4000) throw std::runtime_error("EFS encrypted stream requires its decryption key");
    const auto initialized = *stream.initialized;
    const auto cluster = reader.volume.geometry.cluster_size;
    if (stream.resident) {
        auto record = reader.record(*stream.resident_record & ntfs_streams::slot_mask);
        const auto header = ntfs_system::fix_file_record(record, *stream.resident_record & ntfs_streams::slot_mask);
        if (!header || header->reference != stream.resident_record || *stream.resident_offset > record.size() ||
            initialized > record.size() - *stream.resident_offset) throw std::runtime_error("resident record failed validation");
        file.write(std::span(record).subspan(static_cast<size_t>(*stream.resident_offset), static_cast<size_t>(initialized)));
    } else if (initialized && (stream.flags & 0xff)) {
        compressed(file, reader, stream, initialized);
    } else {
        uint64_t next = 0;
        for (const auto& run : stream.ranges) {
            if (next == initialized) break;
            if (run.vcn * cluster != next || run.state == ntfs_streams::Range::State::missing) throw std::runtime_error("file stream has a gap");
            const auto length = std::min(run.clusters * cluster, initialized - next);
            if (!run.lcn) file.zero(length);
            else for (uint64_t i = 0; i < length;) {
                const auto n = static_cast<size_t>(std::min<uint64_t>(transfer, length - i));
                file.write(reader.data(*run.lcn, i, n));
                i += n;
            }
            next += length;
        }
        if (next != initialized) throw std::runtime_error("file stream ended before its initialized size");
    }
    file.zero(*stream.logical - initialized);
    file.finish();
}

class PathsQuery {
public:
    PathsQuery(const fs::path& path, std::wstring_view selected) {
        const auto opened = sqlite3_open16(path.c_str(), &db);
        if (opened != SQLITE_OK) { sqlite3_close(db); throw std::runtime_error("cannot open temporary file index"); }
        const auto sql = "SELECT p.volume,p.path,p.reference,f.attributes FROM paths p JOIN files f USING(volume,reference) "
            "WHERE (f.is_directory=0 OR (f.attributes & 1024)!=0) AND "
            "((?1='' AND f.slot>=16 AND p.path NOT LIKE '/$Extend/%') OR p.path=?1) "
            "ORDER BY p.volume,p.path";
        const auto prepared = sqlite3_prepare_v2(db, sql, -1, &query, nullptr);
        if (prepared != SQLITE_OK || sqlite3_bind_text16(query, 1, selected.data(),
            static_cast<int>(selected.size() * 2), SQLITE_TRANSIENT) != SQLITE_OK) {
            sqlite3_finalize(query);
            sqlite3_close(db);
            throw std::runtime_error("cannot query temporary file index");
        }
    }
    ~PathsQuery() { sqlite3_finalize(query); sqlite3_close(db); }
    PathsQuery(const PathsQuery&) = delete;
    PathsQuery& operator=(const PathsQuery&) = delete;
    bool next() {
        const auto state = sqlite3_step(query);
        if (state == SQLITE_ROW) return true;
        if (state != SQLITE_DONE) throw std::runtime_error("reading file index failed");
        return false;
    }
    std::string text(int col) const { return reinterpret_cast<const char*>(sqlite3_column_text(query, col)); }
    std::wstring name() const {
        const auto value = static_cast<const wchar_t*>(sqlite3_column_text16(query, 1));
        return {value, static_cast<size_t>(sqlite3_column_bytes16(query, 1) / 2)};
    }
    bool reparse() const { return (sqlite3_column_int(query, 3) & FILE_ATTRIBUTE_REPARSE_POINT) != 0; }
private:
    sqlite3* db = nullptr;
    sqlite3_stmt* query = nullptr;
};
} // namespace

bool extract_ntfs(const VerifiedBundle& bundle, Source& source, const fs::path& output,
                  const std::wstring& selected_path, std::optional<uint64_t> selected_partition, bool recovery) {
    if (recovery && !bundle.complete) throw std::runtime_error("recovery requires complete metadata");
    if (!bundle.intact || bundle.scope != "ntfs-directories") throw std::runtime_error("extraction requires a verified directories backup");
    if (source.size != bundle.size || source.sector != bundle.sector) throw std::runtime_error("source disk geometry differs from backup");
    const auto layout = read_layout(source);
    if (!layout.complete || layout.id != bundle.layout.id || layout.style != bundle.layout.style ||
        layout.blocks.size() != bundle.layout.blocks.size()) throw std::runtime_error("source partition layout differs from backup");
    for (size_t i = 0; i < layout.blocks.size(); ++i) {
        if (layout.blocks[i].offset != bundle.layout.blocks[i].offset || layout.blocks[i].data != bundle.layout.blocks[i].data) {
            throw std::runtime_error("source partition bytes differ from backup");
        }
    }
    if (!selected_path.empty()) relative_path(selected_path);
    if (selected_partition && std::ranges::none_of(bundle.volumes,
        [&](const auto& v) { return v.partition.first == *selected_partition; })) throw std::runtime_error("requested partition not verified");
    auto stage = output;
    stage += L".partial";
    if (fs::exists(fs::symlink_status(output)) || !fs::create_directory(stage)) {
        throw std::runtime_error("extraction destination or its .partial directory already exists");
    }
    const auto db = stage / "files.sqlite";
    const auto index_complete = generate_ntfs_index(bundle.root, db);
    bool complete = !selected_path.empty() || index_complete;
    std::ofstream report(stage / "extraction.jsonl", std::ios::binary);
    if (!report) throw std::runtime_error("cannot create extraction report");
    bool found = false;
    {
        PathsQuery query(db, selected_path);
        std::map<std::string, VolumeReader> readers;
        while (query.next()) {
            const auto id = query.text(0);
            const auto volume = std::ranges::find_if(bundle.volumes, [&](const auto& item) {
                return id == std::format("lba-{}", item.partition.first);
            });
            if (volume == bundle.volumes.end() || (selected_partition && volume->partition.first != *selected_partition)) continue;
            found = true;
            const auto name = query.name();
            const auto reference = query.text(2);
            unsigned damaged = 0;
            const auto add_report = [&](std::wstring_view stream, std::string_view state, std::string_view error,
                const fs::path& target = {}, std::string_view hash = {}, uint64_t length = 0) {
                if (recovery) report << std::format("{{\"damaged_record_zero_copies\":{},\"confidence\":{},",
                    damaged, json_string(state == "candidate" ? "historical-mapping-unverified-content" :
                        state == "extracted" || state == "reparse-exported" ? "metadata-matched" : "conflict-or-unavailable"));
                else report << '{';
                report << std::format("\"volume\":{},\"path\":{},\"reference\":{},\"stream\":{},\"status\":{},"
                    "\"message\":{},\"output\":{},\"sha256\":{},\"bytes\":{}}}\n", json_string(id), json_string(utf8(name)),
                    json_string(reference), json_string(utf8(stream)), json_string(state), json_string(error),
                    target.empty() ? "null" : json_string(utf8(target.generic_wstring())),
                    hash.empty() ? "null" : json_string(hash), length);
                if (state != "extracted" && state != "candidate" && state != "reparse-exported") complete = false;
                if (!report) throw std::runtime_error("could not write extraction report");
            };
            try {
                const auto& reader = readers.try_emplace(id, bundle, source, *volume, recovery).first->second;
                damaged = reader.damaged_anchors;
                const auto ref = std::stoull(reference, nullptr, 16);
                if (query.reparse()) {
                    const auto raw = reader.reparse(ref);
                    auto target = fs::path("reparse") / id / relative_path(name);
                    target += L".bin";
                    output_directories(stage, target.parent_path());
                    File file(stage / target);
                    file.write(raw);
                    file.finish();
                    add_report({}, "reparse-exported", {}, target, sha256(raw), raw.size());
                    continue;
                }
                const auto streams = reader.streams(ref);
                for (const auto& problem : streams.issues) add_report({}, "incomplete", problem);
                for (const auto& stream : streams.streams) {
                    const std::wstring stream_name(stream.name.begin(), stream.name.end());
                    try {
                        const auto relative = relative_path(name);
                        fs::path target;
                        if (stream.name.empty()) target = fs::path("data") / id / relative;
                        else {
                            std::string hex;
                            for (const auto c : stream.name) hex += std::format("{:04x}", static_cast<unsigned>(c));
                            // Use bounded components for the full UTF-16 name, even when highly non-ASCII.
                            target = fs::path("named-streams") / id / relative;
                            for (size_t pos = 0; pos < hex.size(); pos += 200) target /= hex.substr(pos, 200);
                            target += L".bin";
                        }
                        output_directories(stage, target.parent_path());
                        const auto temporary = stage / "stream-working.tmp";
                        bool created = false;
                        try {
                            { File file(temporary); created = true; copy_stream(file, reader, stream); }
                            const auto hash = sha256_file(temporary);
                            if (!MoveFileExW(temporary.c_str(), (stage / target).c_str(), MOVEFILE_WRITE_THROUGH)) {
                                throw std::runtime_error("output path already exists or cannot be published");
                            }
                            created = false;
                            add_report(stream_name, damaged ? "candidate" : "extracted",
                                damaged ? "historical mapping used; compare against an independent content hash" : "",
                                target, hash, *stream.logical);
                        } catch (...) {
                            if (created) DeleteFileW(temporary.c_str());
                            throw;
                        }
                    } catch (const std::exception& problem) { add_report(stream_name, "skipped", problem.what()); }
                }
            } catch (const std::exception& problem) { add_report({}, "skipped", problem.what()); }
        }
    }
    if (!found) {
        report << "{\"status\":\"not-found\",\"message\":\"no matching validated file path\"}\n";
        complete = false;
    }
    report.close();
    if (!report) throw std::runtime_error("could not close extraction report");
    fs::remove(db);
    if (!MoveFileExW(stage.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH)) throw std::runtime_error("could not publish extraction output");
    return complete;
}

bool restore_file_version(const fs::path& root, const fs::path& output) {
    if (output.filename().empty() || fs::exists(fs::symlink_status(output)))
        throw std::runtime_error("restore requires a new directory");
    for (auto parent = fs::canonical(output.parent_path()); ; parent = parent.parent_path()) {
        if (same_directory(root, parent)) throw std::runtime_error("restore outside the file version");
        if (parent == parent.root_path()) break;
    }
    std::vector<VersionEntry> entries;
    bool complete = verify_file_version(root, &entries);
    const auto wide = [](const std::string& value) {
        const auto p = fs::path(std::u8string(reinterpret_cast<const char8_t*>(value.data()), value.size()));
        if (utf8(p.native()) != value) throw std::runtime_error("invalid version UTF-8");
        return p.wstring();
    };
    using Streams = std::map<std::wstring, const VersionEntry*>;
    std::map<fs::path, Streams> files;
    for (const auto& row : entries) {
        if (row.reparse) { complete = false; continue; }
        const auto stream = wide(row.stream);
        if (!row.volume.starts_with("lba-") || !safe_component(wide(row.volume)) ||
            (!stream.empty() && !safe_component(stream)) || row.reference.empty())
            throw std::runtime_error("unsafe file version name");
        const auto path = fs::path(wide(row.volume)) / relative_path(wide(row.path));
        if (!files[path].emplace(stream, &row).second) throw std::runtime_error("duplicate stream in version");
    }
    auto stage = output;
    stage += L".partial";
    if (!fs::create_directory(stage)) throw std::runtime_error("restore staging directory exists");
    std::map<std::pair<std::string, std::string>, fs::path> links;
    Bytes buffer(transfer);
    for (const auto& [path, streams] : files) {
        const auto& base = *streams.begin()->second;
        if (!streams.contains(L"")) { complete = false; continue; }
        output_directories(stage, path.parent_path());
        const auto target = stage / path;
        const auto [prior, first] = links.emplace(std::make_pair(base.volume, base.reference), path);
        if (!first) {
            const auto& previous = files.at(prior->second);
            if (previous.size() != streams.size()) throw std::runtime_error("hard link stream count mismatch");
            for (const auto& [name, row] : streams) {
                if (row->reference != base.reference || previous.at(name)->hash != row->hash)
                    throw std::runtime_error("hard link stream mismatch");
            }
            fs::create_hard_link(stage / prior->second, target);
            continue;
        }
        for (const auto& [name, row] : streams) {
            if (row->reference != base.reference) throw std::runtime_error("inconsistent file reference");
            auto dest = target;
            if (!name.empty()) dest += L":" + name;
            const auto payload = relative_path(L"/" + wide(row->output));
            std::ifstream input(root / "files" / payload, std::ios::binary);
            if (!input) throw std::runtime_error("cannot open version stream");
            {
                File restored(dest);
                while (input.read(reinterpret_cast<char*>(buffer.data()), buffer.size()) || input.gcount())
                    restored.write(std::span(buffer).first(static_cast<size_t>(input.gcount())));
                if (!input.eof() || input.bad()) throw std::runtime_error("failed to read version stream");
                restored.finish();
            }
            if (sha256_file(dest) != row->hash) throw std::runtime_error("restored stream hash mismatch");
        }
    }
    if (!MoveFileExW(stage.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH))
        throw std::runtime_error("could not publish restored files");
    return complete;
}
