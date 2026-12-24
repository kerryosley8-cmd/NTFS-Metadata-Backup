#include "bundle.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <fstream>
#include <format>
#include <set>
#include <stdexcept>
#include <tuple>
#include <variant>

namespace {
namespace fs = std::filesystem;

std::string hex(std::span<const unsigned char> bytes) {
    std::string result;
    for (const auto byte : bytes) result += std::format("{:02x}", byte);
    return result;
}


struct Json {
    using Object = std::map<std::string, Json>;
    using Array = std::vector<Json>;
    std::variant<std::nullptr_t, bool, uint64_t, std::string, Object, Array> value;

    const Json& field(const std::string& key) const {
        const auto& obj = std::get<Object>(value);
        const auto it = obj.find(key);
        if (it == obj.end()) throw std::runtime_error("missing JSON field: " + key);
        return it->second;
    }
    const Json& optional(const std::string& key) const {
        static const Json absent{nullptr};
        const auto& obj = std::get<Object>(value);
        const auto it = obj.find(key);
        return it == obj.end() ? absent : it->second;
    }
    bool null() const { return std::holds_alternative<std::nullptr_t>(value); }
    uint64_t number() const { return std::get<uint64_t>(value); }
    bool boolean() const { return std::get<bool>(value); }
    const std::string& text() const { return std::get<std::string>(value); }
    const Array& array() const { return std::get<Array>(value); }
};

class JsonParser {
public:
    explicit JsonParser(std::string_view input) : input(input) {}
    Json parse() {
        auto result = value(0);
        skip();
        if (pos != input.size()) invalid();
        return result;
    }
private:
    [[noreturn]] void invalid() const { throw std::runtime_error(std::format("invalid JSON at byte {}", pos)); }
    void skip() { while (pos < input.size() && std::string_view(" \t\r\n").find(input[pos]) != std::string_view::npos) ++pos; }
    bool eat(char c) {
        skip();
        if (pos == input.size() || input[pos] != c) return false;
        ++pos;
        return true;
    }
    void expect(char c) { if (!eat(c)) invalid(); }
    std::string string() {
        expect('"');
        std::string result;
        while (pos < input.size()) {
            const unsigned char next = input[pos++];
            if (next == '"') return result;
            if (next < 32) invalid();
            if (next != '\\') { result += static_cast<char>(next); continue; }
            if (pos == input.size()) invalid();
            const auto code = input[pos++];
            switch (code) {
            case '"': case '\\': case '/': result += code; break;
            case 'b': result += '\b'; break;
            case 'f': result += '\f'; break;
            case 'n': result += '\n'; break;
            case 'r': result += '\r'; break;
            case 't': result += '\t'; break;
            case 'u': {
                const auto code_unit = [&] {
                    if (input.size() - pos < 4) invalid();
                    unsigned unit = 0;
                    const auto first = input.data() + pos;
                    const auto [end, error] = std::from_chars(first, first + 4, unit, 16);
                    if (end != first + 4 || error != std::errc{}) invalid();
                    pos += 4;
                    return unit;
                };
                auto point = code_unit();
                if (point >= 0xd800 && point <= 0xdbff) {
                    if (input.substr(pos, 2) != "\\u") invalid();
                    pos += 2;
                    const auto low = code_unit();
                    if (low < 0xdc00 || low > 0xdfff) invalid();
                    point = 0x10000 + ((point - 0xd800) << 10) + low - 0xdc00;
                } else if (point >= 0xdc00 && point <= 0xdfff) invalid();
                if (point < 0x80) result += static_cast<char>(point);
                else if (point < 0x800) {
                    result += static_cast<char>(0xc0 | (point >> 6));
                    result += static_cast<char>(0x80 | (point & 63));
                } else {
                    if (point >= 0x10000) {
                        result += static_cast<char>(0xf0 | (point >> 18));
                        result += static_cast<char>(0x80 | ((point >> 12) & 63));
                    } else result += static_cast<char>(0xe0 | (point >> 12));
                    result += static_cast<char>(0x80 | ((point >> 6) & 63));
                    result += static_cast<char>(0x80 | (point & 63));
                }
                break;
            }
            default: invalid();
            }
        }
        invalid();
    }
    Json value(unsigned depth) {
        skip();
        if (pos == input.size() || depth > 32) invalid();
        const auto token = input[pos];
        if (token == '"') return Json{string()};
        if (eat('{')) {
            Json::Object object;
            if (!eat('}')) {
                do {
                    auto key = string();
                    expect(':');
                    if (!object.emplace(std::move(key), value(depth + 1)).second) invalid();
                } while (eat(','));
                expect('}');
            }
            return Json{std::move(object)};
        }
        if (eat('[')) {
            Json::Array array;
            if (!eat(']')) {
                do { array.push_back(value(depth + 1)); } while (eat(','));
                expect(']');
            }
            return Json{std::move(array)};
        }
        if (input.substr(pos, 4) == "true") { pos += 4; return Json{true}; }
        if (input.substr(pos, 5) == "false") { pos += 5; return Json{false}; }
        if (input.substr(pos, 4) == "null") { pos += 4; return Json{nullptr}; }
        uint64_t number = 0;
        const auto start = input.data() + pos;
        const auto [end, error] = std::from_chars(start, input.data() + input.size(), number);
        if (error != std::errc{} || (token == '0' && end - start != 1)) invalid();
        pos += end - start;
        return Json{number};
    }
    std::string_view input;
    size_t pos = 0;
};

fs::path checked_path(const fs::path& root, const std::string& relative) {
    // Bundle file names are generated ASCII labels. Reject drive syntax, ADS and all reparse-point components.
    std::string_view tail(relative);
    fs::path path = root;
    while (true) {
        const auto slash = tail.find('/');
        const auto part = tail.substr(0, slash);
        if (part.empty() || part == "." || part == ".." || part.back() == '.' ||
            !std::ranges::all_of(part, [](char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'; })) {
            throw std::runtime_error("unsafe bundle relative path: " + relative);
        }
        path /= std::string(part);
        const auto attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != (slash != std::string_view::npos)) {
            throw std::runtime_error("missing or unsafe bundle object: " + relative);
        }
        if (slash == std::string_view::npos) return path;
        tail.remove_prefix(slash + 1);
    }
}

Json load_json(const fs::path& root, const std::string& path) {
    const auto file_path = checked_path(root, path);
    const auto length = fs::file_size(file_path);
    if (length > 128 * 1024 * 1024) throw std::runtime_error("oversized JSON control file: " + path);
    std::ifstream file(file_path, std::ios::binary);
    std::string content(static_cast<size_t>(length), '\0');
    if (!file.read(content.data(), static_cast<std::streamsize>(length))) throw std::runtime_error("cannot read " + path);
    return JsonParser(content).parse();
}

bool valid_hash(std::string_view hash) {
    return hash.size() == 64 && std::ranges::all_of(hash, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

Bytes read_part(const fs::path& file_path, uint64_t offset, size_t length) {
    std::ifstream file(file_path, std::ios::binary);
    if (!file.seekg(static_cast<std::streamoff>(offset))) throw std::runtime_error("cannot seek bundle block");
    Bytes data(length);
    if (!file.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(length))) {
        throw std::runtime_error("short bundle block read");
    }
    return data;
}

std::optional<NtfsScope> scope_kind(std::string_view name) {
    if (name == "partition-table") return {};
    if (name == "ntfs-boot-mft") return NtfsScope::boot_mft;
    if (name == "ntfs-system-core") return NtfsScope::system_core;
    if (name == "ntfs-system") return NtfsScope::system;
    if (name == "ntfs-system-extended") return NtfsScope::system_extended;
    if (name == "ntfs-directories") return NtfsScope::directories;
    throw std::runtime_error("unknown bundle capture scope");
}
} // namespace

std::string json_string(std::string_view value) {
    std::string result = "\"";
    for (const unsigned char byte : value) {
        if (byte == '\\' || byte == '"') result += '\\';
        if (byte < 32) result += std::format("\\u{:04x}", byte);
        else result += static_cast<char>(byte);
    }
    return result + '"';
}

std::string sha256(std::span<const unsigned char> data) {
    std::array<unsigned char, 32> hash{};
    if (data.size() > MAXDWORD || BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(data.data()),
        static_cast<ULONG>(data.size()), hash.data(), static_cast<ULONG>(hash.size())) != 0) {
        throw std::runtime_error("SHA-256 calculation failed");
    }
    return hex(hash);
}

std::string sha256_file(const fs::path& path) {
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &hash, nullptr, 0, nullptr, 0, 0) != 0) {
        throw std::runtime_error("cannot create SHA-256 state");
    }
    struct CloseHash { BCRYPT_HASH_HANDLE handle; ~CloseHash() { BCryptDestroyHash(handle); } } close{hash};
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("cannot open file for hashing");
    std::array<unsigned char, 65536> buffer;
    do {
        file.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        if (BCryptHashData(hash, buffer.data(), static_cast<ULONG>(file.gcount()), 0) != 0) {
            throw std::runtime_error("SHA-256 update failed");
        }
    } while (file);
    if (!file.eof() || file.bad()) throw std::runtime_error("cannot finish reading file for hashing");
    std::array<unsigned char, 32> digest{};
    if (BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) != 0) {
        throw std::runtime_error("SHA-256 finalization failed");
    }
    return hex(digest);
}

Bytes aligned_read(Source& source, uint64_t offset, size_t length) {
    if (offset > source.size || length > source.size - offset) throw std::runtime_error("read outside source");
    if (!length) return {};
    const auto aligned = offset / source.sector * source.sector;
    const auto skip = static_cast<size_t>(offset - aligned);
    const auto whole = (skip + length + source.sector - 1) / source.sector * source.sector;
    auto bytes = source.read(aligned, whole);
    if (bytes.size() != whole) throw std::runtime_error("short aligned source read");
    if (!skip && whole == length) return bytes;
    return {bytes.begin() + skip, bytes.begin() + skip + length};
}

VerifiedBundle::VerifiedBundle(fs::path bundle_path) : root(std::move(bundle_path)) {
    const auto damaged = [&](std::string message) { intact = false; issues.push_back(std::move(message)); };
    const auto gap = [&](std::string message) { complete = false; issues.push_back(std::move(message)); };
    try {
        const auto manifest = load_json(root, "manifest.json");
        if (manifest.field("format_version").number() != 1 || manifest.field("disk").text() != "disk.json" ||
            manifest.field("verification").text() != "verify.json" || manifest.field("extents").text() != "extents.jsonl") {
            throw std::runtime_error("unsupported backup manifest format or paths");
        }
        scope = manifest.field("scope").text();
        const auto kind = scope_kind(scope);
        const bool claimed_layout = manifest.field("layout_complete").boolean();
        const auto& capture_complete = manifest.optional("requested_scope_complete");
        const bool claimed_complete = capture_complete.null() && !kind ? claimed_layout : capture_complete.boolean();
        const auto& catalogue = manifest.optional("control_sha256");
        const bool vss = !manifest.optional("volume_source").null() && manifest.field("volume_source").text() == "vss";
        std::optional<uint64_t> snapshot_partition;
        if (scope != "ntfs-directories") baseline_issues.emplace_back("directory scope required");
        if (catalogue.null() || catalogue.optional("device-health.json").null() ||
            catalogue.optional("volume-extents.json").null())
            baseline_issues.emplace_back("missing device evidence digests");
        const auto control = [&](const std::string& name) {
            const auto path = checked_path(root, name);
            if (!catalogue.null()) {
                const auto hash = catalogue.field(name).text();
                if (!valid_hash(hash) || sha256_file(path) != hash) throw std::runtime_error("control file SHA-256 mismatch: " + name);
            }
            return path;
        };
        control("disk.json");
        if (vss) {
            if (scope != "ntfs-directories" || catalogue.null() || manifest.field("derived_entries").boolean())
                throw std::runtime_error("invalid snapshot metadata scope");
            control("snapshot.json");
            const auto snapshot = load_json(root, "snapshot.json");
            snapshot_partition = snapshot.field("first_lba").number();
            for (const auto key : {"snapshot_id","device","volume","provider","created_utc"})
                if (snapshot.field(key).text().empty()) throw std::runtime_error("missing snapshot identity");
        }
        control("partitions.json");
        control("verify.json");
        if (fs::file_size(control("read-errors.jsonl"))) baseline_issues.emplace_back("recorded acquisition errors");
        if (!catalogue.null()) {
            for (const auto* optional : {"device-health.json", "volume-extents.json"}) {
                if (!catalogue.optional(optional).null()) control(optional);
            }
            if (!catalogue.optional("device-health.json").null()) {
                const auto health = load_json(root, "device-health.json");
                const auto& prediction = health.optional("predict_failure");
                if ((!prediction.null() && prediction.number()) || health.field("failed_read_ranges").number())
                    baseline_issues.emplace_back("device reported failure or failed reads");
            }
            if (!catalogue.optional("volume-extents.json").null()) {
                const auto evidence = load_json(root, "volume-extents.json");
                for (const auto& v : evidence.field("volumes").array())
                    if (v.field("cross_disk_or_multi_extent").boolean()) baseline_issues.emplace_back("complex volume layout");
            }
        }
        const auto disk = load_json(root, "disk.json");
        const auto reported_sector = disk.field("logical_sector_size").number();
        size = disk.field("size").number();
        if ((reported_sector != 512 && reported_sector != 4096) || size > INT64_MAX || size < reported_sector * 3 ||
            size % reported_sector != 0 || disk.field("total_lba").number() != size / reported_sector) {
            throw std::runtime_error("invalid container disk geometry");
        }
        sector = static_cast<uint32_t>(reported_sector);
        const auto report = load_json(root, "verify.json");
        const auto& report_complete = report.optional("requested_scope_complete");
        if (report.field("layout_complete").boolean() != claimed_layout ||
            (report_complete.null() && !kind ? claimed_layout : report_complete.boolean()) != claimed_complete ||
            report.field("block_readback").text() != "passed") throw std::runtime_error("capture report contradicts manifest");
        if (!claimed_layout || !claimed_complete) gap("capture reported an incomplete scope");
        const auto partition_list = load_json(root, "partitions.json");
        std::map<uint64_t, uint64_t> partition_last;
        for (const auto& part : partition_list.array()) {
            const auto first = part.field("first_lba").number();
            const auto last = part.field("last_lba").number();
            if (last < first || last >= size / sector || part.field("offset").number() != first * sector ||
                part.field("size").number() != (last - first + 1) * sector || !partition_last.emplace(first, last).second) {
                throw std::runtime_error("invalid partition bounds in index");
            }
        }

        std::set<std::string> casefolded;
        using SparseKey = std::tuple<uint64_t, std::string, uint64_t, uint64_t, uint64_t>;
        std::set<SparseKey> sparse_rows;
        std::ifstream index(control("extents.jsonl"), std::ios::binary);
        std::string line;
        size_t row = 0;
        while (std::getline(index, line)) {
            ++row;
            try {
                if (line.size() > 65536) throw std::runtime_error("oversized extent row");
                const auto item = JsonParser(line).parse();
                BundleExtent e{};
                e.state = item.field("state").text();
                e.length = item.field("length").number();
                if (!item.optional("stream").null()) {
                    e.stream = item.field("stream").text();
                    e.stream_offset = item.field("stream_offset").number();
                }
                if (!item.optional("partition_start_lba").null()) e.partition = item.field("partition_start_lba").number();
                if (!item.optional("vcn").null()) e.vcn = item.field("vcn").number();
                if (!item.optional("lcn").null()) e.lcn = item.field("lcn").number();
                if (e.length > INT64_MAX || e.stream_offset > uint64_t{INT64_MAX} - e.length) throw std::runtime_error("extent length overflows range");
                if (!item.field("disk_offset").null()) e.offset = item.field("disk_offset").number();
                if (e.offset && (*e.offset > size || e.length > size - *e.offset)) throw std::runtime_error("raw extent is outside disk");
                if (e.partition) {
                    if (vss && (e.partition != snapshot_partition ||
                        (e.offset && item.field("snapshot_offset").number() != item.field("volume_offset").number())))
                        throw std::runtime_error("snapshot range inconsistent with volume");
                    const auto part = partition_last.find(*e.partition);
                    if (part == partition_last.end()) throw std::runtime_error("unknown extent partition");
                    const auto base = *e.partition * sector;
                    const auto limit = (part->second + 1) * sector;
                    if (e.offset && (*e.offset < base || *e.offset > limit || e.length > limit - *e.offset ||
                        item.field("volume_offset").number() != *e.offset - base)) throw std::runtime_error("extent is outside its volume or has inconsistent offsets");
                }
                if (e.state == "sparse-zero") {
                    if (e.offset || !item.field("path").null() || !item.field("sha256").null() || !item.field("lcn").null() ||
                        !e.partition || e.stream.empty() || !e.length) throw std::runtime_error("invalid sparse extent");
                    if (!e.vcn || !sparse_rows.emplace(*e.partition, e.stream, e.stream_offset, *e.vcn, e.length).second) {
                        throw std::runtime_error("invalid or duplicate sparse extent");
                    }
                } else {
                    if ((e.state != "read" && e.state != "derived") || (e.state == "read") != e.offset.has_value()) {
                        throw std::runtime_error("invalid extent state or offset");
                    }
                    e.path = item.field("path").text();
                    e.hash = item.field("sha256").text();
                    const auto path = checked_path(root, e.path);
                    if (!e.path.starts_with("partition-table/") && !e.path.starts_with("volumes/")) {
                        throw std::runtime_error("extent path outside payload directories");
                    }
                    if (e.partition && !e.path.starts_with(std::format("volumes/lba-{}/", *e.partition))) {
                        throw std::runtime_error("extent path and partition disagree");
                    }
                    auto folded = e.path;
                    for (auto& c : folded) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 'a' - 'A');
                    if (!casefolded.insert(folded).second) throw std::runtime_error("duplicate extent path");
                    if (!valid_hash(e.hash) || fs::file_size(path) != e.length || sha256_file(path) != e.hash) {
                        throw std::runtime_error("payload size or SHA-256 mismatch: " + e.path);
                    }
                    paths.emplace(e.path, extents.size());
                    if (e.offset && e.length) {
                        const auto [at, inserted] = starts.try_emplace(*e.offset, extents.size());
                        if (!inserted && extents[at->second].length < e.length) at->second = extents.size();
                    }
                    if (e.partition && !e.stream.empty()) {
                        const auto folder = e.path.substr(0, e.path.rfind('/'));
                        streams[{*e.partition, folder}].emplace(e.stream_offset, extents.size());
                    }
                }
                extents.push_back(std::move(e));
            } catch (const std::exception& error) {
                damaged(std::format("extent row {}: {}", row, error.what()));
            }
        }
        if (!index.eof() || !row) damaged("extent index is empty or unreadable");
        if (!intact) return;

        layout = read_layout(*this);
        if (layout.style != disk.field("style").text() || layout.id != (disk.field("id").null() ? "" : disk.field("id").text()) ||
            layout.partitions.size() != partition_last.size() || layout.complete != claimed_layout) {
            damaged("reconstructed partition layout contradicts the backup indexes");
        }
        for (const auto& partition : layout.partitions) {
            if (!partition_last.contains(partition.first) || partition_last.at(partition.first) != partition.last) {
                damaged("reconstructed partition range contradicts the partition index");
                continue;
            }
            const auto& entries = partition_list.array();
            const auto entry = std::ranges::find_if(entries, [&](const Json& candidate) {
                return candidate.field("first_lba").number() == partition.first;
            });
            if (entry == entries.end() || entry->field("type").text() != partition.type || entry->field("id").text() != partition.id ||
                entry->field("name").text() != partition.name || entry->field("attributes").number() != partition.attributes) {
                damaged("reconstructed partition identity contradicts the partition index");
            }
        }
        for (const auto& block : layout.blocks) {
            const auto path = "partition-table/" + block.name + ".bin";
            if (!paths.contains(path) || extents[paths.at(path)].offset != block.offset) damaged("partition block missing from index: " + path);
        }
        if (!layout.complete) for (const auto& issue : layout.issues) gap(issue.object + ": " + issue.message);
        if (!intact) return;
        const Json::Array empty;
        const auto& volume_index = manifest.optional("volumes");
        const auto& volume_list = volume_index.null() && !kind ? empty : volume_index.array();
        if (!kind && !volume_list.empty()) throw std::runtime_error("layout-only backup claims NTFS volumes");
        std::set<std::string> volume_controls;
        for (const auto& item : volume_list) volume_controls.insert(item.text());
        // Anything indexed or parsed later must already have been verified as a regular payload or control file.
        for (const auto* folder : {"partition-table", "volumes"}) {
            const auto base = root / folder;
            const auto flags = GetFileAttributesW(base.c_str());
            if (flags == INVALID_FILE_ATTRIBUTES) continue;
            if (flags & FILE_ATTRIBUTE_REPARSE_POINT) throw std::runtime_error("unsafe bundle directory");
            for (auto it = fs::recursive_directory_iterator(base); it != fs::recursive_directory_iterator(); ++it) {
                const auto attributes = GetFileAttributesW(it->path().c_str());
                if (attributes == INVALID_FILE_ATTRIBUTES || attributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                    throw std::runtime_error("unsafe bundle payload entry");
                }
                if (attributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                const auto relative = it->path().lexically_relative(root).generic_string();
                if (!paths.contains(relative) && !volume_controls.contains(relative)) damaged("unlisted bundle payload: " + relative);
            }
        }
        if (!intact) return;
        std::set<uint64_t> seen;
        for (const auto& item : volume_list) {
            const auto path = item.text();
            control(path);
            const auto volume = load_json(root, path);
            const auto first = volume.field("partition_start_lba").number();
            if (vss && first != snapshot_partition) throw std::runtime_error("unexpected snapshot volume");
            const auto part = std::ranges::find(layout.partitions, first, &Partition::first);
            if (path != std::format("volumes/lba-{}/volume.json", first) || part == layout.partitions.end() ||
                volume.field("logical_sector_size").number() != sector || !seen.insert(first).second) {
                throw std::runtime_error("invalid NTFS volume index path, sector size or partition");
            }
            if (volume.field("status").text() != "ntfs") {
                if (volume.field("status").text() != "unrecognized") baseline_issues.emplace_back("unsupported volume view");
                continue;
            }
            const auto result = capture_ntfs(*this, *part, [&](const NtfsBlock& block) {
                if (vss && block.path.find("/entries/") != std::string::npos) return;
                if (block.sparse_length) {
                    if (!sparse_rows.erase({part->first, block.stream, block.stream_offset, *block.vcn, block.sparse_length})) {
                        damaged("sparse extent missing or inconsistent: " + block.stream);
                    }
                    return;
                }
                const auto entry = paths.find(block.path);
                if (entry == paths.end()) gap("required block absent from index: " + block.path);
                else if (const auto& e = extents[entry->second]; e.offset != block.disk_offset ||
                         e.length != block.bytes.size() || e.stream_offset != block.stream_offset || e.stream != block.stream ||
                         (e.partition && (e.vcn != block.vcn || e.lcn != block.lcn)) || e.hash != sha256(block.bytes)) {
                    damaged("reconstructed data contradicts indexed block: " + block.path);
                }
            }, *kind);
            if (!result.geometry) { gap("NTFS volume could not be reconstructed: " + path); continue; }
            if (!result.volume_info || (result.volume_info->flags & 1))
                baseline_issues.emplace_back("dirty or unknown volume state");
            if (!result.directory_coverage || !result.directory_coverage->directories_found ||
                result.directory_coverage->directories_found != result.directory_coverage->directories_complete)
                baseline_issues.emplace_back("directory coverage incomplete");
            const auto& g = *result.geometry;
            if (volume.field("serial").text() != std::format("{:016x}", g.serial) ||
                volume.field("ntfs_sectors").number() != g.sectors || volume.field("cluster_size").number() != g.cluster_size ||
                volume.field("record_size").number() != g.record_size || volume.field("mft_lcn").number() != g.mft_lcn ||
                volume.field("mirror_lcn").number() != g.mirror_lcn) damaged("NTFS geometry contradicts volume index: " + path);
            for (const auto& issue : result.issues) gap(issue.object + ": " + issue.message);
            volumes.push_back({*part, g});
        }
        if (claimed_complete && !sparse_rows.empty()) damaged("sparse extent index contains unmatched rows");
        if (kind && volumes.empty()) gap("no verifiable NTFS volume in requested scope");
    } catch (const std::exception& error) {
        damaged(error.what());
    }
}

Bytes VerifiedBundle::read(uint64_t offset, size_t length) {
    Bytes result;
    result.reserve(length);
    while (result.size() < length) {
        const auto pos = offset + result.size();
        auto upper = starts.upper_bound(pos);
        const BundleExtent* match = nullptr;
        while (upper != starts.begin()) {
            const auto& candidate = extents[(--upper)->second];
            if (pos - *candidate.offset < candidate.length) { match = &candidate; break; }
        }
        if (!match) throw std::runtime_error(std::format("disk range not captured at offset {}", pos));
        const auto inside = pos - *match->offset;
        const auto count = static_cast<size_t>(std::min<uint64_t>(length - result.size(), match->length - inside));
        auto bytes = read_part(checked_path(root, match->path), inside, count);
        result.insert(result.end(), bytes.begin(), bytes.end());
    }
    return result;
}

Bytes VerifiedBundle::stream(uint64_t partition, const std::string& name, const std::string& folder,
                             uint64_t offset, size_t length, Source* live) const {
    const auto key = streams.find({partition, std::format("volumes/lba-{}/{}", partition, folder)});
    if (key == streams.end()) return {};
    Bytes result;
    result.reserve(length);
    while (result.size() < length) {
        const auto pos = offset + result.size();
        auto next = key->second.upper_bound(pos);
        if (next == key->second.begin()) return {};
        const auto& e = extents[(--next)->second];
        const auto inside = pos - e.stream_offset;
        if (e.stream != name || inside >= e.length) return {};
        const auto count = static_cast<size_t>(std::min<uint64_t>(length - result.size(), e.length - inside));
        if (live && !e.offset) return {};
        auto data = live ? aligned_read(*live, *e.offset + inside, count) : read_part(checked_path(root, e.path), inside, count);
        result.insert(result.end(), data.begin(), data.end());
    }
    return result;
}

bool verify_file_version(const fs::path& root, std::vector<VersionEntry>* entries) {
    const auto flags = GetFileAttributesW(root.c_str());
    if (flags == INVALID_FILE_ATTRIBUTES || flags & FILE_ATTRIBUTE_REPARSE_POINT)
        throw std::runtime_error("unsafe version directory");
    const auto version = load_json(root, "version.json");
    const auto report = checked_path(root, "files/extraction.jsonl");
    if (version.field("format").text() != "ntfs-files-1" ||
        version.field("metadata_sha256").text() != sha256_file(checked_path(root, "metadata/manifest.json")) ||
        version.field("report_sha256").text() != sha256_file(report))
        throw std::runtime_error("file version control digest mismatch");
    VerifiedBundle metadata(root / "metadata");
    if (!metadata.intact || !metadata.complete || metadata.scope != "ntfs-directories")
        throw std::runtime_error("incomplete or damaged file version metadata");
    bool complete = version.field("complete").boolean();
    std::map<std::string, std::pair<uint64_t, std::string>> expected;
    std::ifstream input(report, std::ios::binary);
    std::string line;
    while (std::getline(input, line)) {
        const auto row = JsonParser(line).parse();
        const auto& state = row.field("status").text();
        if (state != "extracted" && state != "reparse-exported") { complete = false; continue; }
        const auto& hash = row.field("sha256").text();
        if (entries) entries->push_back({row.field("volume").text(), row.field("path").text(),
            row.field("reference").text(), row.field("stream").text(), row.field("output").text(),
            hash, state == "reparse-exported"});
        if (!valid_hash(hash) || !expected.try_emplace(row.field("output").text(), row.field("bytes").number(), hash).second)
            throw std::runtime_error("duplicate or invalid version entry");
    }
    if (!input.eof() || input.bad()) throw std::runtime_error("cannot read file version report");
    if (expected.empty()) complete = false;
    // Enumerate real files. Never open paths supplied by the report.
    for (const auto& entry : fs::recursive_directory_iterator(root / "files")) {
        const auto attributes = GetFileAttributesW(entry.path().c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || attributes & FILE_ATTRIBUTE_REPARSE_POINT)
            throw std::runtime_error("unsafe version file");
        if (attributes & FILE_ATTRIBUTE_DIRECTORY || entry.path() == report) continue;
        const auto key = entry.path().lexically_relative(root / "files").generic_u8string();
        const auto it = expected.find(std::string(reinterpret_cast<const char*>(key.data()), key.size()));
        if (it == expected.end() || entry.file_size() != it->second.first || sha256_file(entry.path()) != it->second.second)
            throw std::runtime_error("unexpected or corrupted file in version");
        expected.erase(it);
    }
    if (!expected.empty()) throw std::runtime_error("missing file in version");
    return complete;
}
