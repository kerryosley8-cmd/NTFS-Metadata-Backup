#include "ntfs_index.hpp"
#include "ntfs_system.hpp"
#include "ntfs_streams.hpp"

#include <windows.h>
#include <winsqlite/winsqlite3.h>

#include <algorithm>
#include <bit>
#include <charconv>
#include <fstream>
#include <format>
#include <map>
#include <stdexcept>
#include <string_view>

namespace {
namespace fs = std::filesystem;
constexpr uint64_t slot_mask = (uint64_t{1} << 48) - 1;

uint64_t le(const Bytes& data, size_t offset, size_t width) {
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i) value |= uint64_t{data[offset + i]} << (8 * i);
    return value;
}

std::optional<uint64_t> hex_reference(const fs::path& name) {
    const auto value = name.string();
    if (value.size() != 16) return {};
    uint64_t number = 0;
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), number, 16);
    if (error != std::errc{} || end != value.data() + value.size()) return {};
    return number;
}

bool regular(const fs::path& name) { return fs::is_regular_file(fs::symlink_status(name)); }
bool directory(const fs::path& name) { return fs::is_directory(fs::symlink_status(name)); }

Bytes whole_file(const fs::path& path, size_t max_length) {
    if (!regular(path)) return {};
    const auto size = fs::file_size(path);
    if (size > max_length) return {};
    std::ifstream file(path, std::ios::binary);
    Bytes data(static_cast<size_t>(size));
    if (!file.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()))) return {};
    return data;
}

class StreamFiles {
public:
    explicit StreamFiles(const fs::path& dir) {
        if (!directory(dir)) return;
        for (const auto& entry : fs::directory_iterator(dir)) {
            const auto& path = entry.path();
            if (!regular(path) || path.extension() != L".bin") continue;
            const auto offset = path.filename() == L"resident-value.bin" ? std::optional<uint64_t>{0} : hex_reference(path.stem());
            if (!offset) continue;
            const auto length = fs::file_size(path);
            if (length > INT64_MAX || !chunks.emplace(*offset, Chunk{path, length}).second) {
                throw std::runtime_error("invalid duplicate or oversized backup chunk");
            }
        }
        uint64_t end = 0;
        for (const auto& [offset, chunk] : chunks) {
            if (offset < end || chunk.size > UINT64_MAX - offset) throw std::runtime_error("overlapping backup chunks");
            end = offset + chunk.size;
        }
    }

    Bytes read(uint64_t offset, size_t length) {
        Bytes value(length);
        for (size_t done = 0; done < length;) {
            if (offset > UINT64_MAX - done) return {};
            const auto pos = offset + done;
            auto it = chunks.upper_bound(pos);
            if (it == chunks.begin()) return {};
            --it;
            const auto inside = pos - it->first;
            const auto& chunk = it->second;
            if (inside >= chunk.size) return {};
            const auto count = static_cast<size_t>(std::min<uint64_t>(length - done, chunk.size - inside));
            if (current != &chunk) {
                file.close();
                file.clear();
                file.open(chunk.path, std::ios::binary);
                current = &chunk;
            }
            file.clear();
            file.seekg(static_cast<std::streamoff>(inside));
            if (!file.read(reinterpret_cast<char*>(value.data() + done), static_cast<std::streamsize>(count))) return {};
            done += count;
        }
        return value;
    }

private:
    struct Chunk { fs::path path; uint64_t size; };
    std::map<uint64_t, Chunk> chunks;
    const Chunk* current = nullptr;
    std::ifstream file;
};

struct Geometry { uint32_t sector; uint64_t cluster; uint64_t record; uint64_t clusters; };

std::optional<Geometry> boot_geometry(const fs::path& dir) {
    for (const auto* file : {L"primary.bin", L"backup.bin"}) {
        const auto boot = whole_file(dir / file, 4096);
        if (boot.size() < 512 || std::string_view(reinterpret_cast<const char*>(boot.data() + 3), 8) != "NTFS    " ||
            le(boot, 510, 2) != 0xaa55) continue;
        const auto sector = static_cast<uint32_t>(le(boot, 11, 2));
        if ((sector != 512 && sector != 4096) || sector != boot.size()) continue;
        const auto size = [](unsigned char value, uint64_t unit) {
            if (value >= 0xe0) return uint64_t{1} << (256 - value);
            return std::has_single_bit(value) ? unit * value : uint64_t{0};
        };
        const auto cluster = size(boot[13], sector);
        const auto record = size(boot[64], cluster);
        if (cluster >= sector && cluster <= 2 * 1024 * 1024 && record >= 512 && record <= 65536) {
            const auto sectors = le(boot, 40, 8);
            if (sectors <= uint64_t{INT64_MAX} / sector && sectors >= cluster / sector) {
                return Geometry{sector, cluster, record, sectors / (cluster / sector)};
            }
        }
    }
    return {};
}

void sql_check(int code) {
    if (code != SQLITE_OK) throw std::runtime_error(std::format("SQLite operation failed ({})", code));
}

class Database {
public:
    explicit Database(const fs::path& path) {
        const auto code = sqlite3_open16(path.c_str(), &db);
        if (code != SQLITE_OK) { sqlite3_close(db); sql_check(code); }
    }
    ~Database() { sqlite3_close(db); }
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    void exec(const char* sql) { sql_check(sqlite3_exec(db, sql, nullptr, nullptr, nullptr)); }
    bool has_rows(const char* sql) {
        sqlite3_stmt* stmt = nullptr;
        sql_check(sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr));
        const auto code = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        if (code == SQLITE_ROW) return true;
        if (code != SQLITE_DONE) sql_check(code);
        return false;
    }
    sqlite3* db = nullptr;
};

class Statement {
public:
    Statement(Database& db, const char* sql) { sql_check(sqlite3_prepare_v2(db.db, sql, -1, &stmt, nullptr)); }
    ~Statement() { sqlite3_finalize(stmt); }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    void bind(int index, std::string_view text) {
        sql_check(sqlite3_bind_text(stmt, index, text.data(), static_cast<int>(text.size()), SQLITE_TRANSIENT));
    }
    void bind(int index, std::u16string_view text) {
        sql_check(sqlite3_bind_text16(stmt, index, text.data(), static_cast<int>(text.size() * 2), SQLITE_TRANSIENT));
    }
    void bind(int index, int64_t value) { sql_check(sqlite3_bind_int64(stmt, index, value)); }
    void null(int index) { sql_check(sqlite3_bind_null(stmt, index)); }
    void blob(int index, std::u16string_view text) {
        sql_check(sqlite3_bind_blob(stmt, index, text.data(), static_cast<int>(text.size() * 2), SQLITE_TRANSIENT));
    }
    void finish() {
        const auto code = sqlite3_step(stmt);
        if (code != SQLITE_DONE) sql_check(code);
        sql_check(sqlite3_reset(stmt));
        sql_check(sqlite3_clear_bindings(stmt));
    }
    std::optional<ntfs_system::FileIdentity> identity(uint64_t slot) {
        const auto code = sqlite3_step(stmt);
        std::optional<ntfs_system::FileIdentity> result;
        if (code == SQLITE_ROW) {
            const auto sequence = static_cast<uint64_t>(sqlite3_column_int64(stmt, 0));
            result = ntfs_system::FileIdentity{slot | (sequence << 48), sqlite3_column_int(stmt, 1) != 0, {}};
        } else if (code != SQLITE_DONE) {
            sql_check(code);
        }
        sql_check(sqlite3_reset(stmt));
        sql_check(sqlite3_clear_bindings(stmt));
        return result;
    }
private:
    sqlite3_stmt* stmt = nullptr;
};

std::string ref(uint64_t value) { return std::format("{:016x}", value); }

std::string_view range_state(ntfs_streams::Range::State state) {
    using State = ntfs_streams::Range::State;
    switch (state) {
    case State::allocated: return "allocated";
    case State::sparse_zero: return "sparse-zero";
    case State::compressed_hole: return "compressed-hole";
    case State::missing: return "missing";
    }
    throw std::runtime_error("unexpected data range state");
}

class StreamIndex {
public:
    explicit StreamIndex(Database& db, std::string_view volume, uint64_t cluster)
        : db(db), volume(volume), cluster(cluster),
          stream(db, "INSERT INTO file_streams (volume, reference, name, name_utf16, resident, flags, compression_unit, sparse, compressed, encrypted, "
             "allocated_bytes, logical_bytes, initialized_bytes, declared_physical_bytes, resident_record, resident_offset, complete) "
             "VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)"),
          extent(db, "INSERT INTO stream_extents (stream_id, vcn, lcn, cluster_count, stream_offset, volume_offset, byte_length, state, source_record) "
             "VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)"),
          status(db, "UPDATE files SET streams_complete=?3 WHERE volume=?1 AND reference=?2") {}

    void save(uint64_t reference, const ntfs_streams::FileStreams& file) {
        const auto file_ref = ref(reference);
        for (const auto& item : file.streams) {
            stream.bind(1, volume);
            stream.bind(2, file_ref);
            stream.bind(3, item.name);
            stream.blob(4, item.name);
            stream.bind(5, item.resident);
            stream.bind(6, item.flags);
            stream.bind(7, item.compression_unit);
            const auto sparse = (item.flags & 0x8000) != 0 || std::ranges::any_of(item.ranges, [](const auto& run) {
                return run.state == ntfs_streams::Range::State::sparse_zero;
            });
            stream.bind(8, sparse);
            stream.bind(9, (item.flags & 0xff) != 0);
            stream.bind(10, (item.flags & 0x4000) != 0);
            nullable(stream, 11, item.allocated);
            nullable(stream, 12, item.logical);
            nullable(stream, 13, item.initialized);
            nullable(stream, 14, item.physical);
            if (item.resident_record) stream.bind(15, ref(*item.resident_record));
            else stream.null(15);
            nullable(stream, 16, item.resident_offset);
            stream.bind(17, item.complete);
            stream.finish();
            const auto id = sqlite3_last_insert_rowid(db.db);
            for (const auto& run : item.ranges) {
                extent.bind(1, id);
                extent.bind(2, static_cast<int64_t>(run.vcn));
                nullable(extent, 3, run.lcn);
                extent.bind(4, static_cast<int64_t>(run.clusters));
                extent.bind(5, static_cast<int64_t>(run.vcn * cluster));
                if (run.lcn) extent.bind(6, static_cast<int64_t>(*run.lcn * cluster));
                else extent.null(6);
                extent.bind(7, static_cast<int64_t>(run.clusters * cluster));
                extent.bind(8, range_state(run.state));
                if (run.record_reference) extent.bind(9, ref(*run.record_reference));
                else extent.null(9);
                extent.finish();
            }
        }
        status.bind(1, volume);
        status.bind(2, file_ref);
        status.bind(3, file.issues.empty());
        status.finish();
    }

private:
    static void nullable(Statement& row, int field, std::optional<uint64_t> value) {
        if (value) row.bind(field, static_cast<int64_t>(*value));
        else row.null(field);
    }
    Database& db;
    std::string_view volume;
    uint64_t cluster;
    Statement stream;
    Statement extent;
    Statement status;
};

bool index_volume(Database& db, const fs::path& volume_dir) {
    const auto volume = volume_dir.filename().string();
    Statement store_volume(db, "INSERT INTO volumes (volume) VALUES (?1)");
    store_volume.bind(1, volume);
    store_volume.finish();
    Statement problem(db, "INSERT INTO issues (volume, object, message) VALUES (?1, ?2, ?3)");
    bool complete = true;
    const auto issue = [&](std::string_view object, std::string_view message) {
        complete = false;
        problem.bind(1, volume);
        problem.bind(2, object);
        problem.bind(3, message);
        problem.finish();
    };
    const auto geometry = boot_geometry(volume_dir / "boot");
    if (!geometry) {
        issue("boot", "no usable NTFS boot copy");
        return false;
    }

    StreamFiles mft(volume_dir / "mft/data");
    StreamFiles in_use(volume_dir / "mft/bitmap");
    const ntfs_streams::Geometry storage{geometry->cluster, geometry->clusters};
    const auto read_record = [&](uint64_t slot) {
        const auto byte = in_use.read(slot / 8, 1);
        if (byte.empty() || !(byte[0] & (1u << (slot % 8))) || slot > UINT64_MAX / geometry->record) return Bytes{};
        return mft.read(slot * geometry->record, static_cast<size_t>(geometry->record));
    };
    Statement store_record(db, "INSERT INTO files (volume, reference, slot, sequence, is_directory, "
        "created_filetime, modified_filetime, mft_changed_filetime, accessed_filetime, attributes) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)");
    const auto save_identity = [&](uint64_t slot, Bytes data) {
        const auto identity = ntfs_system::file_identity(std::move(data), slot);
        if (identity) {
            store_record.bind(1, volume);
            store_record.bind(2, ref(identity->reference));
            store_record.bind(3, static_cast<int64_t>(slot));
            store_record.bind(4, static_cast<int64_t>(identity->reference >> 48));
            store_record.bind(5, static_cast<int64_t>(identity->directory));
            if (identity->standard) {
                const auto& s = *identity->standard;
                store_record.bind(6, std::bit_cast<int64_t>(s.created));
                store_record.bind(7, std::bit_cast<int64_t>(s.modified));
                store_record.bind(8, std::bit_cast<int64_t>(s.mft_changed));
                store_record.bind(9, std::bit_cast<int64_t>(s.accessed));
                store_record.bind(10, static_cast<int64_t>(s.attributes));
            } else {
                for (int i = 6; i <= 10; ++i) store_record.null(i);
            }
            store_record.finish();
        }
        return identity;
    };
    auto initialized = ntfs_streams::mft_initialized(read_record(0), storage);
    if (!initialized) initialized = ntfs_streams::mft_initialized(
        whole_file(volume_dir / "mft/records/0-mirror.bin", 65536), storage);
    if (!initialized || *initialized % geometry->record != 0 || *initialized / geometry->record > slot_mask + 1) {
        issue("$MFT", "initialized MFT range unavailable for file stream enumeration");
    } else {
        StreamIndex stream_index(db, volume, geometry->cluster);
        const auto slots = *initialized / geometry->record;
        constexpr uint64_t batch_slots = 4096;
        for (uint64_t first = 0; first < slots; first += batch_slots) {
            const auto count = std::min(batch_slots, slots - first);
            const auto bits = in_use.read(first / 8, static_cast<size_t>((count + 7) / 8));
            if (bits.empty()) {
                issue("$MFT::$BITMAP", std::format("unreadable allocation bits for slots {} through {}", first, first + count - 1));
                continue;
            }
            for (uint64_t i = 0; i < count; ++i) {
                if (!(bits[i / 8] & (1u << (i % 8)))) continue;
                const auto slot = first + i;
                auto record = mft.read(slot * geometry->record, static_cast<size_t>(geometry->record));
                auto fixed = record;
                const auto header = ntfs_system::fix_file_record(fixed, slot);
                if (!header) {
                    issue(std::format("MFT slot {}", slot), "in-use record failed validation");
                    continue;
                }
                if (header->base_reference != 0) continue;
                if (!save_identity(slot, record)) continue;
                const auto reference = ref(header->reference);
                std::optional<StreamFiles> attr_list;
                const auto file = ntfs_streams::read_file(std::move(record), slot, storage, read_record,
                    [&](uint64_t offset, size_t length) {
                        if (!attr_list) {
                            const auto path = volume_dir / "file-attribute-lists" / reference;
                            attr_list.emplace(slot == 0 && !directory(path) ? volume_dir / "mft/attribute-list" : path);
                        }
                        return attr_list->read(offset, length);
                    });
                stream_index.save(header->reference, file);
                for (const auto& stream_issue : file.issues) issue(reference, stream_issue);
            }
        }
    }
    Statement find_identity(db, "SELECT sequence,is_directory FROM files WHERE volume=?1 AND slot=?2");
    const auto lookup = [&](uint64_t slot) {
        find_identity.bind(1, volume);
        find_identity.bind(2, static_cast<int64_t>(slot));
        const auto identity = find_identity.identity(slot);
        return identity ? identity : save_identity(slot, read_record(slot));
    };
    const auto root = lookup(5);
    if (root && root->directory) {
        Statement update(db, "UPDATE volumes SET root_reference=?2 WHERE volume=?1");
        update.bind(1, volume);
        update.bind(2, ref(root->reference));
        update.finish();
    } else {
        issue("root", "root directory file reference could not be validated");
    }

    Statement store_entry(db, "INSERT OR IGNORE INTO directory_entries (volume, owner, parent, reference, namespace, name, name_utf16, status) "
                              "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)");
    bool root_seen = false;
    for (const auto& item : fs::directory_iterator(volume_dir / "directories")) {
        const auto dir = item.path();
        if (!directory(dir)) continue;
        const auto owner = hex_reference(dir.filename());
        if (!owner) continue;
        const auto owner_ref = ref(*owner);
        const auto identity = lookup(*owner & slot_mask);
        const bool valid_owner = identity && identity->directory && identity->reference == *owner;
        if (root && *owner == root->reference) root_seen = true;
        if (!valid_owner) issue(owner_ref, "directory owner could not be validated");
        auto root_value = whole_file(dir / "root/resident-value.bin", 65536);
        StreamFiles allocation(dir / "allocation");
        StreamFiles bitmap(dir / "bitmap");
        const auto why = ntfs_system::walk_directory(root_value, geometry->cluster, geometry->sector,
            [&](uint64_t offset, size_t size) { return allocation.read(offset, size); },
            [&](uint64_t offset, size_t size) { return bitmap.read(offset, size); },
            [&](const ntfs_system::DirectoryNode& node, std::optional<uint64_t>) {
                for (const auto& entry : node.entries) {
                    const auto target = lookup(entry.reference & slot_mask);
                    std::string_view status = "valid";
                    if (!valid_owner || entry.parent != *owner) status = "parent-mismatch";
                    else if (!target) status = "target-unavailable";
                    else if (target->reference != entry.reference) status = "sequence-mismatch";
                    else if (entry.name == u"." && entry.reference == entry.parent && (entry.reference & slot_mask) == 5) status = "root-alias";
                    else if (entry.name == u"." || entry.name == u".." ||
                            entry.name.find_first_of(std::u16string_view(u"/\\\0", 3)) != std::u16string::npos) status = "invalid-name";
                    if (status != "valid" && status != "root-alias") complete = false;
                    store_entry.bind(1, volume);
                    store_entry.bind(2, owner_ref);
                    store_entry.bind(3, ref(entry.parent));
                    store_entry.bind(4, ref(entry.reference));
                    store_entry.bind(5, entry.name_space);
                    store_entry.bind(6, entry.name);
                    store_entry.blob(7, entry.name);
                    store_entry.bind(8, status);
                    store_entry.finish();
                }
            });
        if (!why.empty()) issue(owner_ref, why);
    }
    if (root && !root_seen) issue("root", "root directory index was not captured");
    return complete;
}

constexpr const char* schema = R"SQL(
    PRAGMA foreign_keys = ON;
    PRAGMA user_version = 2;
    BEGIN IMMEDIATE;
    CREATE TABLE volumes (volume TEXT PRIMARY KEY NOT NULL, root_reference TEXT);
    CREATE TABLE files (volume TEXT NOT NULL REFERENCES volumes, reference TEXT NOT NULL, slot INTEGER NOT NULL,
        sequence INTEGER NOT NULL, is_directory INTEGER NOT NULL, created_filetime INTEGER, modified_filetime INTEGER,
        mft_changed_filetime INTEGER, accessed_filetime INTEGER, attributes INTEGER, streams_complete INTEGER,
        PRIMARY KEY (volume, reference), UNIQUE (volume, slot));
    CREATE TABLE file_streams (id INTEGER PRIMARY KEY, volume TEXT NOT NULL, reference TEXT NOT NULL,
        name TEXT NOT NULL, name_utf16 BLOB NOT NULL, resident INTEGER NOT NULL, flags INTEGER NOT NULL,
        compression_unit INTEGER NOT NULL, sparse INTEGER NOT NULL, compressed INTEGER NOT NULL, encrypted INTEGER NOT NULL,
        allocated_bytes INTEGER, logical_bytes INTEGER, initialized_bytes INTEGER, declared_physical_bytes INTEGER,
        resident_record TEXT, resident_offset INTEGER, complete INTEGER NOT NULL,
        FOREIGN KEY (volume, reference) REFERENCES files, UNIQUE (volume, reference, name_utf16));
    CREATE TABLE stream_extents (stream_id INTEGER NOT NULL REFERENCES file_streams, vcn INTEGER NOT NULL,
        lcn INTEGER, cluster_count INTEGER NOT NULL, stream_offset INTEGER NOT NULL, volume_offset INTEGER,
        byte_length INTEGER NOT NULL, state TEXT NOT NULL, source_record TEXT, PRIMARY KEY (stream_id, vcn));
    CREATE TABLE directory_entries (id INTEGER PRIMARY KEY, volume TEXT NOT NULL REFERENCES volumes,
        owner TEXT NOT NULL, parent TEXT NOT NULL, reference TEXT NOT NULL, namespace INTEGER NOT NULL,
        name TEXT NOT NULL, name_utf16 BLOB NOT NULL, status TEXT NOT NULL,
        UNIQUE (volume, owner, parent, reference, namespace, name_utf16));
    CREATE TABLE issues (volume TEXT NOT NULL REFERENCES volumes, object TEXT NOT NULL, message TEXT NOT NULL);
    CREATE TABLE paths (volume TEXT NOT NULL REFERENCES volumes, path TEXT NOT NULL,
        reference TEXT NOT NULL, entry_id INTEGER REFERENCES directory_entries(id));
    CREATE INDEX entry_parent ON directory_entries (volume, parent, status, namespace);
)SQL";

constexpr const char* derive_paths = R"SQL(
    CREATE TEMP TABLE ambiguous_directory AS
        SELECT e.volume, e.reference FROM directory_entries e JOIN files f USING (volume, reference)
        WHERE e.status='valid' AND e.namespace<>2 AND f.is_directory=1
        GROUP BY e.volume, e.reference HAVING count(*)>1;
    CREATE INDEX ambiguous_directory_reference ON ambiguous_directory (volume, reference);
    WITH RECURSIVE reachable(volume, reference, path, ancestors, entry_id) AS (
        SELECT volume, root_reference, '/', '/' || root_reference || '/', NULL
        FROM volumes WHERE root_reference IS NOT NULL
        UNION ALL
        SELECT e.volume, e.reference, r.path || CASE WHEN r.path='/' THEN '' ELSE '/' END || e.name,
            r.ancestors || e.reference || '/', e.id
        FROM reachable r JOIN directory_entries e ON e.volume=r.volume AND e.parent=r.reference
        JOIN files p ON p.volume=r.volume AND p.reference=r.reference AND p.is_directory=1
        WHERE e.status='valid' AND e.namespace<>2 AND instr(r.ancestors, '/' || e.reference || '/')=0
        AND length(r.path) + length(e.name) < 32768
        AND NOT EXISTS (SELECT 1 FROM ambiguous_directory a WHERE a.volume=e.volume AND a.reference=e.reference)
    )
    INSERT INTO paths SELECT volume, path, reference, entry_id FROM reachable;
    CREATE INDEX path_name ON paths (volume, path);
    CREATE INDEX path_entry ON paths (entry_id);
    CREATE INDEX path_reference ON paths (volume, reference);
    CREATE VIEW unresolved_entries AS SELECT e.*, CASE WHEN e.status='valid' THEN 'unrooted-parent-chain'
        ELSE e.status END AS reason FROM directory_entries e
        WHERE e.status NOT IN ('root-alias') AND e.namespace<>2
        AND NOT EXISTS (SELECT 1 FROM paths p WHERE p.entry_id=e.id);
    CREATE VIEW unlinked_files AS SELECT f.* FROM files f WHERE NOT EXISTS
        (SELECT 1 FROM paths p WHERE p.volume=f.volume AND p.reference=f.reference);
    COMMIT;
)SQL";
} // namespace

bool generate_ntfs_index(const fs::path& bundle, const fs::path& output, bool audit) {
    if (!regular(bundle / "manifest.json") || !directory(bundle / "volumes")) {
        throw std::runtime_error("bundle has no NTFS volume data");
    }
    auto staging = output;
    staging += L".partial";
    if (fs::exists(fs::symlink_status(output)) || !fs::create_directory(staging)) {
        throw std::runtime_error("index destination or its .partial directory already exists");
    }
    const auto temp = staging / "files.sqlite";
    bool complete = true;
    size_t volumes = 0;
    {
        // The CLI owns one SQLite operation at a time. Keep sort spill files
        // beside the index even when the system TEMP is inaccessible.
        const auto scratch = fs::absolute(staging);
        sql_check(sqlite3_win32_set_directory16(SQLITE_WIN32_TEMP_DIRECTORY_TYPE, scratch.c_str()));
        struct ResetTemp {
            ~ResetTemp() { sqlite3_win32_set_directory16(SQLITE_WIN32_TEMP_DIRECTORY_TYPE, nullptr); }
        } reset_temp;
        Database db(temp);
        db.exec(schema);
        for (const auto& item : fs::directory_iterator(bundle / "volumes")) {
            if (!directory(item.path()) || !directory(item.path() / "directories")) continue;
            complete = index_volume(db, item.path()) && complete;
            ++volumes;
        }
        if (!volumes) throw std::runtime_error("bundle has no captured directory indexes");
        db.exec(derive_paths);
        if (db.has_rows("SELECT 1 FROM unresolved_entries LIMIT 1")) complete = false;
        if (audit && (db.has_rows("SELECT 1 FROM unlinked_files WHERE slot>=16 LIMIT 1") ||
            db.has_rows("SELECT 1 FROM file_streams WHERE complete=0 LIMIT 1") ||
            db.has_rows("SELECT 1 FROM files WHERE streams_complete=0 LIMIT 1") ||
            db.has_rows("PRAGMA foreign_key_check") ||
            db.has_rows("SELECT 1 FROM pragma_integrity_check WHERE integrity_check<>'ok' LIMIT 1"))) complete = false;
    }
    if (!MoveFileExW(temp.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH)) {
        throw std::runtime_error("could not publish SQLite index");
    }
    fs::remove(staging);
    return complete;
}
