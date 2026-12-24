"""Report aggregate consistency checks without printing user filenames."""
import json
from pathlib import Path
import sqlite3
import sys

index = Path(sys.argv[1]).resolve(strict=True)
with sqlite3.connect(index.as_uri() + "?mode=ro", uri=True) as db:
    db.execute("PRAGMA query_only=ON")

    def count(query):
        return db.execute(query).fetchone()[0]

    data = {name: count("SELECT count(*) FROM " + name) for name in
            ("volumes", "files", "paths", "directory_entries", "file_streams", "stream_extents",
             "unlinked_files", "unresolved_entries", "issues")}
    data.update(
        integrity=count("PRAGMA integrity_check"),
        foreign_key_errors=count("SELECT count(*) FROM pragma_foreign_key_check"),
        directories=count("SELECT count(*) FROM files WHERE is_directory=1"),
        incomplete_files=count("SELECT count(*) FROM files WHERE streams_complete=0"),
        incomplete_streams=count("SELECT count(*) FROM file_streams WHERE complete=0"),
        named_streams=count("SELECT count(*) FROM file_streams WHERE name<>''"),
        invalid_ranges=count("""SELECT count(*) FROM stream_extents
                                WHERE vcn < 0 OR lcn < 0 OR cluster_count <= 0 OR byte_length <= 0"""),
        user_files_without_paths=count("SELECT count(*) FROM unlinked_files WHERE slot>=16"),
    )
    print(json.dumps(data, indent=2))
    if data["integrity"] != "ok" or data["foreign_key_errors"] or data["invalid_ranges"]:
        sys.exit(1)
    if any(data[k] for k in ("issues", "unresolved_entries", "incomplete_files", "incomplete_streams")):
        sys.exit(2)
