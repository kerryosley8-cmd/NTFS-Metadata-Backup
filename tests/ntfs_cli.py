import contextlib
import ctypes
import hashlib
import json
import msvcrt
import sqlite3
import struct
import subprocess
import unittest
from ctypes import wintypes

from layout_cli import EXE, CliFixture, mbr_entry


CLUSTER = 4096
RECORD = 1024
PARTITION = 16
PRIMARY_LCN = 8
MIRROR_LCN = 32
SERIAL = 0x1223344556677889


def resident(kind, attr_id, value, name=""):
    named = name.encode("utf-16le")
    payload = (24 + len(named) + 7) // 8 * 8
    record = bytearray((payload + len(value) + 7) // 8 * 8)
    struct.pack_into("<IIBBHHHIH", record, 0, kind, len(record), 0, len(named) // 2,
                     24 if named else 0, 0, attr_id, len(value), payload)
    record[24:24 + len(named)] = named
    record[payload:payload + len(value)] = value
    return record


def nonresident(kind, attr_id, vcn, lcns, total_clusters=0, initialized=None, name="", sparse_flag=False,
                compression_unit=0, data_flags=0):
    mapping = bytearray()
    previous_lcn = 0
    for lcn, length in lcns:
        count = length.to_bytes((length.bit_length() + 7) // 8, "little")
        delta = b""
        if lcn is not None:
            difference = lcn - previous_lcn
            delta = difference.to_bytes((difference.bit_length() + 8) // 8, "little", signed=True)
            previous_lcn = lcn
        mapping += bytes([len(count) | (len(delta) << 4)]) + count + delta
    mapping.append(0)
    flags = data_flags | (0x8000 if sparse_flag else 0)
    header = 72 if flags & 0x80FF and vcn == 0 else 64
    named = name.encode("utf-16le")
    payload = (header + len(named) + 7) // 8 * 8
    record = bytearray((payload + len(mapping) + 7) // 8 * 8)
    allocation = total_clusters * CLUSTER
    struct.pack_into("<IIBBHHHQQHHIQQQ", record, 0, kind, len(record), 1, len(named) // 2,
                     header if named else 0, flags, attr_id,
                     vcn, vcn + sum(count for _, count in lcns) - 1, payload, compression_unit, 0, allocation,
                     allocation, allocation if initialized is None else initialized)
    if header == 72:
        struct.pack_into("<Q", record, 64, sum(count for lcn, count in lcns if lcn is not None) * CLUSTER)
    record[header:header + len(named)] = named
    record[payload:payload + len(mapping)] = mapping
    return record


def list_entry(kind, vcn, slot, attr_id, sequence=None, name=""):
    sequence = slot + 1 if sequence is None else sequence
    named = name.encode("utf-16le")
    length = (26 + len(named) + 7) // 8 * 8
    return (struct.pack("<IHBBQQH", kind, length, len(named) // 2, 26 if named else 0, vcn,
                        (sequence << 48) | slot, attr_id) + named).ljust(length, b"\0")


def file_record(slot, attrs, base=0, flags=1):
    data = bytearray(RECORD)
    first = 56
    body = b"".join(attrs) + b"\xff" * 4
    struct.pack_into("<4sHHQHHHHIIQHHI", data, 0, b"FILE", 48, 3, 0, slot + 1, 1, first, flags,
                     first + len(body), RECORD, base, 0, 0, slot)
    data[first:first + len(body)] = body
    data[48:54] = b"\x12\x34" + data[510:512] + data[1022:1024]
    data[510:512] = data[1022:1024] = b"\x12\x34"
    return data


def image_with_mft(sector, *, mode=None, nonresident_list=False, system_core=False):
    count = 64 * CLUSTER // sector
    image = bytearray((PARTITION + count + 1) * sector)
    mbr_entry(image, 0, 0, 7, PARTITION, count + 1)
    start = PARTITION * sector
    boot = bytearray(sector)
    boot[0:11] = b"\xeb\x52\x90NTFS    "
    struct.pack_into("<HB", boot, 11, sector, CLUSTER // sector)
    struct.pack_into("<QQQb3xb3xQ", boot, 40, count, PRIMARY_LCN, MIRROR_LCN, -10, 1, SERIAL)
    boot[510:512] = b"\x55\xaa"
    image[start:start + sector] = boot
    image[start + count * sector:start + (count + 1) * sector] = boot
    if mode == "backup-boot-conflict":
        image[start + count * sector + 72] ^= 1
    if mode == "primary-boot":
        image[start + 3] ^= 1

    ls = list_entry(0x80, 0, 0, 3) + list_entry(0x80, 2, 4, 0)
    ls += list_entry(0x80, 3, 9, 0, 99 if mode == "bad-extension-reference" else None)
    ls += list_entry(0xB0, 0, 0, 5)
    if nonresident_list:
        attributes = nonresident(0x20, 1, 0, [(26, 1)], 1, len(ls))
        struct.pack_into("<Q", attributes, 48, len(ls))
        image[start + 26 * CLUSTER:start + 26 * CLUSTER + len(ls)] = ls
    else:
        attributes = resident(0x20, 1, ls)
    record_0 = file_record(0, [attributes, nonresident(0x80, 3, 0, [(PRIMARY_LCN, 2)], 4),
                               resident(0xB0, 5, b"\x93\x02\0\0\0\0\0\0")])
    record_1 = file_record(1, [nonresident(0x80, 1, 0, [(MIRROR_LCN, 1)], 1)])
    record_4 = file_record(4, [nonresident(0x80, 2, 2, [(23, 1)])], base=1 << 48)
    record_7 = file_record(7, [nonresident(0x80, 1, 0, [(0, 2)], 2)])
    record_9 = file_record(9, [nonresident(0x80, 1, 3, [(5, 1)])], base=1 << 48)

    def place(lcn, slot, data):
        offset = start + lcn * CLUSTER + slot * RECORD
        image[offset:offset + len(data)] = data

    place(PRIMARY_LCN, 0, record_0)
    place(PRIMARY_LCN, 1, record_1)
    place(PRIMARY_LCN, 4, record_4)
    place(PRIMARY_LCN, 7, record_7)
    place(MIRROR_LCN, 0, record_0)
    place(MIRROR_LCN, 1, record_1)
    place(23, 1, record_9)
    if mode in {"primary-usa", "both-usa"}:
        image[start + PRIMARY_LCN * CLUSTER + 510] ^= 1
    if mode == "both-usa":
        image[start + MIRROR_LCN * CLUSTER + 510] ^= 1
    if system_core:
        primary_offset = start + PRIMARY_LCN * CLUSTER
        image[primary_offset:primary_offset + 4 * CLUSTER] = bytes(4 * CLUSTER)
        record_0 = file_record(0, [nonresident(0x80, 3, 0, [(PRIMARY_LCN, 4)], 4),
                                   resident(0xB0, 5, b"\xff\xff")])
        place(PRIMARY_LCN, 0, record_0)
        place(MIRROR_LCN, 0, record_0)
        place(PRIMARY_LCN, 1, record_1)
        place(PRIMARY_LCN, 2, file_record(2, [nonresident(0x80, 1, 0, [(40, 2)], 2)]))
        place(PRIMARY_LCN, 3, file_record(3, [resident(0x60, 1, "测试卷".encode("utf-16le")),
                                             resident(0x70, 2, struct.pack("<QBBH", 0, 3, 1, 1))]))
        place(PRIMARY_LCN, 4, file_record(4, [resident(0x80, 1, b"definition fixture")]))
        bitmap = b"\xff" * (1 if mode == "short-bitmap" else 8)
        place(PRIMARY_LCN, 6, file_record(6, [resident(0x80, 1, bitmap)]))
        place(PRIMARY_LCN, 7, record_7)
        place(PRIMARY_LCN, 10, file_record(10, [nonresident(0x80, 1, 0, [(43, 1)], 1)]))
        place(40, 0, b"RSTR" + bytes(4092))
        if mode == "bad-attrdef":
            image[primary_offset + 4 * RECORD + 510] ^= 1
    return image


def add_named_system(image, total_clusters=64, wrong_extension=False, missing_index_bitmap=False, sector=512):
    start = PARTITION * sector
    mft = start + PRIMARY_LCN * CLUSTER

    def place_record(slot, record):
        image[mft + slot * RECORD:mft + (slot + 1) * RECORD] = record

    place_record(8, file_record(8, [resident(0x80, 1, b""),
        nonresident(0x80, 2, 0, [(None, 52), (52, 1), (None, total_clusters - 53)], total_clusters,
                    name="$Bad", sparse_flag=total_clusters == 64)]))
    ls = list_entry(0x80, 0, 9, 2, name="$SDS") + list_entry(0x80, 1, 12, 1, name="$SDS")
    index_root = bytearray(32)
    index_root[28] = 1
    attributes = [resident(0x20, 1, ls), nonresident(0x80, 2, 0, [(45, 1)], 2, name="$SDS"),
                  resident(0x90, 3, index_root, name="$SDH"), resident(0x90, 4, bytes(32), name="$SII"),
                  nonresident(0xA0, 5, 0, [(46, 1)], 1, name="$SDH")]
    if not missing_index_bitmap:
        attributes.append(resident(0xB0, 6, b"\x01", name="$SDH"))
    place_record(9, file_record(9, attributes))
    place_record(12, file_record(12, [nonresident(0x80, 1, 1, [(47, 1)],
                  name="$Bad" if wrong_extension else "$SDS")], base=(10 << 48) | 9))
    image[start + 52 * CLUSTER] = 0x57
    image[start + 47 * CLUSTER] = 0xAA


def mark_sparse(file):
    device_io = ctypes.WinDLL("kernel32", use_last_error=True).DeviceIoControl
    device_io.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                          ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    device_io.restype = wintypes.BOOL
    used = wintypes.DWORD()
    if not device_io(msvcrt.get_osfhandle(file.fileno()), 0x900C4, None, 0, None, 0, ctypes.byref(used), None):
        raise ctypes.WinError(ctypes.get_last_error())


def protected_page(data, usa_offset):
    marker = b"\x12\x34"
    sectors = len(data) // 512
    struct.pack_into("<HH", data, 4, usa_offset, sectors + 1)
    data[usa_offset:usa_offset + 2] = marker
    for index in range(1, sectors + 1):
        tail = index * 512 - 2
        data[usa_offset + 2 * index:usa_offset + 2 * index + 2] = data[tail:tail + 2]
        data[tail:tail + 2] = marker
    return data


def directory_entry(name, reference, parent):
    key = bytearray(66) + name.encode("utf-16le")
    struct.pack_into("<Q", key, 0, parent)
    key[64] = len(name)
    key[65] = 1
    size = (16 + len(key) + 7) // 8 * 8
    return (struct.pack("<QHHI", reference, size, len(key), 0) + key).ljust(size, b"\0")


def add_extended_system(image, *, external=False, bad_reference=False, bad_primary=False, bad_bitmap=False, bad_usa=False,
                        sector=512):
    start = PARTITION * sector
    mft = start + PRIMARY_LCN * CLUSTER

    def place_record(slot, record):
        image[mft + slot * RECORD:mft + (slot + 1) * RECORD] = record

    record_0 = file_record(0, [nonresident(0x80, 3, 0, [(PRIMARY_LCN, 8)], 8),
                              resident(0xB0, 5, b"\xff" * 4)])
    place_record(0, record_0)
    mirror = start + MIRROR_LCN * CLUSTER
    image[mirror:mirror + RECORD] = record_0
    parent = (12 << 48) | 11
    child_entries = (directory_entry("$ObjId", ((99 if bad_reference else 25) << 48) | 24, parent)
                     + directory_entry("$UsnJrnl", (26 << 48) | 25, parent)
                     + struct.pack("<QHHI", 0, 16, 0, 2))
    prefix = struct.pack("<III4x", 0x30, 1, CLUSTER)
    if external:
        end_node = struct.pack("<QHHIQ", 0, 24, 0, 3, 0)
        root = prefix + struct.pack("<IIIB3x", 16, 40, 40, 1) + end_node
        indx = bytearray(CLUSTER)
        struct.pack_into("<4s", indx, 0, b"INDX")
        struct.pack_into("<III", indx, 24, 40, 40 + len(child_entries), CLUSTER - 24)
        indx[64:64 + len(child_entries)] = child_entries
        page_start = start + 55 * CLUSTER
        image[page_start:page_start + CLUSTER] = protected_page(indx, 40)
        attrs = [resident(0x90, 1, root, "$I30"), nonresident(0xA0, 2, 0, [(55, 1)], 1, name="$I30"),
                 resident(0xB0, 3, b"\x00" if bad_bitmap else b"\x01", "$I30")]
    else:
        used = 16 + len(child_entries)
        root = prefix + struct.pack("<III4x", 16, used, used) + child_entries
        attrs = [resident(0x90, 1, root, "$I30")]
    place_record(11, file_record(11, attrs, flags=3))
    place_record(24, file_record(24, [resident(0x90, 1, bytes(32), "$O")]))
    place_record(25, file_record(25, [resident(0x80, 1, bytes(32), "$Max"),
        nonresident(0x80, 2, 0, [(None, 2), (56, 1)], 3, name="$J", sparse_flag=True, compression_unit=4)]))
    for page in (0, 1):
        data = bytearray(CLUSTER)
        struct.pack_into("<4s12xIIHHH", data, 0, b"RSTR", CLUSTER, CLUSTER, 72, 0, 2)
        protected_page(data, 32)
        if page == 0 and bad_primary:
            data[16] = 1  # Lose the primary size, forcing secondary discovery.
        if page == 0 and bad_usa:
            data[510] ^= 1
        position = start + (40 + page) * CLUSTER
        image[position:position + CLUSTER] = data


def add_directory_tree(image, sector, broken_index=False, index_faults=False, extra_link=False):
    start = PARTITION * sector
    mft = start + PRIMARY_LCN * CLUSTER

    def place(slot, data):
        image[mft + slot * RECORD:mft + (slot + 1) * RECORD] = data

    used_slots = list(range(13)) + [24, 25, 26, 27]
    if index_faults:
        used_slots.extend((28, 29))
    bitmap = sum(1 << n for n in used_slots).to_bytes(4, "little")
    record_0 = file_record(0, [nonresident(0x80, 3, 0, [(PRIMARY_LCN, 8)], 8), resident(0xB0, 5, bitmap)])
    place(0, record_0)
    mirror = start + MIRROR_LCN * CLUSTER
    image[mirror:mirror + RECORD] = record_0
    header = struct.pack("<III4x", 0x30, 1, CLUSTER)
    def resident_root(children):
        children += struct.pack("<QHHI", 0, 16, 0, 2)
        size = 16 + len(children)
        return header + struct.pack("<III4x", 16, size, size) + children

    child = directory_entry("目录", (27 << 48) | 26, (6 << 48) | 5)
    child += directory_entry("$Extend", (12 << 48) | 11, (6 << 48) | 5)
    if extra_link:
        child += directory_entry("根链接.txt", (28 << 48) | 27, (6 << 48) | 5)
    if index_faults:
        child += directory_entry("过期引用.txt", (99 << 48) | 27, (6 << 48) | 5)
        child += directory_entry("错误父引用.txt", (28 << 48) | 27, (99 << 48) | 5)
        for slot, target in ((28, 29), (29, 28)):
            loop = directory_entry(f"cycle-{target}", ((target + 1) << 48) | target, ((slot + 1) << 48) | slot)
            place(slot, file_record(slot, [resident(0x90, 1, resident_root(loop), "$I30")], flags=3))
    root = resident_root(child)
    place(5, file_record(5, [resident(0x90, 1, root, "$I30")], flags=3))

    root = header + struct.pack("<IIIB3xQHHIQ", 16, 40, 40, 1, 0, 24, 0, 3, 0)
    place(26, file_record(26, [resident(0x90, 1, root, "$I30"),
        nonresident(0xA0, 2, 0, [(60, 1)], 1, name="$I30"), resident(0xB0, 3, b"\x01", "$I30")], flags=3))
    place(27, file_record(27, [resident(0x10, 1, struct.pack("<QQQQI", 100, 200, 300, 400, 0x20))]))
    block = bytearray(CLUSTER)
    child = directory_entry("内容.txt", (28 << 48) | 27, (27 << 48) | 26) + struct.pack("<QHHI", 0, 16, 0, 2)
    struct.pack_into("<4s20xIII", block, 0, b"INDX", 40, 40 + len(child), CLUSTER - 24)
    block[64:64 + len(child)] = child
    protected_page(block, 40)
    if broken_index:
        block[510] ^= 1
    position = start + 60 * CLUSTER
    image[position:position + CLUSTER] = block


def add_file_streams(image, external_list, stale_extension=False):
    volume = PARTITION * 512
    mft = volume + PRIMARY_LCN * CLUSTER

    def place(slot, data):
        start = mft + slot * RECORD
        image[start:start + RECORD] = data

    live = list(range(13)) + [24, 25, 26, 27, 30, 31]
    bitmap = sum(1 << n for n in live).to_bytes(4, "little")
    record_0 = file_record(0, [nonresident(0x80, 3, 0, [(PRIMARY_LCN, 8)], 8), resident(0xB0, 5, bitmap)])
    place(0, record_0)
    mirror = volume + MIRROR_LCN * CLUSTER
    image[mirror:mirror + RECORD] = record_0

    entries = (list_entry(0x80, 0, 27, 1)
               + list_entry(0x80, 0, 27, 2, name="分片")
               + list_entry(0x80, 1, 30, 0, 85 if stale_extension else None, name="分片")
               + list_entry(0x80, 0, 30, 3, name="扩展"))
    if external_list:
        attr_list = nonresident(0x20, 4, 0, [(59, 1)], 1, initialized=len(entries))
        struct.pack_into("<Q", attr_list, 48, len(entries))
        image[volume + 59 * CLUSTER:volume + 59 * CLUSTER + len(entries)] = entries
    else:
        attr_list = resident(0x20, 4, entries)
    place(27, file_record(27, [attr_list, resident(0x80, 1, b"small"),
        nonresident(0x80, 2, 0, [(61, 1)], 2, initialized=7000, name="分片")]))
    place(30, file_record(30, [nonresident(0x80, 5, 1, [(62, 1)], name="分片"),
        resident(0x80, 3, b"extended", name="扩展")], base=(28 << 48) | 27))
    place(31, file_record(31, [nonresident(0x80, 1, 0, [(None, 1), (53, 1)], 2, sparse_flag=True),
        nonresident(0x80, 2, 0, [(54, 1), (None, 15)], 16, name="compressed", data_flags=1, compression_unit=4),
        nonresident(0x80, 3, 0, [(57, 1), (35, 1)], 2, name="encrypted", data_flags=0x4000)]))


class NtfsCliTest(CliFixture):
    def metadata(self, sector=512, expected=0, scope=None):
        scope_args = () if scope is None else ("--scope", scope)
        return self.run_cli("backup", "--sector-size", str(sector), "--dest", self.bundle,
                            "--partition-start", str(PARTITION), *scope_args, expected=expected)

    def report(self):
        return self.read_json(f"volumes/lba-{PARTITION}/volume.json")

    def test_fragmented_mft_with_resident_and_nonresident_lists(self):
        for sector, nonresident_list in ((512, False), (4096, True)):
            with self.subTest(sector=sector, nonresident_list=nonresident_list):
                self.bundle = self.root / str(sector)
                image = image_with_mft(sector, nonresident_list=nonresident_list)
                self.image.write_bytes(image)
                self.metadata(sector)
                volume = self.report()
                self.assertEqual(volume["record_size"], RECORD)
                self.assertEqual(volume["serial"], f"{SERIAL:016x}")
                mft = next(stream for stream in volume["streams"] if stream["name"] == "$MFT::$DATA")
                self.assertTrue(mft["complete"])
                self.assertEqual(mft["allocated"], CLUSTER * 4)
                self.assertFalse(self.read_json("manifest.json")["ntfs_baseline"])
                extents = [json.loads(line) for line in (self.bundle / "extents.jsonl").read_text().splitlines()]
                mft_segments = {}
                for item in extents:
                    value = (self.bundle / item["path"]).read_bytes()
                    self.assertEqual(hashlib.sha256(value).hexdigest(), item["sha256"])
                    if item["state"] == "read":
                        start = item["disk_offset"]
                        self.assertEqual(value, image[start:start + item["length"]])
                        if item.get("stream") == "$MFT::$DATA" and "/mft/data/" in item["path"]:
                            self.assertEqual(item["volume_offset"], start - PARTITION * sector)
                            self.assertEqual(item["vcn"] * CLUSTER, item["stream_offset"])
                            self.assertEqual(item["lcn"] * CLUSTER, item["volume_offset"])
                            mft_segments[item["stream_offset"]] = (start - PARTITION * sector) // CLUSTER
                self.assertEqual(mft_segments, {0: PRIMARY_LCN, 2 * CLUSTER: 23, 3 * CLUSTER: 5})

    def test_fallback_and_incomplete_metadata(self):
        for mode, expected in (("primary-usa", "update sequence array mismatch"),
                               ("both-usa", "does not anchor"),
                               ("bad-extension-reference", "reference or base record mismatch"),
                               ("primary-boot", "invalid NTFS boot signature"),
                               ("backup-boot-conflict", "conflicting VBR")):
            with self.subTest(mode=mode):
                self.bundle = self.root / mode
                self.image.write_bytes(image_with_mft(512, mode=mode))
                self.assertIn(expected, self.metadata(expected=2).stderr)
                self.assertFalse(self.read_json("verify.json")["requested_scope_complete"])
                streams = {stream["name"]: stream["complete"] for stream in self.report()["streams"]}
                if mode in {"primary-usa", "primary-boot"}:
                    self.assertTrue(streams["$MFT::$DATA"])
                elif mode in {"both-usa", "backup-boot-conflict"}:
                    self.assertNotIn("$MFT::$DATA", streams)
                else:
                    self.assertFalse(streams["$MFT::$DATA"])

    def test_system_core_streams(self):
        self.image.write_bytes(image_with_mft(512, system_core=True))
        self.metadata(scope="system-core")
        volume = self.report()
        self.assertEqual(volume["label"], "测试卷")
        self.assertEqual(volume["ntfs_version"], "3.1")
        self.assertEqual(volume["volume_flags"], 1)
        self.assertTrue(volume["dirty"])
        expected = {"$LogFile::$DATA", "$Volume::$VOLUME_NAME", "$Volume::$VOLUME_INFORMATION",
                    "$AttrDef::$DATA", "$Bitmap::$DATA", "$UpCase::$DATA"}
        self.assertTrue(expected <= {stream["name"] for stream in volume["streams"] if stream["complete"]})
        self.assertEqual(self.read_json("manifest.json")["scope"], "ntfs-system-core")
        root = self.bundle / f"volumes/lba-{PARTITION}"
        self.assertEqual((root / "ntfs-system/cluster-bitmap/resident-value.bin").read_bytes(), b"\xff" * 8)
        self.assertEqual((root / "mft/bitmap/resident-value.bin").read_bytes(), b"\xff" * 2)
        self.assertEqual((root / "ntfs-system/logfile/0000000000000000.bin").read_bytes()[:4], b"RSTR")

    def test_system_core_faults_preserve_other_streams(self):
        for mode, message in (("bad-attrdef", "update sequence array mismatch"),
                              ("short-bitmap", "bitmap does not cover volume clusters")):
            with self.subTest(mode=mode):
                self.bundle = self.root / mode
                self.image.write_bytes(image_with_mft(512, mode=mode, system_core=True))
                self.assertIn(message, self.metadata(expected=2, scope="system-core").stderr)
                self.assertFalse(self.read_json("verify.json")["requested_scope_complete"])
                streams = {stream["name"]: stream["complete"] for stream in self.report()["streams"]}
                self.assertTrue(streams["$UpCase::$DATA"])
                self.assertTrue(streams["$LogFile::$DATA"])
                if mode == "short-bitmap":
                    self.assertFalse(streams["$Bitmap::$DATA"])

    def test_named_system_extents_and_index_types(self):
        image = image_with_mft(512, system_core=True)
        add_named_system(image)
        self.image.write_bytes(image)
        self.metadata(scope="system")
        extents = self.extents()
        self.assertEqual(self.read_json("manifest.json")["scope"], "ntfs-system")
        sparse = [item for item in extents if item["state"] == "sparse-zero"]
        self.assertEqual([(item["vcn"], item["length"]) for item in sparse], [(0, 52 * CLUSTER), (53, 11 * CLUSTER)])
        self.assertTrue(all(item["lcn"] is None and item["path"] is None and item["sha256"] is None
                            and item["partition_start_lba"] == PARTITION for item in sparse))
        descriptors = [item for item in extents if item.get("stream") == "$Secure:$SDS"]
        self.assertEqual([(item["vcn"], item["lcn"]) for item in descriptors], [(0, 45), (1, 47)])
        self.assertEqual(descriptors[0]["state"], "read")
        self.assertEqual((self.bundle / descriptors[0]["path"]).read_bytes(), bytes(CLUSTER))
        streams = {stream["name"]: stream for stream in self.report()["streams"]}
        self.assertEqual(streams["$BadClus:$Bad"]["declared_physical_bytes"], CLUSTER)
        self.assertTrue(streams["$Secure:$SDH:$BITMAP"]["complete"])
        self.assertTrue(streams["$Secure:$SDH:$INDEX_ALLOCATION"]["complete"])
        self.assertTrue(streams["$Secure:$SII:$INDEX_ROOT"]["complete"])
        self.assertNotIn("$Secure:$SII:$BITMAP", streams)

    def test_named_chain_and_index_missing_data(self):
        image = image_with_mft(512, system_core=True)
        add_named_system(image, wrong_extension=True, missing_index_bitmap=True)
        self.image.write_bytes(image)
        result = self.metadata(scope="system", expected=2)
        self.assertIn("no unique matching attribute", result.stderr)
        self.assertIn("security index allocation or bitmap is missing", result.stderr)
        streams = {stream["name"]: stream["complete"] for stream in self.report()["streams"]}
        self.assertTrue(streams["$BadClus:$Bad"])
        self.assertFalse(streams["$Secure:$SDS"])
        self.assertTrue(streams["$Secure:$SII:$INDEX_ROOT"])

    def test_one_tib_logical_sparse_stream(self):
        image = image_with_mft(512, system_core=True)
        clusters = (1 << 40) // CLUSTER
        add_named_system(image, total_clusters=clusters)
        boot_offset = PARTITION * 512
        sectors = clusters * CLUSTER // 512
        mbr_entry(image, 0, 0, 7, PARTITION, sectors + 1)
        struct.pack_into("<Q", image, boot_offset + 40, sectors)
        bitmap_size = clusters // 8
        mft_pos = boot_offset + PRIMARY_LCN * CLUSTER + 6 * RECORD
        image[mft_pos:mft_pos + RECORD] = file_record(6, [nonresident(
            0x80, 1, 0, [(256, bitmap_size // CLUSTER)], bitmap_size // CLUSTER)])
        with self.image.open("w+b") as file:
            try:
                mark_sparse(file)
            except OSError as error:
                self.skipTest(f"fixture volume does not support sparse files: {error}")
            file.write(image)
            file.seek(boot_offset + sectors * 512)
            file.write(image[boot_offset:boot_offset + 512])
        self.metadata(scope="system")
        extents = [item for item in self.extents() if item.get("stream") == "$BadClus:$Bad"]
        self.assertEqual(sum(item["length"] for item in extents if item["state"] == "read"), CLUSTER)
        self.assertEqual(sum(item["length"] for item in extents if item["state"] == "sparse-zero"), (1 << 40) - CLUSTER)

    def extents(self):
        return [json.loads(line) for line in (self.bundle / "extents.jsonl").read_text(encoding="utf-8").splitlines()]

    def test_extend_discovery_and_restart_pages(self):
        for external in (False, True):
            with self.subTest(external=external):
                self.bundle = self.root / str(external)
                image = image_with_mft(512, system_core=True)
                add_named_system(image)
                add_extended_system(image, external=external)
                self.image.write_bytes(image)
                self.metadata(scope="system-extended")
                report = self.report()
                objects = {item["name"]: item["status"] for item in report["system_objects"]}
                self.assertEqual(objects, {"$Extend/$ObjId": "captured", "$Extend/$UsnJrnl": "captured",
                                           "$Extend/$Reparse": "absent", "$Extend/$Quota": "absent"})
                self.assertEqual([page["status"] for page in report["restart_pages"]], ["usa-valid", "usa-valid"])
                root = self.bundle / f"volumes/lba-{PARTITION}"
                self.assertEqual(len(list((root / "mft/reserved").glob("*.bin"))), 16)
                page = (root / "ntfs-system/logfile/restart-1000.bin").read_bytes()
                self.assertEqual(page[510:512], b"\x12\x34")
                journal = [item for item in self.extents() if item.get("stream") == "$Extend/$UsnJrnl:$J"]
                self.assertEqual([item["state"] for item in journal], ["sparse-zero", "read"])

    def test_present_unreadable_and_unknown_are_distinct(self):
        for bad_bitmap in (False, True):
            with self.subTest(bad_bitmap=bad_bitmap):
                self.bundle = self.root / str(bad_bitmap)
                image = image_with_mft(512, system_core=True)
                add_named_system(image)
                add_extended_system(image, external=True, bad_reference=True, bad_primary=True, bad_bitmap=bad_bitmap)
                self.image.write_bytes(image)
                self.metadata(scope="system-extended", expected=2)
                report = self.report()
                objects = {item["name"]: item["status"] for item in report["system_objects"]}
                self.assertEqual(objects["$Extend/$ObjId"], "unknown" if bad_bitmap else "incomplete")
                self.assertEqual(objects["$Extend/$Quota"], "unknown" if bad_bitmap else "absent")
                self.assertEqual([page["status"] for page in report["restart_pages"]], ["invalid-header", "usa-valid"])

    def test_bad_restart_usa_is_preserved(self):
        image = image_with_mft(512, system_core=True)
        add_named_system(image)
        add_extended_system(image, bad_usa=True)
        self.image.write_bytes(image)
        self.metadata(scope="system-extended", expected=2)
        self.assertEqual([page["status"] for page in self.report()["restart_pages"]], ["usa-invalid", "usa-valid"])
        raw = self.bundle / f"volumes/lba-{PARTITION}/ntfs-system/logfile/restart-0.bin"
        self.assertEqual(raw.read_bytes()[510], 0x13)

    def test_directory_indexes_and_4kn(self):
        for sector, damaged in ((512, False), (4096, False), (4096, True)):
            with self.subTest(sector=sector, damaged=damaged):
                self.bundle = self.root / f"{sector}-{damaged}"
                image = image_with_mft(sector, system_core=True)
                add_named_system(image, sector=sector)
                add_extended_system(image, sector=sector)
                add_directory_tree(image, sector, broken_index=damaged)
                self.image.write_bytes(image)
                result = self.metadata(sector, scope="directories", expected=2 if damaged else 0)
                verification = subprocess.run([EXE, "verify", "--bundle", self.bundle], capture_output=True)
                self.assertEqual(verification.returncode, 2 if damaged else 0, verification.stdout)
                self.assertTrue(json.loads(verification.stdout)["integrity"])
                coverage = self.report()["directory_coverage"]
                self.assertEqual(coverage["found"], 3)
                self.assertEqual(coverage["complete"], 2 if damaged else 3)
                folder = self.bundle / f"volumes/lba-{PARTITION}/directories/{(27 << 48) | 26:016x}"
                raw = (folder / "allocation/0000000000000000.bin").read_bytes()
                self.assertEqual(raw[:4], b"INDX")
                self.assertEqual((folder / "bitmap/resident-value.bin").read_bytes(), b"\x01")
                if damaged:
                    self.assertIn("failed USA or index structure validation", result.stderr)
                    self.assertEqual(raw[510], 0x13)
                    self.assertFalse((folder / "entries/0000000000000000.jsonl").exists())
                else:
                    row = json.loads((folder / "entries/0000000000000000.jsonl").read_text())
                    self.assertEqual(row["name_utf16"], "".join(f"{ord(c):04x}" for c in "内容.txt"))
                    self.assertEqual(row["reference"], f"{(28 << 48) | 27:016x}")

    def test_index_rebuilds_paths_from_raw_blocks_without_source(self):
        for faults in (False, True):
            with self.subTest(faults=faults):
                self.bundle = self.root / f"bundle-{faults}"
                image = image_with_mft(512, system_core=True)
                add_named_system(image)
                add_extended_system(image)
                add_directory_tree(image, 512, index_faults=faults, extra_link=True)
                self.image.write_bytes(image)
                self.metadata(scope="directories")
                self.image.unlink()
                for rows in self.bundle.glob("volumes/*/directories/*/entries/*.jsonl"):
                    rows.unlink()
                db = self.root / f"索引-{faults}.sqlite"
                result = subprocess.run([EXE, "index", "--bundle", self.bundle, "--output", db], capture_output=True)
                self.assertEqual(result.returncode, 2 if faults else 0, result.stderr)
                with contextlib.closing(sqlite3.connect(db)) as conn:
                    paths = dict(conn.execute("SELECT path,reference FROM paths"))
                    target = f"{(28 << 48) | 27:016x}"
                    self.assertEqual(paths["/目录/内容.txt"], target)
                    self.assertEqual(paths["/根链接.txt"], target)
                    self.assertEqual(conn.execute("SELECT created_filetime,modified_filetime,attributes FROM files "
                                                  "WHERE reference=?", (target,)).fetchone(), (100, 200, 0x20))
                    self.assertNotIn("/过期引用.txt", paths)
                    self.assertFalse(any("cycle-" in path for path in paths))
                    issues = dict(conn.execute("SELECT name,reason FROM unresolved_entries"))
                    if faults:
                        self.assertEqual(issues["过期引用.txt"], "sequence-mismatch")
                        self.assertEqual(issues["错误父引用.txt"], "parent-mismatch")
                        self.assertEqual(issues["cycle-28"], "unrooted-parent-chain")
                    else:
                        self.assertFalse(issues)
                result = subprocess.run([EXE, "index", "--bundle", self.bundle, "--output", db], capture_output=True)
                self.assertEqual(result.returncode, 1)

    def test_index_stream_maps_resident_external_and_damaged_attribute_lists(self):
        for external, stale, missing_list in ((False, False, False), (True, False, False),
                                                 (True, True, False), (True, False, True)):
            with self.subTest(external=external, stale=stale, missing_list=missing_list):
                suffix = f"{external}-{stale}-{missing_list}"
                self.bundle = self.root / f"streams-{suffix}"
                image = image_with_mft(512, system_core=True)
                add_named_system(image)
                add_extended_system(image)
                add_directory_tree(image, 512)
                add_file_streams(image, external, stale)
                self.image.write_bytes(image)
                self.metadata(scope="directories")
                backed_lists = [row for row in self.extents() if row.get("stream", "").startswith("$ATTRIBUTE_LIST@")]
                self.assertEqual(bool(backed_lists), external)
                self.assertFalse(any(row.get("lcn") == 61 or row.get("lcn") == 62 for row in self.extents()))
                if missing_list:
                    for row in backed_lists:
                        (self.bundle / row["path"]).unlink()
                self.image.unlink()
                db = self.root / f"streams-{suffix}.sqlite"
                incomplete = stale or missing_list
                result = subprocess.run([EXE, "index", "--bundle", self.bundle, "--output", db], capture_output=True)
                self.assertEqual(result.returncode, 2 if incomplete else 0, result.stderr)
                with contextlib.closing(sqlite3.connect(db)) as conn:
                    self.assertEqual(conn.execute("PRAGMA user_version").fetchone(), (2,))
                    self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
                    file_ref = f"{(28 << 48) | 27:016x}"
                    streams = dict((row[0], row[1:]) for row in conn.execute(
                        "SELECT name, resident, logical_bytes, initialized_bytes, complete, resident_record FROM file_streams WHERE reference=?",
                        (file_ref,)))
                    self.assertEqual(streams[""], (1, 5, 5, 1, file_ref))
                    self.assertEqual(streams["分片"], (0, 8192, 7000, 0 if incomplete else 1, None))
                    if missing_list:
                        self.assertNotIn("扩展", streams)
                        self.assertIn(("nonresident attribute list unavailable in backup",),
                                      conn.execute("SELECT message FROM issues WHERE object=?", (file_ref,)).fetchall())
                    else:
                        self.assertEqual(streams["扩展"], (1, 8, 8, 1, f"{(31 << 48) | 30:016x}"))
                    ranges = conn.execute("SELECT e.vcn, e.lcn, e.cluster_count, e.state FROM stream_extents e "
                                          "JOIN file_streams s ON s.id=e.stream_id WHERE s.reference=? AND s.name='分片' ORDER BY e.vcn",
                                          (file_ref,)).fetchall()
                    self.assertEqual(ranges, [(0, 61, 1, "allocated"),
                                              (1, None, 1, "missing") if incomplete else (1, 62, 1, "allocated")])
                    orphan = f"{(32 << 48) | 31:016x}"
                    self.assertEqual(conn.execute("SELECT slot FROM unlinked_files WHERE reference=?", (orphan,)).fetchone(), (31,))
                    flags = dict((row[0], row[1:]) for row in conn.execute(
                        "SELECT name, sparse, compressed, encrypted FROM file_streams WHERE reference=?", (orphan,)))
                    self.assertEqual(flags, {"": (1, 0, 0), "compressed": (0, 1, 0), "encrypted": (0, 0, 1)})
                    states = set(conn.execute("SELECT e.state FROM stream_extents e JOIN file_streams s ON s.id=e.stream_id WHERE s.reference=?",
                                              (orphan,)))
                    self.assertEqual(states, {("allocated",), ("sparse-zero",), ("compressed-hole",)})
                    self.assertEqual(conn.execute("SELECT e.lcn FROM stream_extents e JOIN file_streams s ON s.id=e.stream_id "
                                                  "WHERE s.reference=? AND s.name='encrypted' ORDER BY e.vcn",
                                                  (orphan,)).fetchall(), [(57,), (35,)])

    def test_baseline_rejects_dirty_volume_and_partial_scope(self):
        for scope in ("directories", "system-core"):
            self.bundle = self.root / scope
            image = image_with_mft(512, system_core=True)
            add_named_system(image)
            add_extended_system(image)
            add_directory_tree(image, 512)
            self.image.write_bytes(image)
            self.metadata(scope=scope)
            audit = self.root / "audit"
            result = subprocess.run([EXE, "baseline", "--bundle", self.bundle, "--output", audit], capture_output=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertFalse(json.loads(result.stdout)["ntfs_baseline"])
            self.assertFalse(audit.exists())
            self.assertIn(b"dirty" if scope == "directories" else b"directory scope", result.stderr)

    def test_verify_rejects_payload_and_index_tampering_offline(self):
        image = image_with_mft(512, system_core=True)
        add_named_system(image)
        add_extended_system(image)
        add_directory_tree(image, 512)
        self.image.write_bytes(image)
        self.metadata(scope="directories")
        self.image.unlink()

        def verify(expected):
            call = subprocess.run([EXE, "verify", "--bundle", self.bundle], capture_output=True, check=False)
            self.assertEqual(call.returncode, expected, call.stderr)
            return json.loads(call.stdout)

        self.assertTrue(verify(0)["coverage_complete"])
        raw = self.bundle / "partition-table/lba0.bin"
        original = raw.read_bytes()
        raw.write_bytes(b"X" + original[1:])
        report = verify(2)
        self.assertFalse(report["integrity"])
        self.assertTrue(any("SHA-256 mismatch" in text for text in report["issues"]))
        raw.write_bytes(original)
        extra = self.bundle / "partition-table/extra.bin"
        extra.write_bytes(b"unindexed")
        self.assertIn("unlisted bundle payload: partition-table/extra.bin", verify(2)["issues"])
        extra.unlink()
        ledger = self.bundle / "extents.jsonl"
        rows = self.extents()
        rows[0]["path"] = "partition-table/../disk.json"
        ledger.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        self.assertTrue(any("control file SHA-256 mismatch" in text for text in verify(2)["issues"]))
        manifest_path = self.bundle / "manifest.json"
        manifest = self.read_json("manifest.json")
        manifest["control_sha256"]["extents.jsonl"] = hashlib.sha256(ledger.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assertTrue(any("unsafe bundle relative path" in text for text in verify(2)["issues"]))

    def test_extract_file_streams_and_reject_changed_source(self):
        image = image_with_mft(512, system_core=True)
        add_named_system(image)
        add_extended_system(image)
        add_directory_tree(image, 512)
        add_file_streams(image, True)
        for lcn, value in ((61, b"A"), (62, b"B")):
            offset = PARTITION * 512 + lcn * CLUSTER
            image[offset:offset + CLUSTER] = value * CLUSTER
        self.image.write_bytes(image)
        self.metadata(scope="directories")
        checked = subprocess.run([EXE, "verify", "--bundle", self.bundle], capture_output=True)
        self.assertEqual(checked.returncode, 0, checked.stdout)

        def extract(name, expected):
            output = self.root / name
            result = subprocess.run([EXE, "extract", "--bundle", self.bundle, "--data-source", self.image,
                                     "--output", output, "--path", "/目录/内容.txt"], capture_output=True)
            self.assertEqual(result.returncode, expected, result.stderr)
            rows = (output / "extraction.jsonl").read_text(encoding="utf-8").splitlines()
            return output, [json.loads(row) for row in rows]

        before = hashlib.sha256(image).digest()
        output, rows = extract("output", 0)
        expected = {"": b"small", "分片": b"A" * CLUSTER + b"B" * (7000 - CLUSTER) + bytes(8192 - 7000), "扩展": b"extended"}
        self.assertEqual({row["stream"] for row in rows}, set(expected))
        for row in rows:
            actual = (output / row["output"]).read_bytes()
            self.assertEqual(actual, expected[row["stream"]])
            self.assertEqual(row["sha256"], hashlib.sha256(actual).hexdigest())
        self.assertEqual(hashlib.sha256(self.image.read_bytes()).digest(), before)
        image[PARTITION * 512 + PRIMARY_LCN * CLUSTER + 30 * RECORD + 16] ^= 1
        self.image.write_bytes(image)
        output, failure = extract("changed", 2)
        self.assertFalse((output / "data").exists())
        self.assertTrue(any("differs from backup" in row["message"] for row in failure))

    def test_file_version_offline_and_tamper(self):
        image = image_with_mft(512, system_core=True)
        add_named_system(image)
        add_extended_system(image)
        add_directory_tree(image, 512, extra_link=True)
        offset = PARTITION * 512 + PRIMARY_LCN * CLUSTER + 27 * RECORD
        image[offset:offset + RECORD] = file_record(27, [resident(0x80, 1, b"version one"),
                                                         resident(0x80, 2, b"named", "ads")])
        self.image.write_bytes(image)
        result = subprocess.run([EXE, "backup-files", "--source", self.image, "--sector-size", "512",
                                 "--dest", self.bundle], capture_output=True)
        self.assertIn(result.returncode, (0, 2), result.stderr)
        self.image.unlink()
        args = [EXE, "verify-files", "--bundle", self.bundle]
        check = subprocess.run(args, capture_output=True)
        self.assertEqual(check.returncode, result.returncode, check.stderr)
        self.assertTrue(json.loads(check.stdout)["integrity"])
        dest = self.root / "restore"
        restore = [EXE, "restore-files", "--bundle", self.bundle, "--output", dest]
        restored = subprocess.run(restore, capture_output=True)
        self.assertEqual(restored.returncode, result.returncode, restored.stderr)
        first = dest / f"lba-{PARTITION}" / "根链接.txt"
        self.assertTrue(first.samefile(first.parent / "目录" / "内容.txt"))
        self.assertEqual(first.read_bytes(), b"version one")
        with open(str(first) + ":ads", "rb") as stream:
            self.assertEqual(stream.read(), b"named")
        self.assertEqual(subprocess.run(restore, capture_output=True).returncode, 1)
        files = self.bundle / "files"
        rows = [json.loads(line) for line in (files / "extraction.jsonl").read_text(encoding="utf-8").splitlines()]
        target = next(files / row["output"] for row in rows if row.get("output"))
        target.write_bytes(b"tampered")
        self.assertEqual(subprocess.run(args, capture_output=True).returncode, 1)

    def test_allocated_image_requires_current_mft(self):
        data = image_with_mft(512, system_core=True)
        self.image.write_bytes(data)
        self.metadata(scope="system-core")
        args = [EXE, "image", "--source", self.image, "--allocated-from", self.bundle, "--output", self.root / "archive"]
        data[PARTITION * 512 + PRIMARY_LCN * CLUSTER + 6 * RECORD] ^= 1
        self.image.write_bytes(data)
        result = subprocess.run(args, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"allocation evidence changed", result.stderr)
        self.assertFalse((self.root / "archive.partial").exists())

    def test_reject_plaintext_efs_and_corrupt_archive(self):
        self.image.write_bytes(b"plain")
        result = subprocess.run([EXE, "efs-export", "--file", self.image, "--output", self.bundle], capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.bundle.mkdir()
        (self.bundle / "encrypted.raw").write_bytes(b"corrupt")
        (self.bundle / "sha256.txt").write_bytes(b"0" * 64 + b"\n")
        result = subprocess.run([EXE, "efs-import", "--bundle", self.bundle, "--output", self.root / "out"], capture_output=True)
        self.assertIn(b"SHA-256 mismatch", result.stderr)
        self.assertFalse((self.root / "out").exists())

    def test_reparse_metadata_extract_and_safe_relative_restore(self):
        image = image_with_mft(512, system_core=True)
        add_named_system(image)
        add_extended_system(image)
        add_directory_tree(image, 512)
        name = "target.txt".encode("utf-16le")
        raw_link = struct.pack("<IHHHHHHI", 0xA000000C, 12 + 2 * len(name), 0, 0, len(name), len(name), len(name), 1) + name * 2
        standard = resident(0x10, 1, struct.pack("<QQQQI", 100, 200, 300, 400, 0x420))
        offset = PARTITION * 512 + PRIMARY_LCN * CLUSTER + 27 * RECORD
        image[offset:offset + RECORD] = file_record(27, [standard, resident(0xC0, 2, raw_link)])
        self.image.write_bytes(image)
        self.metadata(scope="directories")
        extracted = self.root / "reparse-out"
        command = [EXE, "extract", "--bundle", self.bundle, "--data-source", self.image,
                   "--output", extracted, "--path", "/目录/内容.txt"]
        result = subprocess.run(command, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        row = json.loads((extracted / "extraction.jsonl").read_text(encoding="utf-8"))
        self.assertEqual(row["status"], "reparse-exported")
        metadata = extracted / row["output"]
        self.assertEqual(metadata.read_bytes(), raw_link)

        root = self.root / "restore"
        root.mkdir()
        target = root / "target.txt"
        target.write_bytes(b"checked target")
        link = root / "relative-link"
        escaped = subprocess.run([EXE, "restore-reparse", "--metadata", metadata, "--root", root,
                                  "--output", self.root / "outside"], capture_output=True)
        self.assertEqual(escaped.returncode, 1)
        self.assertFalse((self.root / "outside").exists())
        restored = subprocess.run([EXE, "restore-reparse", "--metadata", metadata, "--root", root, "--output", link],
                                  capture_output=True)
        if restored.returncode and b"1314" in restored.stderr:
            self.skipTest("Windows account cannot create symbolic links")
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertTrue(link.is_symlink())
        self.assertEqual(link.read_bytes(), b"checked target")


if __name__ == "__main__":
    unittest.main()
