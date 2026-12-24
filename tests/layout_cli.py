import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path


EXE = Path(sys.argv.pop(1)).resolve()
DISK_ID = uuid.UUID("93fa2efe-ba84-4057-a957-7aeff79dec8d")
PART_ID = uuid.UUID("dea11bc0-c5fa-4b09-91fd-719eae99450c")
BASIC_DATA = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7")


def mbr_entry(image, offset, index, kind, first, count):
    image[offset + 510:offset + 512] = b"\x55\xaa"
    struct.pack_into("<B3xII", image, offset + 450 + index * 16, kind, first, count)


def gpt_image(sector, damaged=None):
    total = 256
    image = bytearray(total * sector)
    mbr_entry(image, 0, 0, 0xEE, 1, total - 1)
    entries = bytearray(128 * 128)
    struct.pack_into("<16s16sQQQ72s", entries, 0, BASIC_DATA.bytes_le, PART_ID.bytes_le,
                     64, 201, 0, "恢复卷".encode("utf-16le"))
    first_table = 3
    last_table = total - 2 - len(entries) // sector
    for current, alternate, table in ((1, total - 1, first_table), (total - 1, 1, last_table)):
        offset = current * sector
        struct.pack_into("<8sIIIIQQQQ16sQIII", image, offset, b"EFI PART", 0x10000, 92, 0, 0,
                         current, alternate, 48, 208, DISK_ID.bytes_le, table, 128, 128,
                         zlib.crc32(entries))
        struct.pack_into("<I", image, offset + 16, zlib.crc32(image[offset:offset + 92]))
        image[table * sector:table * sector + len(entries)] = entries
    if damaged == "primary-header":
        image[sector + 16] ^= 1
    if damaged == "backup-entries":
        image[last_table * sector] ^= 1
    return image


class CliFixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=EXE.parent)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.image = self.root / "源 盘.img"
        self.bundle = self.root / "布局 包"

    def run_cli(self, command, *args, expected=0):
        result = subprocess.run([EXE, command, "--source", self.image, *args], capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=10)
        self.assertEqual(result.returncode, expected, result.stderr)
        return result

    def backup(self, sector=512, expected=0):
        return self.run_cli("backup-layout", "--sector-size", str(sector), "--dest", self.bundle,
                            expected=expected)

    def read_json(self, name):
        return json.loads((self.bundle / name).read_text(encoding="utf-8"))

    def check_hashes(self):
        image = self.image.read_bytes()
        extents = (self.bundle / "extents.jsonl").read_text(encoding="utf-8").splitlines()
        for extent in map(json.loads, extents):
            data = (self.bundle / extent["path"]).read_bytes()
            start = extent["disk_offset"]
            self.assertEqual(data, image[start:start + extent["length"]])
            self.assertEqual(hashlib.sha256(data).hexdigest(), extent["sha256"])


class LayoutCliTest(CliFixture):
    def test_system_layout_image_roundtrip(self):
        sector = 4096
        raw = gpt_image(sector)
        entries = bytearray(raw[3*sector:7*sector])
        types = ("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", str(BASIC_DATA),
                 "de94bba4-06d1-4d40-a16a-bfd50179d6ac")
        for i, (kind, marker) in enumerate(zip(types, (b"EFI/Boot/bootx64.efi", b"Boot/BCD", b"Recovery/WindowsRE"))):
            start = 64 + 40*i
            struct.pack_into("<16s16sQQQ72s", entries, i*128, uuid.UUID(kind).bytes_le,
                             uuid.UUID(int=i+1).bytes_le, start, start+39, 0, bytes(72))
            raw[start*sector:start*sector+len(marker)] = marker
        for header in (sector, 255*sector):
            table = struct.unpack_from("<Q", raw, header+72)[0] * sector
            raw[table:table+len(entries)] = entries
            struct.pack_into("<I", raw, header+88, zlib.crc32(entries))
            struct.pack_into("<I", raw, header+16, 0)
            struct.pack_into("<I", raw, header+16, zlib.crc32(raw[header:header+92]))
        self.image.write_bytes(raw)
        self.run_cli("image", "--sector-size", "4096", "--output", self.bundle)
        self.image.unlink()
        subprocess.run([EXE, "restore-image", "--bundle", self.bundle, "--output", self.image], check=True)
        self.assertEqual(raw, self.image.read_bytes())
        report = json.loads(self.run_cli("scan", "--sector-size", "4096").stdout)
        self.assertEqual([p["type"] for p in report["partitions"]], list(types))

    def test_image_checkpoint_resume_torn_record_and_integrity(self):
        data = b"head" + bytes((1 << 22) + 512 - 4)
        self.image.write_bytes(data)
        args = [EXE, "image", "--source", self.image, "--sector-size", "512", "--output", self.bundle]
        result = subprocess.run(args, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.bundle / "disk.img").read_bytes(), data)
        stage = self.root / (self.bundle.name + ".partial")
        self.bundle.rename(stage)
        journal = stage / "chunks.txt"
        first, second = journal.read_bytes().splitlines(keepends=True)
        journal.write_bytes(first + second[:12])
        replacement = self.root / "other.img"
        replacement.write_bytes(data)
        changed = args.copy()
        changed[3] = replacement
        rejected = subprocess.run(changed + ["--resume"], capture_output=True)
        self.assertEqual(rejected.returncode, 1)
        self.assertIn(b"identity differs", rejected.stderr)
        self.assertEqual(journal.read_bytes(), first + second[:12])
        result = subprocess.run(args + ["--resume"], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        archive = self.bundle / "disk.img"
        self.assertEqual(archive.read_bytes(), data)
        check = subprocess.run([EXE, "verify-image", "--bundle", self.bundle], capture_output=True)
        self.assertEqual(json.loads(check.stdout), {"integrity": True, "chunks": 2})
        target = self.root / "restored.img"
        restore = [EXE, "restore-image", "--bundle", self.bundle, "--output", target]
        result = subprocess.run(restore, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), data)
        self.assertEqual(subprocess.run(restore, capture_output=True).returncode, 1)
        header = self.bundle / "image.info"
        original = header.read_bytes()
        header.write_bytes(original.replace(b"full", b"allocated"))
        check = subprocess.run([EXE, "verify-image", "--bundle", self.bundle], capture_output=True)
        self.assertEqual(check.returncode, 1)
        header.write_bytes(original)
        with archive.open("r+b") as file:
            file.write(b"bad!")
        check = subprocess.run([EXE, "verify-image", "--bundle", self.bundle], capture_output=True)
        self.assertEqual(check.returncode, 1)
        self.assertIn(b"failed verification", check.stderr)
        restore[-1] = self.root / "bad.img"
        self.assertEqual(subprocess.run(restore, capture_output=True).returncode, 1)
        self.assertFalse(restore[-1].exists())

    def test_gpt_512_and_4096(self):
        for sector in (512, 4096):
            with self.subTest(sector=sector):
                self.bundle = self.root / str(sector)
                self.image.write_bytes(gpt_image(sector))
                result = self.run_cli("scan", "--sector-size", str(sector))
                self.assertEqual(json.loads(result.stdout)["disk"]["id"], str(DISK_ID))
                self.backup(sector)
                partition, = self.read_json("partitions.json")
                self.assertEqual(partition["offset"], 64 * sector)
                self.assertEqual(partition["name"], "恢复卷")
                self.assertEqual(partition["id"], str(PART_ID))
                manifest = self.read_json("manifest.json")
                self.assertTrue(manifest["layout_complete"])
                self.assertFalse(manifest["ntfs_baseline"])
                self.check_hashes()
                self.image.unlink()
                verification = subprocess.run([EXE, "verify", "--bundle", self.bundle], capture_output=True)
                self.assertEqual(verification.returncode, 0, verification.stdout)
                self.assertTrue(json.loads(verification.stdout)["coverage_complete"])

    def test_invalid_gpt_copy_uses_other_copy(self):
        for damage in ("primary-header", "backup-entries"):
            with self.subTest(damage=damage):
                self.bundle = self.root / damage
                self.image.write_bytes(gpt_image(512, damage))
                result = self.backup(expected=2)
                self.assertIn("CRC mismatch", result.stderr)
                self.assertEqual(self.read_json("partitions.json")[0]["id"], str(PART_ID))
                self.assertFalse(self.read_json("verify.json")["layout_complete"])
                self.check_hashes()
                verification = subprocess.run([EXE, "verify", "--bundle", self.bundle], capture_output=True)
                self.assertEqual(verification.returncode, 2, verification.stdout)
                self.assertTrue(json.loads(verification.stdout)["integrity"])

    def test_mbr_extended_chain_and_cycle(self):
        image = bytearray(512 * 128)
        mbr_entry(image, 0, 0, 7, 1, 9)
        mbr_entry(image, 0, 1, 0x0F, 10, 100)
        mbr_entry(image, 512 * 10, 0, 7, 1, 19)
        mbr_entry(image, 512 * 10, 1, 0x0F, 20, 80)
        mbr_entry(image, 512 * 30, 0, 7, 1, 14)
        self.image.write_bytes(image)
        self.backup()
        self.assertEqual([p["first_lba"] for p in self.read_json("partitions.json")], [1, 11, 31])
        self.check_hashes()
        mbr_entry(image, 512 * 30, 1, 0x0F, 20, 80)
        self.image.write_bytes(image)
        self.bundle = self.root / "cycle"
        self.assertIn("cyclic", self.backup(expected=2).stderr)

    def test_rejects_invalid_geometry_id_and_existing_destination(self):
        self.image.write_bytes(gpt_image(512)[:-1])
        self.assertIn("whole number", self.backup(expected=1).stderr)
        self.image.write_bytes(gpt_image(512))
        self.run_cli("backup-layout", "--sector-size", "512", "--dest", self.bundle,
                     "--disk-id", "wrong", expected=1)
        self.assertFalse(self.bundle.exists())
        self.backup()
        self.assertIn("already exists", self.backup(expected=1).stderr)
        self.check_hashes()


if __name__ == "__main__":
    unittest.main()
