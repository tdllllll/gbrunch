#!/usr/bin/env python3
"""Fetch pinned x86 Cuttlefish donor and extract only vendor and software HALs.

Sparse-super reads avoid materializing the full logical disk.
"""
import bisect
import json
import pathlib
import re
import struct
import subprocess
import urllib.request
import zipfile

from dualboot_installer import require, sha_file
from inspect_recovery import liblp

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCK_PATH = ROOT / "evidence/cuttlefish-x86-download.json"
ARCHIVE_PATH = ROOT / "downloads/cuttlefish-x86-16373615.zip"
OUTPUT_DIR = ROOT / "extracted/cuttlefish-x86"
CHUNK_SIZE = 4 << 20


class SparseSuper:
    """Random-access view of an Android sparse image backed by a ZIP-extracted file."""

    def __init__(self, stream, chunks):
        self.stream = stream
        self.chunks = chunks
        self.starts = [chunk[0] for chunk in chunks]
        self.position = 0

    def seek(self, position):
        require(position >= 0, "Sparse image seek must be non-negative.")
        self.position = position

    def read(self, requested):
        require(requested >= 0, "Sparse image read length must be non-negative.")
        output = bytearray()

        while requested:
            index = bisect.bisect_right(self.starts, self.position) - 1
            require(index >= 0, "Sparse image read precedes the first chunk.")
            start, end, kind, data_offset = self.chunks[index]
            length = min(requested, end - self.position)
            require(length > 0, "Sparse image chunk map contains a gap.")

            if kind == 0xCAC1:  # RAW
                self.stream.seek(data_offset + self.position - start)
                block = self.stream.read(length)
            elif kind == 0xCAC2:  # FILL
                self.stream.seek(data_offset)
                pattern = self.stream.read(4)
                require(len(pattern) == 4, "Truncated sparse FILL chunk.")
                phase = (self.position - start) % len(pattern)
                repetitions = (phase + length + len(pattern) - 1) // len(pattern)
                block = (pattern * repetitions)[phase : phase + length]
            elif kind == 0xCAC3:  # DONT_CARE
                block = bytes(length)
            else:
                raise ValueError(f"Unsupported Android sparse chunk type: {kind:#x}")

            require(len(block) == length, "Truncated Android sparse chunk data.")
            output.extend(block)
            self.position += length
            requested -= length

        return bytes(output)


def read_sparse_super(path):
    with pathlib.Path(path).open("rb") as stream:
        stream.seek(0, 2)
        file_size = stream.tell()
        stream.seek(0)
        header = stream.read(28)
        require(len(header) == 28, "Truncated Android sparse image header.")
        magic, major, _, file_header_size, chunk_header_size, block_size, blocks, chunk_count, _ = (
            struct.unpack("<IHHHHIIII", header)
        )
        require(magic == 0xED26FF3A and major == 1, "Unsupported Android sparse image format.")
        require(28 <= file_header_size <= file_size, "Invalid sparse image file-header size.")
        require(chunk_header_size >= 12, "Invalid sparse image chunk-header size.")
        require(block_size > 0 and block_size % 4 == 0, "Invalid sparse image block size.")

        stream.seek(file_header_size)
        chunks = []
        logical_position = 0
        for index in range(chunk_count):
            chunk_start = stream.tell()
            chunk_header = stream.read(chunk_header_size)
            require(len(chunk_header) == chunk_header_size, f"Truncated sparse chunk header {index}.")
            kind, _, block_count, total_size = struct.unpack_from("<HHII", chunk_header)
            logical_size = block_count * block_size
            data_offset = chunk_start + chunk_header_size
            payload_size = total_size - chunk_header_size
            require(payload_size >= 0, f"Invalid sparse chunk size {index}.")

            if kind == 0xCAC1:  # RAW
                require(payload_size == logical_size, f"RAW chunk {index} has inconsistent size.")
            elif kind == 0xCAC2:  # FILL
                require(
                    payload_size == 4 and logical_size > 0,
                    f"FILL chunk {index} must contain one four-byte pattern.",
                )
            elif kind == 0xCAC3:  # DONT_CARE
                require(payload_size == 0, f"DONT_CARE chunk {index} contains unexpected payload.")
            else:
                raise ValueError(f"Unsupported Android sparse chunk type: {kind:#x}")

            chunk_end = chunk_start + total_size
            require(chunk_end <= file_size, f"Sparse chunk {index} exceeds its archive.")
            chunks.append((logical_position, logical_position + logical_size, kind, data_offset))
            logical_position += logical_size
            stream.seek(chunk_end)

        require(stream.tell() == file_size, "Sparse image contains unparsed trailing bytes.")
        require(
            logical_position == blocks * block_size,
            "Sparse chunks do not cover the declared image size.",
        )
        return chunks

def extract_logical_partitions(super_image, metadata, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    for partition_name in ("vendor", "vendor_dlkm", "system_dlkm"):
        partition = next(
            item for item in metadata["slots"][0]["partitions"]
            if item["name"] == partition_name + "_a"
        )
        destination = output_dir / (partition_name + ".img")

        with destination.open("wb") as output:
            for extent in partition["extents"]:
                require(
                    extent["target_type"] == 0 and extent["source"] == 0,
                    f"Unsupported {partition_name} liblp extent.",
                )
                super_image.seek(extent["absolute_offset"])
                remaining = extent["bytes"]
                while remaining:
                    length = min(remaining, CHUNK_SIZE)
                    block = super_image.read(length)
                    require(len(block) == length, f"Short sparse read in {partition_name}.")
                    output.write(block)
                    remaining -= length


def extract_security_apexes(output_dir):
    local = ROOT / "tools/local"
    environment = dict(__import__("os").environ)
    environment["LD_LIBRARY_PATH"] = str(local / "usr/lib/x86_64-linux-gnu")

    vendor_files = output_dir / "vendor-files"
    extraction = "--extract" if vendor_files.exists() else "--extract=" + str(vendor_files)
    flags = [] if vendor_files.exists() else ["--no-preserve"]
    subprocess.run(
        [str(local / "usr/bin/fsck.erofs"), extraction, *flags, str(output_dir / "vendor.img")],
        env=environment,
        check=True,
    )

    apex_names = (
        "com.android.hardware.keymint.rust_nonsecure",
        "com.android.hardware.gatekeeper.nonsecure",
        "com.android.hardware.boot",
    )
    for name in apex_names:
        directory = output_dir / name
        directory.mkdir(exist_ok=True)
        apex = vendor_files / "apex" / (name + ".apex")
        with zipfile.ZipFile(apex) as archive:
            archive.extract("apex_payload.img", directory)

        payload = directory / "payload"
        payload.mkdir(exist_ok=True)
        if not any(payload.rglob("*.rc")):
            result = subprocess.run(
                [
                    str(local / "usr/sbin/debugfs"),
                    "-R", f"rdump / {payload}",
                    str(directory / "apex_payload.img"),
                ],
                env=environment,
                capture_output=True,
                text=True,
                check=True,
            )
            (directory / "extract.log").write_text(result.stdout + result.stderr)

        require(
            any(payload.rglob("*.rc")),
            f"Could not find init rc files in extracted APEX {name}.",
        )


def main():
    lock = json.loads(LOCK_PATH.read_text())
    if not ARCHIVE_PATH.exists():
        page = urllib.request.urlopen(lock["page"], timeout=30).read(1 << 20).decode()
        match = re.search(r"var JSVariables = (\{.*?\});", page)
        require(match is not None, "Could not locate Cuttlefish artifact URL in download page.")
        url = json.loads(match.group(1))["artifactUrl"]
        partial = ARCHIVE_PATH.with_suffix(".part")
        with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as output:
            while block := response.read(8 << 20):
                output.write(block)
        require(sha_file(partial) == lock["sha256"], "Cuttlefish archive SHA256 mismatch.")
        partial.replace(ARCHIVE_PATH)

    require(sha_file(ARCHIVE_PATH) == lock["sha256"], "Existing Cuttlefish archive SHA256 mismatch.")
    OUTPUT_DIR.mkdir(exist_ok=True)
    super_path = OUTPUT_DIR / "super.img"
    if not super_path.exists():
        with zipfile.ZipFile(ARCHIVE_PATH) as archive:
            archive.extract("super.img", OUTPUT_DIR)

    chunks = read_sparse_super(super_path)
    with super_path.open("rb") as stream:
        sparse = SparseSuper(stream, chunks)
        metadata = liblp(sparse, 0)
        (ROOT / "evidence/cuttlefish-super.json").write_text(json.dumps(metadata, indent=2) + "\n")
        extract_logical_partitions(sparse, metadata, OUTPUT_DIR)

    extract_security_apexes(OUTPUT_DIR)
    subprocess.run(["python3", str(ROOT / "tools/stage_security.py")], check=True)


if __name__ == "__main__":
    main()
