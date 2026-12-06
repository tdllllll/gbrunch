#!/usr/bin/env python3
"""Build a local-only independent vendor view without changing the source recovery.

The generated vendor image contains recovery-derived proprietary bytes. Keep it
local; never upload or redistribute it. The QCOW2 output is a research snapshot.
"""
import argparse
import hashlib
import io
import json
import os
import pathlib
import runpy
import shutil
import struct
import subprocess
import tarfile
import uuid
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCAL_TOOLS = ROOT / "tools/local"
QEMU_TOOLS = ROOT / "build/qemu11"
RAW_RECOVERY = ROOT / "downloads/ruby-recovery.raw"
LOGICAL_METADATA = ROOT / "extracted/ruby/super.json"
VENDOR_FILES = ROOT / "extracted/ruby/vendor_a-files"
PARENT_VIEW = ROOT / "build/compat-probe/recovery-view.qcow2"
EXTEND_POLICY = ROOT / "build/extend-vendor-policy"
DUMP_EROFS = LOCAL_TOOLS / "usr/bin/dump.erofs"
MIB = 1 << 20
SECTOR_SIZE = 512
CRC32C_POLYNOMIAL = 0x82F63B78

MAINTENANCE_STUBS = (
    "futility",
    "crossystem",
    "flashrom",
    "fwtool",
    "fwupd-binder",
    "fwupd_blocking_update",
    "gscutil",
    "gscd",
    "gsctool",
    "vpd",
)

BASE_POLICY_RULES = (
    "init", "vendor_configs_file", "file", "mounton",
    "init", "system_file", "file", "mounton",
    "init", "serial_device", "chr_file", "open,read,write,getattr,ioctl",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(environment, command, *args, image_fd=None, **kwargs):
    """Run a checked command with the memfd passed only when one is in use."""
    pass_fds = () if image_fd is None else (image_fd,)
    return subprocess.run(
        [str(command), *(str(arg) for arg in args)],
        env=environment,
        check=True,
        pass_fds=pass_fds,
        **kwargs,
    )


def sha256_file(path):
    hasher = hashlib.sha256()
    with pathlib.Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(8 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def load_erofs_metadata_tool():
    module = runpy.run_path(str(ROOT / "sources/gbos-vm/image/erofs_metadata.py"))
    metadata = module["metadata"]
    metadata.__globals__["D"] = DUMP_EROFS
    return metadata


def read_vendor_layout():
    metadata = json.loads(LOGICAL_METADATA.read_text())
    vendor = next(
        (part for part in metadata["slots"][0]["partitions"] if part["name"] == "vendor_a"),
        None,
    )
    require(vendor is not None, "Recovery super metadata has no vendor_a partition.")
    require(len(vendor["extents"]) == 1, "Only a single vendor_a extent is supported.")
    extent = vendor["extents"][0]
    require(extent["target_type"] == 0 and extent["source"] == 0,
            "vendor_a uses an unsupported liblp extent type.")
    return extent["absolute_offset"], extent["bytes"]


def build_policy(environment, output_dir, maintenance_stubs):
    source_policy = VENDOR_FILES / "etc/selinux/precompiled_sepolicy"
    output_policy = output_dir / "precompiled_sepolicy"
    require(source_policy.is_file(), f"Original vendor policy is missing: {source_policy}")

    rules = list(BASE_POLICY_RULES)
    if maintenance_stubs:
        from native_vendor_in_vm import RULES
        rules = list(RULES)

    with (output_dir / "policy-changes.txt").open("wb") as log:
        run(
            environment,
            EXTEND_POLICY,
            source_policy,
            output_policy,
            *rules,
            stdout=log,
        )
    require(output_policy.is_file() and output_policy.stat().st_size > 0,
            "Policy extension did not produce an output.")
    return output_policy, rules


def build_fstab(output_dir):
    source = ROOT / "build/compat-probe/files/fstab.android-desktop"
    lines = []

    for line in source.read_text().splitlines():
        fields = line.split()
        if fields and fields[0] == "vendor":
            if len(fields) < 5:
                raise ValueError("Malformed vendor fstab row.")
            if fields[2] != "erofs":
                continue
            fields[0] = "/dev/block/by-name/GBVENDOR"
            fields[4] = "wait,first_stage_mount"
            line = " ".join(fields)
        lines.append(line)

    destination = output_dir / "fstab.android-desktop"
    destination.write_text("\n".join(lines) + "\n")
    return destination


def build_overlay_files(output_dir, policy, metadata, maintenance_stubs):
    overlay = {"etc/selinux/precompiled_sepolicy": policy.read_bytes()}

    if maintenance_stubs:
        for name in MAINTENANCE_STUBS:
            if (VENDOR_FILES / "bin" / name).is_file():
                overlay[f"bin/{name}"] = (
                    b"#!/system/bin/sh\n"
                    b"echo GBRUNCH_HARDWARE_MAINTENANCE_DISABLED >&2\n"
                    b"exit 1\n"
                )

    raw_offset, _ = read_vendor_layout()
    archive_path = output_dir / "overlay.tar"

    with tarfile.open(archive_path, "w", format=tarfile.PAX_FORMAT) as archive:
        directories = {"."}
        for name in overlay:
            parts = pathlib.PurePosixPath(name).parts[:-1]
            for index in range(1, len(parts) + 1):
                directories.add("/".join(parts[:index]))

        for name in sorted(directories):
            path = "/" if name == "." else "/" + name
            metadata_row = metadata(RAW_RECOVERY, path, raw_offset)
            entry = tarfile.TarInfo(name)
            entry.type = tarfile.DIRTYPE
            entry.mode = metadata_row["mode"] & 0o7777
            entry.uid = metadata_row["uid"]
            entry.gid = metadata_row["gid"]
            entry.mtime = metadata_row["mtime"]
            entry.pax_headers = (
                {}
                if name == "."
                else {
                    "SCHILY.xattr." + key: value.decode()
                    for key, value in metadata_row["xattrs"].items()
                }
            )
            archive.addfile(entry)

        for name, data in overlay.items():
            metadata_row = metadata(RAW_RECOVERY, "/" + name, raw_offset)
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = metadata_row["mode"] & 0o7777
            entry.uid = metadata_row["uid"]
            entry.gid = metadata_row["gid"]
            entry.mtime = metadata_row["mtime"]
            entry.pax_headers = {
                "SCHILY.xattr." + key: value.decode()
                for key, value in metadata_row["xattrs"].items()
            }
            archive.addfile(entry, io.BytesIO(data))

    return archive_path


def read_original_vendor(raw_offset, image, image_fd=None):
    """Copy the existing EROFS vendor bytes into a local regular file or memfd."""
    with RAW_RECOVERY.open("rb") as source:
        source.seek(raw_offset + 1024)
        superblock = source.read(128)
        require(len(superblock) == 128, "Truncated original vendor EROFS superblock.")
        require(superblock[:4] == bytes.fromhex("e2e1f5e0"), "Original vendor is not EROFS.")

        log_block_size = superblock[12]
        require(log_block_size <= 12, "Unsupported EROFS block size.")
        block_size = 1 << log_block_size
        block_count = struct.unpack_from("<I", superblock, 36)[0]
        root_inode = struct.unpack_from("<H", superblock, 14)[0]
        metadata_block = struct.unpack_from("<I", superblock, 40)[0]
        image_size = block_count * block_size
        require(image_size > 0, "Original vendor EROFS image is empty.")

        root_offset = metadata_block * block_size + root_inode * 32
        require(root_offset + 64 <= image_size, "EROFS root inode exceeds vendor image.")
        source.seek(raw_offset + root_offset)
        original_root = source.read(64)
        require(len(original_root) == 64, "Truncated EROFS root inode.")

        source.seek(raw_offset)
        with image.open("wb") as destination:
            remaining = image_size
            while remaining:
                block = source.read(min(remaining, 1 << 20))
                require(bool(block), "Short read while copying original vendor image.")
                destination.write(block)
                remaining -= len(block)

    return image_size, block_size, root_offset, original_root


def crc32c(data):
    checksum = 0xFFFFFFFF
    for value in data:
        checksum ^= value
        for _ in range(8):
            checksum = (checksum >> 1) ^ (
                CRC32C_POLYNOMIAL if checksum & 1 else 0
            )
    return checksum ^ 0xFFFFFFFF


def preserve_erofs_root_xattrs(image, block_size, root_offset, original_root):
    """Restore the original root shared-xattr reference and update superblock CRC."""
    with image.open("r+b") as stream:
        stream.seek(root_offset)
        new_root = stream.read(64)
        require(len(new_root) == 64, "Truncated rewritten EROFS root inode.")
        require(
            original_root[2:4] == new_root[2:4]
            and not (original_root[0] & 1 or new_root[0] & 1),
            "Incremental EROFS changed root inode layout unexpectedly.",
        )

        stream.seek(root_offset + 32)
        stream.write(original_root[32:48])

        stream.seek(1024)
        superblock = bytearray(stream.read(block_size - 1024))
        require(len(superblock) == block_size - 1024, "Truncated rewritten EROFS superblock.")
        superblock[4:8] = bytes(4)
        stream.seek(1028)
        stream.write(struct.pack("<I", crc32c(superblock)))
        stream.flush()
        os.fsync(stream.fileno())


def build_vendor_image(environment, output_dir, overlay_tar, raw_offset, memory_image):
    image_fd = None
    if memory_image:
        image_fd = os.memfd_create("gbrunch-local-vendor")
        image = pathlib.Path(f"/proc/self/fd/{image_fd}")
    else:
        image = output_dir / "vendor.erofs"

    try:
        size, block_size, root_offset, root_inode = read_original_vendor(
            raw_offset, image
        )
        run(
            environment,
            LOCAL_TOOLS / "usr/bin/mkfs.erofs",
            "--incremental=data",
            "--tar=f",
            "-x0",
            "-b4096",
            "-T1230768000",
            "-zlz4hc",
            image,
            overlay_tar,
            stdout=subprocess.DEVNULL,
        )
        preserve_erofs_root_xattrs(image, block_size, root_offset, root_inode)
        run(environment, LOCAL_TOOLS / "usr/bin/fsck.erofs", image)

        actual_policy = subprocess.check_output(
            [
                str(DUMP_EROFS),
                "--path=/etc/selinux/precompiled_sepolicy",
                "--cat",
                str(image),
            ],
            env=environment,
            pass_fds=() if image_fd is None else (image_fd,),
        )
        expected_policy = (output_dir / "precompiled_sepolicy").read_bytes()
        require(actual_policy == expected_policy, "Generated vendor policy differs from staged policy.")
        require(image.stat().st_size <= size, "Generated vendor image exceeds original vendor size.")
        return image_fd, image, size
    except Exception:
        if image_fd is not None:
            os.close(image_fd)
        raise


def read_gpt_prefix(environment, output_dir):
    prefix = output_dir / "parent-prefix.bin"
    run(
        environment,
        QEMU_TOOLS / "qemu-img",
        "dd",
        "-f", "qcow2",
        "if=" + str(PARENT_VIEW),
        "of=" + str(prefix),
        "bs=512",
        "count=34",
        stdout=subprocess.DEVNULL,
    )
    data = prefix.read_bytes()
    require(len(data) == 34 * SECTOR_SIZE, "Truncated parent GPT prefix.")
    mbr = bytearray(data[:512])
    header = bytearray(data[512:1024])
    require(mbr[510:512] == b"\x55\xaa", "Invalid parent MBR signature.")
    require(header[:8] == b"EFI PART", "Invalid parent GPT signature.")

    header_size = struct.unpack_from("<I", header, 12)[0]
    require(92 <= header_size <= 512, "Invalid parent GPT header size.")
    stored_crc = struct.unpack_from("<I", header, 16)[0]
    crc_header = bytearray(header[:header_size])
    crc_header[16:20] = bytes(4)
    require(zlib.crc32(crc_header) == stored_crc, "Parent GPT header CRC mismatch.")

    table_lba, entry_count, entry_size = struct.unpack_from("<QII", header, 72)
    require(table_lba == 2 and entry_size == 128, "Unsupported parent GPT geometry.")
    table_bytes = entry_count * entry_size
    require(0 < table_bytes <= len(data) - table_lba * SECTOR_SIZE,
            "Parent GPT entry array exceeds captured prefix.")
    table = bytearray(data[table_lba * SECTOR_SIZE : table_lba * SECTOR_SIZE + table_bytes])
    require(zlib.crc32(table) == struct.unpack_from("<I", header, 88)[0],
            "Parent GPT entry-array CRC mismatch.")
    return mbr, header, table, table_lba, entry_count, entry_size


def build_vendor_gpt(mbr, header, table, table_lba, entry_count, entry_size, image_size, parent_size):
    slot = next(
        (index for index in range(entry_count)
         if not any(table[index * entry_size : index * entry_size + 16])),
        None,
    )
    require(slot is not None, "Parent GPT has no free partition entry.")

    vendor_start = ((parent_size + MIB - 1) // MIB) * (MIB // SECTOR_SIZE)
    vendor_end = vendor_start + (image_size + SECTOR_SIZE - 1) // SECTOR_SIZE - 1
    table_sectors = (len(table) + SECTOR_SIZE - 1) // SECTOR_SIZE
    backup_lba = vendor_end + table_sectors + 1

    entry = bytearray(entry_size)
    entry[:16] = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le
    entry[16:32] = uuid.UUID("4ab7c002-7400-4bab-b412-43cbd52b9fb1").bytes_le
    struct.pack_into("<QQQ", entry, 32, vendor_start, vendor_end, 0)
    encoded_name = "GBVENDOR".encode("utf-16le")
    require(len(encoded_name) <= 72, "GBVENDOR partition name is too long.")
    entry[56:56 + len(encoded_name)] = encoded_name
    table[slot * entry_size : (slot + 1) * entry_size] = entry

    struct.pack_into("<Q", header, 32, backup_lba)
    struct.pack_into("<Q", header, 48, vendor_start - 1)
    struct.pack_into("<I", header, 88, zlib.crc32(table))
    struct.pack_into("<I", header, 16, 0)
    struct.pack_into("<I", header, 16, zlib.crc32(header[:92]))

    backup_header = bytearray(header)
    struct.pack_into("<QQ", backup_header, 24, backup_lba, 1)
    struct.pack_into("<Q", backup_header, 72, backup_lba - table_sectors)
    struct.pack_into("<I", backup_header, 16, 0)
    struct.pack_into("<I", backup_header, 16, zlib.crc32(backup_header[:92]))

    struct.pack_into("<I", mbr, 458, min(backup_lba, 0xFFFFFFFF))
    return vendor_start, backup_lba, bytes(mbr), bytes(header), bytes(table), bytes(backup_header), table_lba


def write_qcow_overlay(environment, output_dir, image_fd, vendor_image, vendor_size,
                       parent_size, memory_image, mbr, header, table, backup_header,
                       backup_lba, backup_table_lba, primary_table_lba):
    view = output_dir / "recovery-vendor-view.qcow2"
    require(not view.exists(), "Keep previous view for review; choose a clean owned build directory.")

    run(
        environment,
        QEMU_TOOLS / "qemu-img",
        "create",
        "-f", "qcow2",
        "-F", "qcow2",
        "-b", PARENT_VIEW,
        view,
        (backup_lba + 1) * SECTOR_SIZE,
    )

    table_positions = [
        ("mbr", 0, mbr),
        ("header", SECTOR_SIZE, header),
        ("table", primary_table_lba * SECTOR_SIZE, table),
        ("backup-table", backup_table_lba * SECTOR_SIZE, table),
        ("backup-header", backup_lba * SECTOR_SIZE, backup_header),
    ]
    for name, position, payload in table_positions:
        path = output_dir / (name + ".bin")
        path.write_bytes(payload)
        run(
            environment,
            QEMU_TOOLS / "qemu-io",
            "-f", "qcow2",
            "-c", f"write -s {path} {position} {len(payload)}",
            view,
            stdout=subprocess.DEVNULL,
        )

    run(
        environment,
        QEMU_TOOLS / "qemu-io",
        "-f", "qcow2",
        "-c", f"write -s {vendor_image} {vendor_size * 0 + ((parent_size + MIB - 1) // MIB) * MIB} {vendor_image.stat().st_size}",
        view,
        stdout=subprocess.DEVNULL,
        pass_fds=() if image_fd is None else (image_fd,),
    )
    return view


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--memory-image", action="store_true")
    parser.add_argument("--output-name", default="vendor-view")
    parser.add_argument("--native-maintenance-stubs", action="store_true")
    args = parser.parse_args()

    require(
        bool(__import__("re").fullmatch(r"[A-Za-z0-9-]+", args.output_name)),
        "Output name must contain only ASCII letters, digits and hyphens.",
    )
    output_dir = ROOT / "build" / args.output_name
    output_dir.mkdir(exist_ok=True)

    environment = os.environ.copy()
    environment["LD_LIBRARY_PATH"] = str(LOCAL_TOOLS / "usr/lib/x86_64-linux-gnu")

    raw_offset, original_vendor_size = read_vendor_layout()
    metadata = load_erofs_metadata_tool()
    policy, rules = build_policy(environment, output_dir, args.native_maintenance_stubs)
    build_fstab(output_dir)
    overlay_tar = build_overlay_files(
        output_dir, policy, metadata, args.native_maintenance_stubs
    )

    image_fd, vendor_image, _ = build_vendor_image(
        environment, output_dir, overlay_tar, raw_offset, args.memory_image
    )
    try:
        parent_info = json.loads(
            subprocess.check_output(
                [
                    str(QEMU_TOOLS / "qemu-img"),
                    "info",
                    "--output=json",
                    str(PARENT_VIEW),
                ],
                env=environment,
            )
        )
        parent_size = parent_info["virtual-size"]
        mbr, header, table, table_lba, count, entry_size = read_gpt_prefix(
            environment, output_dir
        )
        (
            vendor_start,
            backup_lba,
            mbr,
            header,
            table,
            backup_header,
            table_lba,
        ) = build_vendor_gpt(
            mbr, header, table, table_lba, count, entry_size,
            vendor_image.stat().st_size, parent_size,
        )
        backup_table_lba = backup_lba - len(table) // SECTOR_SIZE

        view = write_qcow_overlay(
            environment, output_dir, image_fd, vendor_image,
            vendor_image.stat().st_size, parent_size, args.memory_image,
            mbr, header, table, backup_header, backup_lba,
            backup_table_lba, table_lba,
        )

        manifest = {
            "scope": "local-only QEMU vendor experiment; never redistribute proprietary vendor view",
            "source_vendor_offset": raw_offset,
            "source_vendor_bytes": original_vendor_size,
            "vendor_sha256": sha256_file(vendor_image),
            "policy_sha256": sha256_file(policy),
            "rules": rules,
            "system_partitions": "original bytes and AVB preserved",
            "vendor": "new independent GBVENDOR, original logical vendor untouched; generated view has no Google AVB signature",
            "view": str(view),
            "original_partition_records_unchanged": True,
        }
        (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        print(view)
    finally:
        if image_fd is not None:
            os.close(image_fd)


if __name__ == "__main__":
    main()
