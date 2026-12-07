#!/usr/bin/env python3
"""Prepare the standalone installer USB inside its explicitly marked QEMU VM."""

import fcntl
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import traceback
import uuid
import zlib

from dualboot_installer import COMPAT_HASH, SOURCE_GUIDS
from disk_layout import capacity, read_layout, require


SECTOR_SIZE = 512
MIB = 1 << 20
GIB = 1 << 30
USB_DEVICE = pathlib.Path("/dev/vda")
SOURCE_DEVICE = pathlib.Path("/dev/vdc")
WORK_DIR = pathlib.Path("/work")
PAYLOAD_MOUNT = pathlib.Path("/payload")
EXPECTED_USB_SERIAL = "GBRUNCH_PREP_USB"
MIN_USB_BYTES = 28 * GIB
MAX_USB_BYTES = 40 * GIB
GPT_ENTRY_COUNT = 128
GPT_ENTRY_SIZE = 128
GPT_TABLE_BYTES = GPT_ENTRY_COUNT * GPT_ENTRY_SIZE

PARTITION_SPECS = (
    {
        "name": "GBINSTALL_E",
        "offset": 1 * MIB,
        "bytes": 128 * MIB,
        "type_guid": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
    },
    {
        "name": "GBINSTALL",
        "offset": 129 * MIB,
        "bytes": 128 * MIB,
        "type_guid": "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7",
    },
    {
        "name": "GBPAYLOAD",
        "offset": 257 * MIB,
        "bytes": 26 * GIB,
        "type_guid": "0fc63daf-8483-4772-8e79-3d69d8477de4",
    },
)


def run(*args):
    """Run a preparation command and stop on its first failure."""
    return subprocess.run(
        [str(argument) for argument in args],
        check=True,
    )


def validate_preparation_vm():
    """Require the dedicated boot mode, QEMU hypervisor and marked USB device."""
    command_line = pathlib.Path("/proc/cmdline").read_text()
    require(
        "gbrunch.prepare_usb=1" in command_line,
        "Not preparation mode",
    )
    vendor = pathlib.Path("/sys/class/dmi/id/sys_vendor").read_text().strip()
    require(vendor == "QEMU", "Must be QEMU preparation VM")

    serial_path = pathlib.Path("/sys/class/block/vda/serial")
    usb_serial = serial_path.read_text().strip()
    require(
        usb_serial == EXPECTED_USB_SERIAL,
        "Wrong target serial",
    )


def hash_source_range(path, offset, byte_count):
    """Hash an exact source-disk range, rejecting a short read."""
    hasher = hashlib.sha256()
    with pathlib.Path(path).open("rb", buffering=0) as stream:
        stream.seek(offset)
        remaining = byte_count
        while remaining:
            block = stream.read(min(4 * MIB, remaining))
            require(bool(block), "Source partition short read")
            hasher.update(block)
            remaining -= len(block)
    return hasher.hexdigest()


def verify_source_compatibility_image(source_layout, source_path=SOURCE_DEVICE):
    """Verify the exact tested 64 MiB V7 compatibility image before copying."""
    compatibility = next(
        (
            partition
            for partition in source_layout["parts"]
            if partition["name"] == "GBRUNCH"
        ),
        None,
    )
    require(
        compatibility is not None
        and compatibility["bytes"] == 64 * MIB,
        "Source compatibility partition is missing or has the wrong size",
    )
    actual_hash = hash_source_range(
        source_path,
        compatibility["offset"],
        compatibility["bytes"],
    )
    require(
        actual_hash == COMPAT_HASH,
        "Source compatibility image does not match the tested V7 payload",
    )
    return actual_hash


def load_and_validate_request():
    """Check requested USB geometry and confirm the source is the verified read-only SSD."""
    request = json.loads((WORK_DIR / "prepare-request.json").read_text())
    usb_bytes = capacity(USB_DEVICE)
    require(
        usb_bytes == request["usb_bytes"]
        and MIN_USB_BYTES <= usb_bytes <= MAX_USB_BYTES,
        "USB capacity mismatch",
    )
    require(
        usb_bytes % SECTOR_SIZE == 0,
        "USB capacity is not sector aligned",
    )

    with SOURCE_DEVICE.open("rb") as source_stream:
        read_only = struct.unpack(
            "I",
            fcntl.ioctl(source_stream.fileno(), 0x125E, bytes(4)),
        )[0]
    require(read_only == 1, "Source must be read-only")

    source_bytes = capacity(SOURCE_DEVICE)
    require(
        source_bytes == request["source_bytes"],
        "Source size changed",
    )
    source_layout = read_layout(SOURCE_DEVICE)
    source_by_name = {
        partition["name"]: partition
        for partition in source_layout["parts"]
    }
    require(
        all(
            source_by_name.get(name, {}).get("guid") == expected_guid
            for name, expected_guid in SOURCE_GUIDS.items()
        ),
        "Wrong source GPT",
    )
    verify_source_compatibility_image(source_layout, SOURCE_DEVICE)
    return request, usb_bytes, source_bytes


def build_target_gpt(usb_bytes, specs=PARTITION_SPECS):
    """Build a protective MBR and CRC-valid primary/backup GPT for the USB."""
    require(
        usb_bytes % SECTOR_SIZE == 0,
        "USB capacity is not sector aligned",
    )
    sectors = usb_bytes // SECTOR_SIZE
    require(
        sectors > 2 * 34 + GPT_ENTRY_COUNT,
        "USB is too small for GPT metadata",
    )

    table = bytearray(GPT_TABLE_BYTES)
    partitions = []
    occupied_extents = []

    for index, spec in enumerate(specs):
        name = spec["name"]
        offset = spec["offset"]
        byte_count = spec["bytes"]
        type_guid = spec["type_guid"]
        encoded_name = name.encode("utf-16le")

        require(
            len(encoded_name) <= 72,
            "GPT partition name exceeds the 36-character limit",
        )
        require(
            offset % SECTOR_SIZE == 0
            and byte_count > 0
            and byte_count % SECTOR_SIZE == 0,
            "GPT partition offsets and sizes must be sector aligned",
        )

        first_lba = offset // SECTOR_SIZE
        last_lba = (offset + byte_count) // SECTOR_SIZE - 1
        require(
            34 <= first_lba <= last_lba < sectors - 34,
            "GPT partition lies outside the usable USB range",
        )
        require(
            all(
                last_lba < old_start or first_lba > old_end
                for old_start, old_end in occupied_extents
            ),
            "GPT partition extents overlap",
        )
        occupied_extents.append((first_lba, last_lba))

        partition_guid = str(uuid.uuid4())
        entry = bytearray(GPT_ENTRY_SIZE)
        entry[:16] = uuid.UUID(type_guid).bytes_le
        entry[16:32] = uuid.UUID(partition_guid).bytes_le
        struct.pack_into(
            "<QQQ",
            entry,
            32,
            first_lba,
            last_lba,
            0,
        )
        entry[56 : 56 + len(encoded_name)] = encoded_name
        start = index * GPT_ENTRY_SIZE
        table[start : start + GPT_ENTRY_SIZE] = entry

        partitions.append(
            {
                "index": index + 1,
                "name": name,
                "type_guid": type_guid,
                "guid": partition_guid,
                "offset": offset,
                "bytes": byte_count,
                "attributes": 0,
            }
        )

    last_usable_lba = sectors - 34
    require(
        all(end_lba <= last_usable_lba for _, end_lba in occupied_extents),
        "GPT partition overlaps backup metadata",
    )

    table_crc = zlib.crc32(table) & 0xFFFFFFFF
    primary_header = bytearray(SECTOR_SIZE)
    primary_header[:8] = b"EFI PART"
    struct.pack_into(
        "<IIII",
        primary_header,
        8,
        0x00010000,
        92,
        0,
        0,
    )
    struct.pack_into(
        "<QQQQ",
        primary_header,
        24,
        1,
        sectors - 1,
        34,
        last_usable_lba,
    )
    primary_header[56:72] = uuid.uuid4().bytes_le
    struct.pack_into(
        "<QIII",
        primary_header,
        72,
        2,
        GPT_ENTRY_COUNT,
        GPT_ENTRY_SIZE,
        table_crc,
    )
    struct.pack_into(
        "<I",
        primary_header,
        16,
        zlib.crc32(primary_header[:92]) & 0xFFFFFFFF,
    )

    backup_header = bytearray(primary_header)
    struct.pack_into(
        "<QQ",
        backup_header,
        24,
        sectors - 1,
        1,
    )
    struct.pack_into(
        "<Q",
        backup_header,
        72,
        sectors - 33,
    )
    struct.pack_into("<I", backup_header, 16, 0)
    struct.pack_into(
        "<I",
        backup_header,
        16,
        zlib.crc32(backup_header[:92]) & 0xFFFFFFFF,
    )

    protective_mbr = bytearray(SECTOR_SIZE)
    protective_mbr[450] = 0xEE
    struct.pack_into(
        "<II",
        protective_mbr,
        454,
        1,
        sectors - 1,
    )
    protective_mbr[510:512] = b"\x55\xaa"

    return {
        "sectors": sectors,
        "partitions": partitions,
        "mbr": bytes(protective_mbr),
        "primary_header": bytes(primary_header),
        "table": bytes(table),
        "backup_table_lba": sectors - 33,
        "backup_header": bytes(backup_header),
    }


def write_all_at(stream, offset, payload):
    """Write a complete metadata or image payload at a fixed device offset."""
    stream.seek(offset)
    remaining = memoryview(payload)
    while remaining:
        written = stream.write(remaining)
        require(written is not None and written > 0, "Short write to installer USB")
        remaining = remaining[written:]


def validate_installer_image(installer_image):
    """Reject a missing or truncated installer image before touching the USB."""
    image = pathlib.Path(installer_image)
    require(
        image.is_file() and not image.is_symlink(),
        "Installer image must be a regular, non-symlink file",
    )
    required_size = max(
        spec["offset"] + spec["bytes"]
        for spec in PARTITION_SPECS[:2]
    )
    require(
        image.stat().st_size >= required_size,
        "Installer image is shorter than the fixed installer partitions",
    )
    return image


def copy_installer_partitions(installer_image, target_stream):
    """Copy both fixed installer images and return their expected SHA-256 hashes."""
    installer_image = validate_installer_image(installer_image)
    partition_hashes = {}

    with installer_image.open("rb") as source_stream:
        for spec in PARTITION_SPECS[:2]:
            source_stream.seek(spec["offset"])
            target_stream.seek(spec["offset"])
            remaining = spec["bytes"]
            hasher = hashlib.sha256()

            while remaining:
                block_size = min(4 * MIB, remaining)
                block = source_stream.read(block_size)
                require(
                    len(block) == block_size,
                    "Short read from installer image: " + spec["name"],
                )
                hasher.update(block)
                write_all_at(
                    target_stream,
                    target_stream.tell(),
                    block,
                )
                remaining -= len(block)

            partition_hashes[spec["name"]] = hasher.hexdigest()

    return partition_hashes


def hash_stream_range(stream, offset, byte_count):
    """Hash an exact range from an already-open target device."""
    hasher = hashlib.sha256()
    stream.seek(offset)
    remaining = byte_count
    while remaining:
        block = stream.read(min(4 * MIB, remaining))
        require(bool(block), "Installer USB readback was truncated")
        hasher.update(block)
        remaining -= len(block)
    return hasher.hexdigest()


def verify_installer_partition_readback(target_stream, expected_hashes):
    """Verify the complete contents of each copied installer partition."""
    for spec in PARTITION_SPECS[:2]:
        expected_hash = expected_hashes[spec["name"]]
        actual_hash = hash_stream_range(
            target_stream,
            spec["offset"],
            spec["bytes"],
        )
        require(
            actual_hash == expected_hash,
            "Installer partition readback mismatch: " + spec["name"],
        )


def write_installer_usb(gpt, installer_image):
    """Copy and verify installer images, then publish backup-first GPT metadata."""
    installer_image = validate_installer_image(installer_image)
    validate_preparation_vm()
    require(
        capacity(USB_DEVICE) == gpt["sectors"] * SECTOR_SIZE,
        "USB capacity changed after GPT planning",
    )

    with USB_DEVICE.open("r+b", buffering=0) as target_stream:
        fcntl.flock(
            target_stream.fileno(),
            fcntl.LOCK_EX | fcntl.LOCK_NB,
        )

        # Do not publish a partition table until both installer partitions
        # have been copied and read back successfully.
        expected_hashes = copy_installer_partitions(
            installer_image,
            target_stream,
        )
        os.fsync(target_stream.fileno())
        verify_installer_partition_readback(
            target_stream,
            expected_hashes,
        )

        # Commit the backup GPT first, the primary copy second, and the
        # protective MBR last so the kernel never sees an advertised partial layout.
        metadata_writes = (
            (
                gpt["backup_table_lba"] * SECTOR_SIZE,
                gpt["table"],
            ),
            (
                (gpt["sectors"] - 1) * SECTOR_SIZE,
                gpt["backup_header"],
            ),
            (
                2 * SECTOR_SIZE,
                gpt["table"],
            ),
            (
                SECTOR_SIZE,
                gpt["primary_header"],
            ),
            (0, gpt["mbr"]),
        )
        for offset, payload in metadata_writes:
            write_all_at(target_stream, offset, payload)

        os.fsync(target_stream.fileno())
        fcntl.ioctl(target_stream.fileno(), 0x125F)


def create_payload_filesystem(payload_device):
    """Format and mount the dedicated GBPAYLOAD partition."""
    run(
        "mdev",
        "-s",
    )
    run(
        "mke2fs",
        "-F",
        "-t",
        "ext4",
        "-m",
        "0",
        "-i",
        "1048576",
        "-L",
        "GBPAYLOAD",
        "-O",
        "^metadata_csum_seed,^orphan_file",
        payload_device,
    )
    PAYLOAD_MOUNT.mkdir(exist_ok=True)
    run(
        "mount",
        "-t",
        "ext4",
        payload_device,
        PAYLOAD_MOUNT,
    )


def copy_source_sparse(source_bytes):
    """Copy the read-only source image while preserving zero runs and hashing bytes."""
    source_hash = hashlib.sha256()
    source_path = PAYLOAD_MOUNT / "source.raw"
    copied_bytes = 0

    with SOURCE_DEVICE.open("rb", buffering=0) as source_stream:
        with source_path.open("xb", buffering=0) as output_stream:
            while copied_bytes < source_bytes:
                block_size = min(4 * MIB, source_bytes - copied_bytes)
                block = source_stream.read(block_size)
                require(bool(block), "Source short read")
                require(
                    len(block) == block_size,
                    "Source image changed or truncated during copy",
                )
                source_hash.update(block)

                if block.strip(b"\0"):
                    written = output_stream.write(block)
                    require(
                        written == len(block),
                        "Short write while copying source image",
                    )
                else:
                    output_stream.seek(len(block), 1)

                copied_bytes += len(block)
                if copied_bytes % GIB < 4 * MIB:
                    print(
                        "Copying payload %.1f / %.1f GB"
                        % (copied_bytes / 1e9, source_bytes / 1e9),
                        flush=True,
                    )

            output_stream.truncate(source_bytes)
            os.fsync(output_stream.fileno())

    return {
        "path": str(source_path),
        "bytes": source_bytes,
        "sha256": source_hash.hexdigest(),
    }


def write_source_manifest(request, source_record):
    """Write the local-source provenance record inside the payload filesystem."""
    manifest = {
        "format": "GBRUNCH standalone source v1",
        "source_bytes": source_record["bytes"],
        "source_sha256": source_record["sha256"],
        "compat_sha256": COMPAT_HASH,
        "official_recovery": request["official_recovery"],
        "assembly_manifest": request["assembly_manifest"],
    }
    (PAYLOAD_MOUNT / "SOURCE-MANIFEST.json").write_text(
        json.dumps(manifest, indent=2) + "\n"
    )
    os.sync()
    return manifest


def hash_file(path):
    """Calculate a streaming SHA-256 digest."""
    hasher = hashlib.sha256()
    with pathlib.Path(path).open("rb", buffering=0) as stream:
        for block in iter(lambda: stream.read(4 * MIB), b""):
            hasher.update(block)
    return hasher.hexdigest()


def verify_payload_readback(expected_sha256):
    """Unmount, fsck, remount read-only and verify the copied source file."""
    run("umount", PAYLOAD_MOUNT)
    run(
        "e2fsck",
        "-f",
        "-n",
        "/dev/vda3",
    )
    run(
        "mount",
        "-t",
        "ext4",
        "-o",
        "ro,noload",
        "/dev/vda3",
        PAYLOAD_MOUNT,
    )
    try:
        actual_sha256 = hash_file(PAYLOAD_MOUNT / "source.raw")
        require(
            actual_sha256 == expected_sha256,
            "USB payload readback mismatch",
        )
    finally:
        run("umount", PAYLOAD_MOUNT)

    return actual_sha256


def verify_usb_gpt(expected_gpt):
    """Read the device's GPT back and compare every expected partition field."""
    actual_layout = read_layout(USB_DEVICE)
    actual_by_name = {
        partition["name"]: partition
        for partition in actual_layout["parts"]
    }
    expected_by_name = {
        partition["name"]: partition
        for partition in expected_gpt["partitions"]
    }
    require(
        set(actual_by_name) == set(expected_by_name),
        "USB GPT readback partition names do not match",
    )

    for name, expected in expected_by_name.items():
        actual = actual_by_name[name]
        for field in (
            "index",
            "type_guid",
            "guid",
            "offset",
            "bytes",
            "attributes",
        ):
            require(
                actual[field] == expected[field],
                f"USB GPT readback mismatch for {name}: {field}",
            )


def main():
    """Run all guarded preparation phases and report a verified USB payload."""
    validate_preparation_vm()
    request, usb_bytes, source_bytes = load_and_validate_request()
    gpt = build_target_gpt(usb_bytes)
    installer_image = WORK_DIR / "installer.img"
    write_installer_usb(gpt, installer_image)
    verify_usb_gpt(gpt)

    create_payload_filesystem("/dev/vda3")
    try:
        source_record = copy_source_sparse(source_bytes)
        manifest = write_source_manifest(request, source_record)
    finally:
        run("umount", PAYLOAD_MOUNT)

    verify_payload_readback(source_record["sha256"])
    verify_usb_gpt(gpt)

    result = {
        "passed": True,
        "usb_bytes": usb_bytes,
        "payload": manifest,
        "readback_sha256": source_record["sha256"],
        "payload_fsck_passed": True,
    }
    (WORK_DIR / "prepare-result.json").write_text(
        json.dumps(result, indent=2) + "\n"
    )
    print("STANDALONE_USB_PREP_PASS", flush=True)


if __name__ == "__main__":
    try:
        main()
        (WORK_DIR / "status.txt").write_text("0\n")
    except Exception:
        traceback.print_exc()
        (WORK_DIR / "status.txt").write_text("1\n")
