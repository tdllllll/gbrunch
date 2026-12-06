#!/usr/bin/env python3
"""Inspect or maintain userdata only inside the isolated local tool VM.

The source userdata region is retained. Expansion copies into unused tail space,
checks and resizes the copy, then commits GPT. Reset formats a fresh filesystem
in that same unused region. Original GPT records are saved on the separate work
disk before any partition-table write.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import pathlib
import stat
import struct
import subprocess
import uuid
import zlib

from inspect_recovery import gpt

DISK = pathlib.Path("/dev/vdb")
WORK = pathlib.Path("/work")
USER_GUID = "45c696f1-184d-4cc9-8cd9-ac0c710a35e6"
EXTRA_GUIDS = {
    "GBRUNCH": "4ab7c001-7400-4bab-b412-43cbd52b9fb1",
    "GBVENDOR": "4ab7c002-7400-4bab-b412-43cbd52b9fb1",
    "GBLOG": "4ab7c003-7400-4bab-b412-43cbd52b9fb1",
}
TARGET_BYTES = 64 << 30
ORIGINAL_USERDATA = (14598275072, 4336885760)
COPY_CHUNK = 4 << 20


def require(condition, message):
    if not condition:
        raise ValueError(message)


def write_all(stream, data, description):
    view = memoryview(data)
    written = 0
    while view:
        count = stream.write(view)
        require(count is not None and count > 0, f"Short write while writing {description}.")
        written += count
        view = view[count:]
    return written


def disk_capacity():
    size_path = pathlib.Path("/sys/class/block/vdb/size")
    require(size_path.is_file(), "The isolated source disk /dev/vdb is missing.")
    sectors = int(size_path.read_text().strip())
    require(sectors > 0, "The isolated source disk has invalid capacity.")
    return sectors * 512


def layout(disk):
    """Validate both GPT copies and the GBRUNCH-specific partition profile."""
    with pathlib.Path(disk).open("rb", buffering=0) as stream:
        parts = gpt(stream)
        stream.seek(0)
        mbr = stream.read(512)
        header = stream.read(512)
        require(len(mbr) == 512 and len(header) == 512,
                "Truncated MBR or primary GPT header.")

        table_lba, entry_count, entry_size = struct.unpack_from("<QII", header, 72)
        require(
            table_lba == 2 and entry_count == 128 and entry_size == 128,
            "Unsupported userdata GPT geometry.",
        )
        table_bytes = entry_count * entry_size
        stream.seek(table_lba * 512)
        table = stream.read(table_bytes)
        require(len(table) == table_bytes, "Truncated primary GPT entry array.")

        backup_lba = struct.unpack_from("<Q", header, 32)[0]
        stream.seek(backup_lba * 512)
        backup_header = stream.read(512)
        require(len(backup_header) == 512, "Truncated backup GPT header.")

        backup_table_lba, backup_count, backup_entry_size = struct.unpack_from(
            "<QII", backup_header, 72
        )
        require(
            (backup_count, backup_entry_size) == (entry_count, entry_size),
            "Primary and backup GPT geometry differ.",
        )
        stream.seek(backup_table_lba * 512)
        backup_table = stream.read(table_bytes)
        require(
            len(backup_table) == table_bytes and backup_table == table,
            "Primary and backup GPT entry arrays differ.",
        )

    require(mbr[510:512] == b"\x55\xaa", "Invalid protective MBR signature.")
    require(mbr[450] == 0xEE, "The disk is missing its protective GPT MBR entry.")

    by_name = {part["name"]: part for part in parts}
    require(len(by_name) == len(parts), "Duplicate GPT partition names.")
    require(
        {"userdata", *EXTRA_GUIDS}.issubset(by_name),
        "The disk is missing a required GBRUNCH partition.",
    )

    userdata = by_name["userdata"]
    require(
        userdata["guid"] == USER_GUID and userdata["index"] == 1,
        "Unexpected userdata partition identity.",
    )
    require(
        userdata["bytes"] >= ORIGINAL_USERDATA[1],
        "The existing userdata partition is smaller than the validated source geometry.",
    )

    for name, expected_guid in EXTRA_GUIDS.items():
        require(
            by_name[name]["guid"] == expected_guid,
            f"Unexpected {name} partition GUID.",
        )

    require(
        by_name["GBRUNCH"]["bytes"] == 64 << 20
        and by_name["GBLOG"]["bytes"] == 256 << 20,
        "Unexpected GBRUNCH or GBLOG partition size.",
    )

    intervals = sorted(
        (part["offset"], part["offset"] + part["bytes"]) for part in parts
    )
    require(
        all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:])),
        "GPT partitions overlap.",
    )

    return parts, userdata, mbr, header, table, backup_header


def superblock(disk, offset):
    with pathlib.Path(disk).open("rb", buffering=0) as stream:
        stream.seek(offset + 1024)
        data = stream.read(1024)

    require(len(data) == 1024, "Truncated ext4 userdata superblock.")
    require(struct.unpack_from("<H", data, 56)[0] == 0xEF53, "Userdata is not ext4.")

    log_block_size = struct.unpack_from("<I", data, 24)[0]
    require(log_block_size <= 6, "Unsupported ext4 block size.")
    block_size = 1024 << log_block_size

    block_count = struct.unpack_from("<I", data, 4)[0]
    free_blocks = struct.unpack_from("<I", data, 12)[0]
    if struct.unpack_from("<I", data, 96)[0] & 0x80:
        block_count += struct.unpack_from("<I", data, 0x150)[0] << 32
        free_blocks += struct.unpack_from("<I", data, 0x158)[0] << 32

    return {
        "block_size": block_size,
        "filesystem_bytes": block_count * block_size,
        "free_bytes": free_blocks * block_size,
        "inode_count": struct.unpack_from("<I", data, 0)[0],
        "free_inodes": struct.unpack_from("<I", data, 16)[0],
        "filesystem_uuid": str(uuid.UUID(bytes=data[104:120])),
    }


@contextlib.contextmanager
def loop(offset, size, readonly):
    require(offset >= 0 and size > 0, "Invalid loop-device range.")
    control = os.open("/dev/loop-control", os.O_RDWR)
    try:
        number = fcntl.ioctl(control, 0x4C82)
    finally:
        os.close(control)

    require(number >= 0, "Unable to allocate a loop device.")
    node = pathlib.Path(f"/dev/loop{number}")
    if not node.exists():
        os.mknod(node, stat.S_IFBLK | 0o600, os.makedev(7, number))
    require(node.exists(), "Allocated loop device node is missing.")

    source_fd = os.open(DISK, os.O_RDONLY if readonly else os.O_RDWR)
    loop_fd = os.open(node, os.O_RDWR)
    attached = False
    try:
        fcntl.ioctl(loop_fd, 0x4C00, source_fd)
        attached = True
        info = struct.pack(
            "=QQQQQIIII64s64s32sQQ",
            0, 0, 0, offset, size, number, 0, 0, 1 if readonly else 0,
            str(DISK).encode().ljust(64, b"\0"), bytes(64), bytes(32), 0, 0,
        )
        fcntl.ioctl(loop_fd, 0x4C04, info)
        yield node
    finally:
        if attached:
            fcntl.ioctl(loop_fd, 0x4C01)
        os.close(loop_fd)
        os.close(source_fd)


def command(name, *args, allowed=(0,)):
    with (WORK / (name + ".txt")).open("wb") as output:
        result = subprocess.run(
            [str(arg) for arg in args],
            stdout=output,
            stderr=subprocess.STDOUT,
        )
    require(
        result.returncode in allowed,
        f"{name} returned unexpected exit status {result.returncode}.",
    )
    return result.returncode


def save(name, value):
    (WORK / name).write_text(json.dumps(value, indent=2) + "\n")
    os.sync()


def plan_target(parts, header, backup_header, capacity):
    require(capacity % 512 == 0, "Disk capacity is not sector-aligned.")
    target_size = TARGET_BYTES
    backup_table_lba = struct.unpack_from("<Q", backup_header, 72)[0]
    old_backup_array_start = backup_table_lba * 512
    old_backup_header_end = (
        struct.unpack_from("<Q", header, 32)[0] + 1
    ) * 512

    last_existing_partition = max(
        (part["offset"] + part["bytes"] for part in parts),
        default=0,
    )
    start = (last_existing_partition + (1 << 20) - 1) // (1 << 20) * (1 << 20)

    if start < old_backup_header_end and start + target_size > old_backup_array_start:
        start = (old_backup_header_end + (1 << 20) - 1) // (1 << 20) * (1 << 20)

    last_lba = capacity // 512 - 1
    require(
        start + target_size <= (last_lba - 32) * 512,
        "Not enough unused tail space for 64GiB userdata.",
    )
    require(
        start + target_size <= old_backup_array_start or start >= old_backup_header_end,
        "Planned userdata region overlaps the current backup GPT.",
    )
    return start, target_size, last_lba


def validate_request():
    command_line = pathlib.Path("/proc/cmdline").read_text()
    require(
        "gbrunch.userdata_vm=1" in command_line,
        "This program must run inside the isolated userdata VM.",
    )
    marker = WORK / "GBRUNCH-USERDATA-MARKER.txt"
    require(
        marker.read_text() == "GBRUNCH isolated userdata maintenance\n",
        "Invalid userdata maintenance work-disk marker.",
    )

    request = json.loads((WORK / "request.json").read_text())
    require(
        request.get("action") in {"inspect", "diagnose", "expand", "reset"},
        "Unsupported userdata maintenance action.",
    )
    require(request.get("gib") == 64, "Only the validated 64GiB target is supported.")
    if request["action"] == "diagnose":
        require(
            "gbrunch.userdata_overlay=1" in command_line,
            "Diagnostic journal replay requires the isolated qcow2 overlay mode.",
        )
    return request


def inspect_userdata(userdata, capacity):
    before = superblock(DISK, userdata["offset"])
    require(
        before["filesystem_bytes"] <= userdata["bytes"],
        "Userdata filesystem extends beyond its GPT partition.",
    )
    return {
        "disk_bytes": capacity,
        "userdata_partition": userdata,
        "before": before,
        "original_region_retained": True,
        "phase": "inspection",
    }


def diagnose_overlay(report, userdata):
    # The source block device is read-only at the QEMU block layer. Writable
    # loop access is redirected to the disposable overlay attached to /dev/vdb.
    with loop(userdata["offset"], userdata["bytes"], False) as node:
        report["journal_replay_exit"] = command(
            "journal-replay", "/bin/e2fsck", "-p", "-E", "journal_only",
            node, allowed=(0, 1, 4, 8, 12),
        )
        save("report.json", report)
        command("filesystem-after-replay", "/bin/dumpe2fs", "-h", node)
        report["after_replay"] = superblock(DISK, userdata["offset"])
        report["replayed_fsck_exit"] = command(
            "fsck-after-replay", "/bin/e2fsck", "-f", "-n", node,
            allowed=(0, 4, 8, 12),
        )
        for kind in ("user", "group", "project"):
            command(
                "replayed-quota-" + kind,
                "/bin/debugfs", "-R", "list_quota " + kind, node,
                allowed=(0, 1),
            )
        directories = (
            ("root", "/"),
            ("dalvik-cache", "/dalvik-cache/x86_64"),
            ("settings", "/user_de/0/com.android.providers.settings"),
        )
        for name, directory in directories:
            command(
                "replayed-directory-" + name,
                "/bin/debugfs", "-R", "ls -l " + directory, node,
                allowed=(0, 1),
            )

    report["phase"] = "overlay diagnosis complete"
    save("report.json", report)


def verify_original_geometry(userdata):
    require(
        (userdata["offset"], userdata["bytes"]) == ORIGINAL_USERDATA,
        "Already relocated or unsupported userdata geometry.",
    )


def copy_userdata_to_tail(userdata, start):
    source_hash = hashlib.sha256()
    with DISK.open("r+b", buffering=0) as disk:
        for position in range(0, userdata["bytes"], COPY_CHUNK):
            length = min(COPY_CHUNK, userdata["bytes"] - position)
            disk.seek(userdata["offset"] + position)
            block = disk.read(length)
            require(len(block) == length, "Short read from original userdata.")
            source_hash.update(block)

            disk.seek(start + position)
            write_all(disk, block, "new userdata copy")

        os.fsync(disk.fileno())

        target_hash = hashlib.sha256()
        disk.seek(start)
        remaining = userdata["bytes"]
        while remaining:
            block = disk.read(min(COPY_CHUNK, remaining))
            require(block, "Short read while verifying userdata copy.")
            target_hash.update(block)
            remaining -= len(block)

    require(
        target_hash.digest() == source_hash.digest(),
        "Userdata copy readback hash mismatch; GPT remains unchanged.",
    )
    return source_hash.hexdigest()


def format_fresh_userdata(start, target_size, filesystem_uuid):
    features = (
        "none,has_journal,ext_attr,dir_index,filetype,extent,casefold,sparse_super,"
        "large_file,huge_file,uninit_bg,dir_nlink,extra_isize,quota,project,verity"
    )
    with loop(start, target_size, False) as node:
        command(
            "format-fresh", "/bin/mke2fs", "-F", "-t", "ext4", "-b", "4096",
            "-I", "512", "-i", "16384", "-m", "0", "-O", features,
            "-E", "encoding=utf8-12.1,lazy_itable_init=0,lazy_journal_init=0,nodiscard",
            "-J", "size=64", "-U", filesystem_uuid, "-M", "/data", node,
        )
        command("fsck-fresh", "/bin/e2fsck", "-f", "-n", node)
        command("filesystem-after", "/bin/dumpe2fs", "-h", node)
        for kind in ("user", "group", "project"):
            command(
                "fresh-quota-" + kind,
                "/bin/debugfs", "-R", "list_quota " + kind, node,
                allowed=(0, 1),
            )


def resize_copied_userdata(start, target_size):
    with loop(start, target_size, False) as node:
        command("fsck-copy", "/bin/e2fsck", "-p", "-f", node, allowed=(0, 1))
        command("resize", "/bin/resize2fs", node)
        command("fsck-expanded", "/bin/e2fsck", "-f", "-n", node)
        command("filesystem-after", "/bin/dumpe2fs", "-h", node)


def build_userdata_gpt(parts, userdata, mbr, header, table, last_lba, start, target_size):
    require(userdata["guid"] == USER_GUID and userdata["index"] == 1,
            "Refusing to resize an unrecognized userdata partition.")
    require(start % 512 == 0 and target_size > 0 and target_size % 512 == 0,
            "New userdata offset and size must be sector-aligned.")
    first_usable = struct.unpack_from("<Q", header, 40)[0]
    last_usable = last_lba - len(table) // 512 - 1
    new_first_lba = start // 512
    new_last_lba = (start + target_size) // 512 - 1
    require(
        new_first_lba >= first_usable and new_last_lba <= last_usable,
        "New userdata region exceeds the GPT usable LBA range.",
    )
    new_start = start
    new_end = start + target_size
    for part in parts:
        if part["name"] == "userdata":
            continue
        old_start = part["offset"]
        old_end = old_start + part["bytes"]
        require(new_end <= old_start or new_start >= old_end,
                f"New userdata region overlaps {part['name']}.")
    table_sectors = len(table) // 512
    require(table_sectors > 0 and len(table) % 512 == 0,
            "Invalid primary GPT entry-array length.")

    new_table = bytearray(table)
    entry_offset = (userdata["index"] - 1) * 128
    new_entry = bytearray(new_table[entry_offset:entry_offset + 128])
    require(len(new_entry) == 128, "Truncated userdata GPT entry.")
    struct.pack_into(
        "<QQ", new_entry, 32, start // 512, (start + target_size) // 512 - 1
    )
    new_table[entry_offset:entry_offset + 128] = new_entry

    for part in parts:
        if part["name"] == "userdata":
            continue
        offset = (part["index"] - 1) * 128
        require(
            table[offset:offset + 128] == new_table[offset:offset + 128],
            f"Non-userdata GPT entry unexpectedly changed: {part['name']}.",
        )

    new_header = bytearray(header)
    struct.pack_into("<Q", new_header, 32, last_lba)
    struct.pack_into("<Q", new_header, 48, last_lba - table_sectors - 1)
    struct.pack_into("<I", new_header, 88, zlib.crc32(new_table))
    struct.pack_into("<I", new_header, 16, 0)
    struct.pack_into("<I", new_header, 16, zlib.crc32(new_header[:92]))

    backup_header = bytearray(new_header)
    struct.pack_into("<QQ", backup_header, 24, last_lba, 1)
    struct.pack_into("<Q", backup_header, 72, last_lba - table_sectors)
    struct.pack_into("<I", backup_header, 16, 0)
    struct.pack_into("<I", backup_header, 16, zlib.crc32(backup_header[:92]))

    new_mbr = bytearray(mbr)
    require(new_mbr[510:512] == b"\x55\xaa" and new_mbr[450] == 0xEE,
            "Invalid protective MBR before userdata GPT update.")
    struct.pack_into("<I", new_mbr, 458, min(last_lba, 0xFFFFFFFF))
    return new_table, new_header, backup_header, new_mbr, table_sectors


def commit_gpt(disk_path, new_table, new_header, backup_header, new_mbr,
               last_lba, table_sectors):
    backup_table_offset = (last_lba - table_sectors) * 512
    backup_header_offset = last_lba * 512
    primary_writes = ((1024, new_table), (512, new_header), (0, new_mbr))

    with pathlib.Path(disk_path).open("r+b", buffering=0) as disk:
        # Commit the backup copy first; verify it before replacing the primary.
        disk.seek(backup_table_offset)
        write_all(disk, new_table, "backup GPT entry array")
        disk.seek(backup_header_offset)
        write_all(disk, backup_header, "backup GPT header")
        os.fsync(disk.fileno())

        disk.seek(backup_table_offset)
        require(disk.read(len(new_table)) == new_table,
                "Backup GPT entry-array readback mismatch.")
        disk.seek(backup_header_offset)
        require(disk.read(len(backup_header)) == backup_header,
                "Backup GPT header readback mismatch.")

        for offset, data in primary_writes:
            disk.seek(offset)
            write_all(disk, data, "primary GPT metadata")
        os.fsync(disk.fileno())

        for offset, data in primary_writes:
            disk.seek(offset)
            require(disk.read(len(data)) == data,
                    f"Primary GPT readback mismatch at byte offset {offset}.")


def restore_original_gpt(disk_path, original_mbr, original_header,
                         original_table, original_backup_header):
    old_backup_lba = struct.unpack_from("<Q", original_backup_header, 24)[0]
    old_backup_table_lba = struct.unpack_from("<Q", original_backup_header, 72)[0]
    backup_table_offset = old_backup_table_lba * 512
    backup_header_offset = old_backup_lba * 512

    with pathlib.Path(disk_path).open("r+b", buffering=0) as disk:
        disk.seek(backup_table_offset)
        write_all(disk, original_table, "restored backup GPT entry array")
        disk.seek(backup_header_offset)
        write_all(disk, original_backup_header, "restored backup GPT header")
        os.fsync(disk.fileno())

        disk.seek(backup_table_offset)
        require(disk.read(len(original_table)) == original_table,
                "Restored backup GPT entry-array readback mismatch.")
        disk.seek(backup_header_offset)
        require(disk.read(len(original_backup_header)) == original_backup_header,
                "Restored backup GPT header readback mismatch.")

        for offset, data in (
            (1024, original_table),
            (512, original_header),
            (0, original_mbr),
        ):
            disk.seek(offset)
            write_all(disk, data, "restored primary GPT metadata")
        os.fsync(disk.fileno())

        for offset, data in (
            (1024, original_table),
            (512, original_header),
            (0, original_mbr),
        ):
            disk.seek(offset)
            require(disk.read(len(data)) == data,
                    f"Restored primary GPT readback mismatch at byte offset {offset}.")

    # Reparse both copies, including CRCs and protective MBR signature.
    restored_parts, *_ = layout(disk_path)
    return restored_parts

def main():
    request = validate_request()
    parts, userdata, mbr, header, table, backup_header = layout(DISK)
    capacity = disk_capacity()
    require(
        struct.unpack_from("<Q", header, 32)[0] == capacity // 512 - 1,
        "The current backup GPT header is not at the end of the source disk.",
    )
    before = superblock(DISK, userdata["offset"])
    require(
        before["filesystem_bytes"] <= userdata["bytes"],
        "Userdata filesystem exceeds its current GPT partition.",
    )

    report = inspect_userdata(userdata, capacity)
    save("report.json", report)

    with loop(userdata["offset"], userdata["bytes"], True) as node:
        command("filesystem-before", "/bin/dumpe2fs", "-h", node)
        report["readonly_fsck_exit"] = command(
            "fsck-before", "/bin/e2fsck", "-f", "-n", node,
            allowed=(0, 4, 8, 12),
        )
        for kind in ("user", "group", "project"):
            command(
                "quota-" + kind, "/bin/debugfs", "-R", "list_quota " + kind,
                node, allowed=(0, 1),
            )
        command("root-directory", "/bin/debugfs", "-R", "ls -l /", node, allowed=(0, 1))
        command(
            "dalvik-cache", "/bin/debugfs", "-R", "ls -l /dalvik-cache/x86_64",
            node, allowed=(0, 1),
        )

    if request["action"] == "diagnose":
        diagnose_overlay(report, userdata)
        return
    if request["action"] == "inspect":
        report["phase"] = "inspection complete"
        save("report.json", report)
        return

    verify_original_geometry(userdata)
    start, target_size, last_lba = plan_target(parts, header, backup_header, capacity)
    if request["action"] == "expand":
        require(
            report["readonly_fsck_exit"] in (0, 4),
            "Original userdata failed readonly fsck; expansion refused.",
        )

    report.update(phase="preparing", new_offset=start, new_bytes=target_size)
    save("report.json", report)

    for name, data in (
        ("original-mbr.bin", mbr),
        ("original-primary-header.bin", header),
        ("original-table.bin", table),
        ("original-backup-header.bin", backup_header),
    ):
        (WORK / name).write_bytes(data)
    os.sync()

    if request["action"] == "reset":
        report["phase"] = "formatting fresh userdata in unused tail space"
        save("report.json", report)
        format_fresh_userdata(start, target_size, before["filesystem_uuid"])
        report["fresh_userdata"] = True
    else:
        report["phase"] = "copying original userdata"
        save("report.json", report)
        report["copy_sha256"] = copy_userdata_to_tail(userdata, start)
        report["phase"] = "checking and resizing copied userdata"
        save("report.json", report)
        resize_copied_userdata(start, target_size)

    after = superblock(DISK, start)
    require(
        after["filesystem_bytes"] == target_size
        and after["filesystem_uuid"] == before["filesystem_uuid"],
        "New userdata filesystem size or UUID validation failed.",
    )

    new_table, new_header, new_backup, new_mbr, table_sectors = build_userdata_gpt(
        parts, userdata, mbr, header, table, last_lba, start, target_size
    )
    report.update(phase="committing GPT", after=after)
    save("report.json", report)

    try:
        commit_gpt(
            DISK, new_table, new_header, new_backup, new_mbr, last_lba, table_sectors
        )
        new_parts, new_userdata, *_ = layout(DISK)
        require(
            new_userdata["offset"] == start and new_userdata["bytes"] == target_size,
            "Committed userdata GPT geometry does not match the validated filesystem.",
        )
        for old_part in parts:
            if old_part["name"] == "userdata":
                continue
            new_part = next(
                (part for part in new_parts if part["index"] == old_part["index"]),
                None,
            )
            require(
                new_part == old_part,
                f"Non-userdata partition changed during GPT commit: {old_part['name']}.",
            )
    except Exception as commit_error:
        try:
            restore_original_gpt(DISK, mbr, header, table, backup_header)
        except Exception as restore_error:
            raise RuntimeError(
                f"GPT commit failed ({commit_error!r}) and automatic restoration failed "
                f"({restore_error!r}); preserve the local backups and disk."
            ) from restore_error
        raise RuntimeError(
            f"GPT commit failed and the original primary/backup GPT was restored: "
            f"{commit_error!r}"
        ) from commit_error

    report["phase"] = "complete"
    save("report.json", report)


if __name__ == "__main__":
    main()
