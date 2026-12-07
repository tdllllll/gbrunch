#!/usr/bin/env python3
"""GBRUNCH experimental Linux installer: only validated GPT free space is writable.
Default operation is plan. Windows filesystems are never mounted or resized.
Source is V7 external SSD; Google bytes are copied locally, never distributed.
"""
import argparse
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import uuid

from disk_layout import (
    capacity,
    gpt,
    gpt_payload,
    next_free_gpt_index,
    read_layout,
    require,
)
from googlebook_boot_menu import render as render_boot_menu


MiB = 1 << 20
GiB = 1 << 30

ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
BASIC = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
COMPAT_HASH = "77cb6ec0e399a944a020b5d7d55d03dbd1bb5a2ba01012be91d315987ab69722"

SOURCE_GUIDS = {
    "GBRUNCH": "4ab7c001-7400-4bab-b412-43cbd52b9fb1",
    "GBVENDOR": "4ab7c002-7400-4bab-b412-43cbd52b9fb1",
    "GBLOG": "4ab7c003-7400-4bab-b412-43cbd52b9fb1",
}
EXPECTED = {
    "userdata",
    "KERN-A",
    "super",
    "KERN-B",
    "ROOT-B",
    "KERN-C",
    "ROOT-C",
    "OEM",
    "ota_recovery_a",
    "ota_recovery_b",
    "EFI-SYSTEM",
    "boot_a",
    "boot_b",
    "vbmeta_a",
    "vbmeta_b",
    "metadata",
    "init_boot_a",
    "init_boot_b",
    "vendor_boot_a",
    "vendor_boot_b",
    "pvmfw_a",
    "pvmfw_b",
    "misc",
    "RWFW-A",
    "RWFW-B",
    "recovery_a",
    "recovery_b",
    "desktop_security_persist",
    "desktop_security_storage",
    "frp_persist",
    "GBRUNCH",
    "GBVENDOR",
    "GBLOG",
}


def sha_file(path, chunk_size=4 * MiB, progress=None):
    path = pathlib.Path(path)
    total_bytes = path.stat().st_size
    hasher = hashlib.sha256()
    bytes_read = 0

    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(chunk_size), b""):
            hasher.update(block)
            bytes_read += len(block)
            if progress is not None:
                progress(bytes_read, total_bytes)

    require(
        bytes_read == total_bytes,
        "File changed or truncated while hashing: " + str(path),
    )
    return hasher.hexdigest()


def sha_range(path, offset, size):
    hasher = hashlib.sha256()
    with open(path, "rb", buffering=0) as stream:
        stream.seek(offset)
        remaining = size
        while remaining:
            block = stream.read(min(remaining, 4 * MiB))
            require(bool(block), "Short read")
            hasher.update(block)
            remaining -= len(block)
    return hasher.hexdigest()


def digest(value):
    serialized = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(serialized).hexdigest()


def identity(path, fixture=False):
    """Return stable device identity, rejecting anything outside policy."""
    device_path = pathlib.Path(path).resolve()
    device_stat = device_path.stat()

    if fixture:
        require(
            stat.S_ISREG(device_stat.st_mode),
            "Fixture mode accepts regular files only",
        )
        return dict(
            path=str(device_path),
            bytes=device_stat.st_size,
            inode=device_stat.st_ino,
            device=device_stat.st_dev,
            serial="FILE-FIXTURE",
        )

    require(
        stat.S_ISBLK(device_stat.st_mode),
        "A whole physical block disk is required",
    )
    if device_path.name.startswith("loop"):
        return standalone_loop_identity(device_path, device_stat)
    if device_path.name.startswith("nbd"):
        from toolbox_source import verify_nbd_identity

        return verify_nbd_identity(device_path, device_stat)

    sysfs_path = pathlib.Path("/sys/class/block") / device_path.name
    require(
        sysfs_path.exists() and not (sysfs_path / "partition").exists(),
        "Whole disk required",
    )
    require(
        not device_path.name.startswith(("loop", "ram", "dm-", "md")),
        "Virtual/mapped disks are not installer targets",
    )

    with open(device_path, "rb") as stream:
        sector_size = struct.unpack(
            "I",
            fcntl.ioctl(stream, 0x1268, bytes(4)),
        )[0]
    require(sector_size == 512, "512-byte sectors required")

    sysfs_device = str(sysfs_path.resolve())
    serial = ""
    serial_paths = (
        sysfs_path / "device/serial",
        sysfs_path / "serial",
        sysfs_path / "device/wwid",
    )
    for serial_path in serial_paths:
        try:
            if serial_path.exists():
                serial = serial_path.read_text().strip()
                break
        except OSError:
            continue

    return dict(
        path=str(device_path),
        bytes=capacity(device_path),
        rdev=device_stat.st_rdev,
        sysfs=sysfs_device,
        serial=serial or "NO-SERIAL",
        usb="/usb" in sysfs_device,
    )


def standalone_loop_identity(path, device_stat):
    """Allow only the verified read-only source image on our USB payload."""
    sysfs_path = pathlib.Path("/sys/class/block") / path.name
    backing_file = (sysfs_path / "loop/backing_file").read_text().strip()
    require(
        backing_file == "/payload/source.raw",
        "Unrecognized loop backing file",
    )

    source_image = pathlib.Path(backing_file)
    source_stat = source_image.stat()
    require(
        stat.S_ISREG(source_stat.st_mode),
        "Payload must be a regular file",
    )

    mount_rows = [
        line.split()
        for line in pathlib.Path("/proc/self/mountinfo").read_text().splitlines()
    ]
    payload_mount = next(
        (row for row in mount_rows if row[4] == "/payload"),
        None,
    )
    require(
        payload_mount is not None
        and "ro" in payload_mount[5].split(",")
        and payload_mount[payload_mount.index("-") + 1] == "ext4",
        "Payload filesystem must be read-only ext4",
    )

    payload_device = pathlib.Path("/sys/dev/block") / payload_mount[2]
    payload_device = payload_device.resolve()
    require(
        (payload_device / "partition").exists(),
        "Payload must be on a USB partition",
    )
    parent_usb = identity("/dev/" + payload_device.parent.name)
    require(parent_usb["usb"], "Payload must be on USB media")

    verification_marker = json.loads(
        pathlib.Path("/run/standalone-source-verified.json").read_text()
    )
    manifest_path = pathlib.Path("/payload/SOURCE-MANIFEST.json")
    manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    manifest = json.loads(manifest_path.read_text())
    expected_marker = dict(
        path=backing_file,
        inode=source_stat.st_ino,
        device=source_stat.st_dev,
        bytes=source_stat.st_size,
        sha256=manifest["source_sha256"],
        manifest_sha256=manifest_hash,
    )
    require(
        verification_marker == expected_marker,
        "Payload verification record changed",
    )

    with open(path, "rb") as loop_stream:
        read_only = struct.unpack(
            "I",
            fcntl.ioctl(loop_stream, 0x125E, bytes(4)),
        )[0]
    require(read_only == 1, "Source loop must be read-only")
    require(
        capacity(path) == source_stat.st_size,
        "Loop must expose the complete source image",
    )

    return dict(
        path=str(path),
        bytes=source_stat.st_size,
        rdev=device_stat.st_rdev,
        sysfs=str(sysfs_path.resolve()),
        serial="USB-IMAGE:" + parent_usb["serial"],
        usb=True,
        payload_identity=verification_marker,
        parent_usb=parent_usb,
    )


def unmounted(path):
    """Refuse disks with mounted partitions, active swap, or device-mapper users."""
    device_name = pathlib.Path(path).resolve().name
    sysfs_path = pathlib.Path("/sys/class/block") / device_name
    partition_nodes = [
        node
        for node in sysfs_path.glob(device_name + "*")
        if (node / "partition").exists()
    ]
    nodes = [sysfs_path, *partition_nodes]
    device_ids = {
        (node / "dev").read_text().strip()
        for node in nodes
        if (node / "dev").exists()
    }

    mountinfo = pathlib.Path("/proc/self/mountinfo").read_text().splitlines()
    for line in mountinfo:
        mounted_device_id = line.split()[2]
        require(
            mounted_device_id not in device_ids,
            "Disk has mounted filesystems; refusing",
        )

    swap_entries = pathlib.Path("/proc/swaps").read_text().splitlines()[1:]
    for entry in swap_entries:
        swap_path = pathlib.Path(entry.split()[0])
        is_active_block_swap = (
            swap_path.exists()
            and stat.S_ISBLK(swap_path.stat().st_mode)
            and (
                f"{os.major(swap_path.stat().st_rdev)}:"
                f"{os.minor(swap_path.stat().st_rdev)}"
            ) in device_ids
        )
        require(
            not is_active_block_swap,
            "Disk has active swap",
        )

    for node in nodes:
        require(
            not any((node / "holders").glob("*")),
            "Disk has active mapped/RAID holders",
        )


def _unallocated_extents(target_layout):
    """Return MiB-aligned free extents inside the target GPT usable range."""
    first_lba, last_lba = struct.unpack_from("<QQ", target_layout["header"], 40)
    disk_start = first_lba * 512
    disk_end = (last_lba + 1) * 512

    cursor = ((disk_start + MiB - 1) // MiB) * MiB
    gaps = []
    for partition in sorted(target_layout["parts"], key=lambda item: item["offset"]):
        partition_start = partition["offset"]
        if partition_start > cursor:
            gaps.append((cursor, partition_start))

        partition_end = partition_start + partition["bytes"]
        cursor = ((partition_end + MiB - 1) // MiB) * MiB

    if cursor < disk_end:
        gaps.append((cursor, disk_end))
    return gaps


def _allocate_new_partitions(source_layout, target_layout, userdata_gib, fixture):
    """Allocate each source partition into one contiguous free target extent."""
    existing = target_layout["parts"]
    used_indices = {partition["index"] for partition in existing}
    free_slots = [
        index for index in range(1, 129)
        if index not in used_indices
    ]
    source_partitions = sorted(
        source_layout["parts"],
        key=lambda partition: partition["index"],
    )
    require(
        len(free_slots) >= len(source_partitions),
        "Not enough free GPT entries",
    )

    requested = []
    for partition in source_partitions:
        if partition["name"] == "userdata":
            size = 64 * MiB if fixture and userdata_gib == 0 else userdata_gib * GiB
        else:
            size = partition["bytes"]
        aligned_size = ((size + MiB - 1) // MiB) * MiB
        requested.append((partition, aligned_size))

    total_bytes = sum(size for _, size in requested)
    gap = next(
        (
            (start, end)
            for start, end in _unallocated_extents(target_layout)
            if end - start >= total_bytes
        ),
        None,
    )
    require(
        gap is not None,
        f"Need one unallocated extent of {total_bytes / GiB:.2f} GiB. "
        "Shrink Windows first; this installer does not resize NTFS.",
    )

    allocation_start, _ = gap
    cursor = allocation_start
    new_partitions = []
    for slot, (partition, size) in zip(free_slots, requested):
        destination_name = (
            "GBRUNCH_EFI"
            if partition["name"] == "EFI-SYSTEM"
            else partition["name"]
        )
        new_partitions.append(
            dict(
                index=slot,
                name=destination_name,
                source_name=partition["name"],
                offset=cursor,
                bytes=size,
                source_offset=partition["offset"],
                source_bytes=partition["bytes"],
                guid=str(uuid.uuid4()),
                type_guid=partition["type_guid"],
                attributes=partition["attributes"],
            )
        )
        cursor += size

    return new_partitions, allocation_start, cursor, total_bytes


def _validate_userdata_size(userdata_gib, fixture):
    """Accept only the supported userdata sizes, plus the test-only zero mode."""
    require(
        userdata_gib in (16, 32, 48, 64) or (fixture and userdata_gib == 0),
        "Unsupported userdata size",
    )


def _inspect_source_profile(source, source_layout):
    """Verify the complete known source profile and its immutable V7 payload."""
    source_by_name = {
        partition["name"]: partition
        for partition in source_layout["parts"]
    }
    require(
        set(source_by_name) == EXPECTED
        and len(source_by_name) == len(source_layout["parts"]),
        "Source is not the known Ruby/GBRUNCH partition profile",
    )

    for name, expected_guid in SOURCE_GUIDS.items():
        require(
            source_by_name[name]["guid"] == expected_guid,
            "Unexpected source compatibility GUID",
        )

    compatibility_partition = source_by_name["GBRUNCH"]
    require(
        compatibility_partition["bytes"] == 64 * MiB,
        "Unexpected compatibility partition size",
    )
    require(
        sha_range(
            source,
            compatibility_partition["offset"],
            64 * MiB,
        ) == COMPAT_HASH,
        "Source must contain the tested V7 compatibility image",
    )
    return source_by_name


def _inspect_windows_target(target, target_layout):
    """Require a clean Windows target with an ESP and an identifiable NTFS volume."""
    target_partitions = target_layout["parts"]
    require(
        not any(
            partition["name"] in EXPECTED
            or partition["name"] == "GBRUNCH_EFI"
            for partition in target_partitions
        ),
        "Destination already contains Googlebook partition names",
    )
    require(
        any(partition["type_guid"] == ESP for partition in target_partitions),
        "Destination lacks a Windows EFI partition",
    )

    windows_guids = []
    with open(target, "rb") as target_stream:
        for partition in target_partitions:
            if partition["type_guid"] != BASIC:
                continue

            target_stream.seek(partition["offset"])
            boot_sector = target_stream.read(512)
            require(
                len(boot_sector) == 512,
                "Could not read the complete Windows partition boot sector",
            )
            require(
                boot_sector[3:11] != b"-FVE-FS-",
                "BitLocker volume detected; disable/decrypt it before installation",
            )
            if boot_sector[3:11] == b"NTFS    ":
                windows_guids.append(partition["guid"])

    require(
        bool(windows_guids),
        "Destination must contain an identifiable NTFS Windows partition",
    )
    return windows_guids


def make_plan(source, target, userdata_gib=32, fixture=False):
    """Inspect both disks and create a checksummed, non-writing install plan."""
    source_identity = identity(source, fixture)
    target_identity = identity(target, fixture)
    require(
        source_identity["path"] != target_identity["path"]
        and (fixture or source_identity["rdev"] != target_identity["rdev"]),
        "Source and destination are the same disk",
    )

    if not fixture:
        require(
            source_identity["usb"],
            "Source must be the external USB Googlebook SSD",
        )
        require(
            not target_identity["usb"],
            "Destination must be an internal disk",
        )
        unmounted(source)
        unmounted(target)

    _validate_userdata_size(userdata_gib, fixture)
    source_layout = read_layout(source)
    target_layout = read_layout(target)
    _inspect_source_profile(source, source_layout)
    windows_guids = _inspect_windows_target(target, target_layout)

    (
        new_partitions,
        allocation_start,
        allocation_end,
        total_bytes,
    ) = _allocate_new_partitions(
        source_layout,
        target_layout,
        userdata_gib,
        fixture,
    )

    plan = dict(
        version=1,
        source=source_identity,
        target=target_identity,
        source_gpt_sha256=source_layout["hash"],
        target_gpt_sha256=target_layout["hash"],
        source_compat_sha256=COMPAT_HASH,
        existing_partitions=target_layout["parts"],
        new_partitions=new_partitions,
        allocation_start=allocation_start,
        allocation_end=allocation_end,
        required_bytes=total_bytes,
        userdata_gib=userdata_gib,
        fixture=fixture,
        windows_guids=windows_guids,
        userdata="fresh; external Android data is preserved, not migrated",
        boot_order=(
            "new GBRUNCH entry appended; existing Windows priority is retained"
        ),
    )
    plan["plan_sha256"] = digest(plan)
    return plan

def _validate_planned_partition(
    partition,
    source_by_name,
    existing_guids,
    existing_indices,
    usable_start,
    usable_end,
    plan,
):
    """Validate one planned GPT entry against its source and target layout."""
    original = source_by_name[partition["source_name"]]
    require(
        1 <= partition["index"] <= 128
        and partition["index"] not in existing_indices
        and partition["guid"] not in existing_guids,
        "Plan collides with existing GPT entries",
    )
    uuid.UUID(partition["guid"])

    require(
        partition["source_offset"] == original["offset"]
        and partition["source_bytes"] == original["bytes"]
        and partition["type_guid"] == original["type_guid"]
        and partition["attributes"] == original["attributes"],
        "Source partition mapping changed",
    )
    expected_name = (
        "GBRUNCH_EFI"
        if original["name"] == "EFI-SYSTEM"
        else original["name"]
    )
    require(
        partition["name"] == expected_name,
        "Unexpected destination partition name",
    )

    if partition["name"] == "userdata":
        expected_size = (
            64 * MiB
            if plan["fixture"] and plan["userdata_gib"] == 0
            else plan["userdata_gib"] * GiB
        )
    else:
        expected_size = (
            (original["bytes"] + MiB - 1) // MiB
        ) * MiB

    require(
        partition["bytes"] == expected_size
        and partition["offset"] % MiB == 0,
        "Unexpected new extent size/alignment",
    )

    start = partition["offset"]
    end = start + partition["bytes"]
    require(
        usable_start <= start < end <= usable_end,
        "Plan outside GPT usable space",
    )
    return start, end


def validate_plan_layout(plan, source_layout, target_layout):
    """Revalidate a saved plan against fresh source and destination GPT data."""
    existing = target_layout["parts"]
    existing_guids = {partition["guid"] for partition in existing}
    existing_indices = {partition["index"] for partition in existing}
    source_by_name = {
        partition["name"]: partition
        for partition in source_layout["parts"]
    }
    new_partitions = plan["new_partitions"]

    require(
        len(new_partitions) == len(source_by_name)
        and {partition["source_name"] for partition in new_partitions}
        == set(source_by_name),
        "Plan does not cover the source profile",
    )
    require(
        len({partition["index"] for partition in new_partitions})
        == len(new_partitions)
        and len({partition["guid"] for partition in new_partitions})
        == len(new_partitions),
        "Duplicate new GPT entries",
    )

    first_lba, last_lba = struct.unpack_from("<QQ", target_layout["header"], 40)
    usable_start = first_lba * 512
    usable_end = (last_lba + 1) * 512
    spans = []

    for partition in new_partitions:
        start, end = _validate_planned_partition(
            partition,
            source_by_name,
            existing_guids,
            existing_indices,
            usable_start,
            usable_end,
            plan,
        )
        require(
            all(
                end <= old["offset"]
                or start >= old["offset"] + old["bytes"]
                for old in existing
            ),
            "Plan overlaps an existing Windows partition",
        )
        spans.append((start, end))

    spans.sort()
    require(
        all(left[1] <= right[0] for left, right in zip(spans, spans[1:])),
        "New extents overlap",
    )
    require(
        plan["existing_partitions"] == existing,
        "Existing GPT entries changed",
    )
    require(
        plan["userdata_gib"] in (16, 32, 48, 64)
        or (plan["fixture"] and plan["userdata_gib"] == 0),
        "Unsupported userdata allocation",
    )


def command(log, name, *args):
    """Run a helper command and retain its combined output in the install log."""
    output_path = log / f"{name}.txt"
    with output_path.open("wb") as output:
        result = subprocess.run(
            [str(argument) for argument in args],
            stdout=output,
            stderr=subprocess.STDOUT,
        )
    require(result.returncode == 0, f"{name} failed; see installer log")


def save(log, name, value):
    """Persist one JSON status/plan record before proceeding to the next phase."""
    path = log / name
    path.write_text(json.dumps(value, indent=2) + "\n")
    with path.open("rb") as stream:
        os.fsync(stream.fileno())
    os.sync()


def write_all(fd, data, offset):
    """Write every byte at the requested offset, failing on a short write."""
    while data:
        written = os.pwrite(fd, data, offset)
        require(written > 0, "Short write")
        data = data[written:]
        offset += written


class Writer:
    """Restrict installer writes to extents recorded in the reviewed plan."""

    def __init__(self, fd, plan):
        self.fd = fd
        self.parts = plan["new_partitions"]

    def write(self, offset, data):
        write_end = offset + len(data)
        is_planned = any(
            partition["offset"] <= offset
            and write_end <= partition["offset"] + partition["bytes"]
            for partition in self.parts
        )
        require(is_planned, "Write escaped planned free-space partitions")
        write_all(self.fd, data, offset)


def copy_partition(
    source_fd,
    destination_fd,
    writer,
    source_path,
    target_path,
    partition,
    local_path=None,
):
    """Copy one source/local payload into its planned extent and verify readback."""
    local_file = pathlib.Path(local_path) if local_path is not None else None
    copy_size = (
        local_file.stat().st_size
        if local_file is not None
        else partition["source_bytes"]
    )
    require(
        0 < copy_size <= partition["bytes"],
        "Partition source size exceeds its planned destination",
    )

    read_fd = os.open(local_file, os.O_RDONLY) if local_file is not None else source_fd
    source_offset = 0 if local_file is not None else partition["source_offset"]
    hasher = hashlib.sha256()
    try:
        for position in range(0, copy_size, 4 * MiB):
            length = min(4 * MiB, copy_size - position)
            block = os.pread(read_fd, length, source_offset + position)
            require(
                len(block) == length,
                f"{source_path} short read in {partition['name']}",
            )
            hasher.update(block)
            writer.write(partition["offset"] + position, block)
    finally:
        if local_file is not None:
            os.close(read_fd)

    os.fsync(destination_fd)
    expected_digest = hasher.hexdigest()
    actual_digest = sha_range(target_path, partition["offset"], copy_size)
    require(
        actual_digest == expected_digest,
        "Copy readback failed: " + partition["name"],
    )
    return expected_digest


def _prepare_target_efi_image(
    plan,
    log,
    assets,
    source_layout,
    scratch,
    target_partitions,
):
    """Build and validate the EFI image with target-specific boot metadata."""
    source_path = plan["source"]["path"]
    efi_partition = target_partitions["EFI-SYSTEM"]
    efi_image = scratch / "target-efi.fat"

    with open(source_path, "rb") as source_stream, efi_image.open("wb") as output:
        source_stream.seek(efi_partition["source_offset"])
        image_bytes = source_stream.read(efi_partition["source_bytes"])
        require(
            len(image_bytes) == efi_partition["source_bytes"],
            "Source EFI partition was truncated during preparation",
        )
        output.write(image_bytes)

    if not plan["fixture"]:
        kernel = subprocess.check_output(
            ["mcopy", "-i", str(efi_image), "::/EFI/GBRUNCH/kernel", "-"],
            stderr=subprocess.DEVNULL,
        )
        require(
            hashlib.sha256(kernel).hexdigest()
            == "7816c5d5b3500093e597b7362ecab103d5a32141b100d3eb7a8b33221fce7f41",
            "Source does not contain the tested Google kernel",
        )

    config = subprocess.check_output(
        ["mcopy", "-i", str(efi_image), "::/EFI/GBRUNCH/grub.cfg", "-"],
        stderr=None,
    ).decode()
    kernel_arguments = re.findall(
        r"^\s*linux\s+/EFI/GBRUNCH/kernel\s+(.+)$",
        config,
        re.M,
    )
    require(
        len(kernel_arguments) == 1,
        "Source EFI must have one known Android kernel command line",
    )

    command_line = kernel_arguments[0]
    require(
        "androidboot.init_rc=/oem/init.gbrunch.rc" in command_line,
        "Not a GBRUNCH boot configuration",
    )

    if source_layout is None:
        source_layout = read_layout(source_path)
    source_boot_guid = next(
        partition["guid"]
        for partition in source_layout["parts"]
        if partition["name"] == "boot_a"
    )
    target_boot_guid = target_partitions["boot_a"]["guid"]
    old_argument = "androidboot.boot_part_uuid=" + source_boot_guid
    new_argument = "androidboot.boot_part_uuid=" + target_boot_guid
    require(
        old_argument in command_line,
        "Source boot UUID does not match source GPT",
    )
    command_line = command_line.replace(old_argument, new_argument)

    loader = assets / "internal-BOOTX64.EFI"
    require(loader.is_file(), "Internal GRUB loader asset missing")

    # Keep the Windows EFI System Partition outside the write path.
    command(
        log,
        "efi-label",
        "mlabel",
        "-i",
        efi_image,
        "-N",
        uuid.uuid4().hex[:8],
        "::GBRUNCH_INT",
    )
    grub_config = log / "target-grub.cfg"
    grub_config.write_text(render_boot_menu(command_line))
    command(
        log,
        "efi-config",
        "mcopy",
        "-o",
        "-i",
        efi_image,
        grub_config,
        "::/EFI/GBRUNCH/grub.cfg",
    )
    command(
        log,
        "efi-loader",
        "mcopy",
        "-o",
        "-i",
        efi_image,
        loader,
        "::/EFI/BOOT/BOOTX64.EFI",
    )
    command(log, "efi-fsck", "fsck.fat", "-n", efi_image)
    return efi_image


def _prepare_target_log_image(log, target_partitions, scratch):
    """Create the target-local log filesystem image."""
    log_image = scratch / "target-log.fat"
    with log_image.open("wb") as output:
        output.truncate(target_partitions["GBLOG"]["bytes"])

    format_args = ["mformat", "-i", log_image, "-v", "GBRUNCH_LOG"]
    if target_partitions["GBLOG"]["bytes"] >= 64 * MiB:
        format_args.append("-F")
    command(log, "log-format", *format_args, "::")
    return log_image


def prepare_payloads(plan, log, assets, source_layout=None):
    """Prepare all target images in one workspace before destination writes."""
    target_partitions = {
        partition["source_name"]: partition
        for partition in plan["new_partitions"]
    }
    require(
        {"EFI-SYSTEM", "boot_a", "GBLOG"} <= set(target_partitions),
        "Plan is missing EFI, boot, or log partition",
    )

    scratch = pathlib.Path(tempfile.mkdtemp(prefix="gbrunch-payload-"))
    try:
        efi_image = _prepare_target_efi_image(
            plan,
            log,
            assets,
            source_layout,
            scratch,
            target_partitions,
        )
        log_image = _prepare_target_log_image(log, target_partitions, scratch)
        return {"EFI-SYSTEM": efi_image, "GBLOG": log_image}
    except BaseException:
        shutil.rmtree(scratch, ignore_errors=True)
        raise

def _validate_apply_request(plan, log, confirmation, fixture):
    """Validate the reviewed plan and create a fresh, plan-bound log directory."""
    checksum_fields = dict(plan)
    plan_checksum = checksum_fields.pop("plan_sha256")
    require(
        digest(checksum_fields) == plan_checksum,
        "Plan checksum mismatch",
    )
    require(plan["fixture"] == fixture, "Fixture/live mode mismatch")
    require(
        confirmation == "INSTALL " + plan_checksum[:12],
        "Explicit plan confirmation does not match",
    )
    require(not log.exists(), "Use a new log directory")

    log.mkdir(parents=True)
    save(log, "plan.json", plan)
    return plan["source"]["path"], plan["target"]["path"]


def _inspect_apply_disks(plan, source_path, target_path, fixture):
    """Recheck device identity, GPT, source profile and Windows volumes."""
    require(
        identity(source_path, fixture) == plan["source"]
        and identity(target_path, fixture) == plan["target"],
        "Disk identity changed",
    )
    if not fixture:
        unmounted(source_path)
        unmounted(target_path)

    source_layout = read_layout(source_path)
    target_layout = read_layout(target_path)
    require(
        source_layout["hash"] == plan["source_gpt_sha256"]
        and target_layout["hash"] == plan["target_gpt_sha256"],
        "GPT changed since inspection",
    )

    _inspect_source_profile(source_path, source_layout)
    windows_guids = _inspect_windows_target(target_path, target_layout)
    require(
        windows_guids == plan["windows_guids"],
        "Windows partition identity changed since inspection",
    )
    validate_plan_layout(plan, source_layout, target_layout)
    return source_layout, target_layout

def _save_original_gpt_snapshot(log, target_layout):
    """Persist both original GPT copies before installation preparation."""
    primary = (
        target_layout["mbr"]
        + target_layout["header"]
        + target_layout["table"]
    )
    (log / "original-primary.bin").write_bytes(primary)
    (log / "original-backup.bin").write_bytes(target_layout["tail"])
    os.sync()


def _prepare_apply_payloads(plan, log, assets, source_layout):
    """Prepare all target-specific boot assets before touching destination extents."""
    state = dict(
        phase="preparing boot files",
        gpt_committed=False,
        windows_partitions_untouched=True,
        source_readonly=True,
    )
    save(log, "status.json", state)
    try:
        payloads = prepare_payloads(plan, log, assets, source_layout)
    except Exception as exc:
        state.update(
            phase="failed before installation writes",
            error=repr(exc),
        )
        save(log, "status.json", state)
        raise
    return payloads, state


def _copy_non_userdata_partitions(
    plan,
    source_fd,
    destination_fd,
    writer,
    source_path,
    target_path,
    payloads,
    log,
    state,
    fault,
):
    """Copy each non-userdata partition and verify it before advancing status."""
    for partition in plan["new_partitions"]:
        if partition["source_name"] == "userdata":
            continue

        print("Copying and verifying " + partition["name"], flush=True)
        local_payload = payloads.get(partition["source_name"])
        copy_partition(
            source_fd,
            destination_fd,
            writer,
            source_path,
            target_path,
            partition,
            local_payload,
        )
        state["last_verified_partition"] = partition["name"]
        save(log, "status.json", state)

        if fault == "copy":
            raise RuntimeError("Injected copy failure")


def _format_userdata_partition(target_path, userdata_partition, log, fixture):
    """Format and check ext4 only through a loop device bounded to userdata."""
    loop_device = subprocess.check_output(
        [
            "losetup",
            "--find",
            "--show",
            "--offset",
            str(userdata_partition["offset"]),
            "--sizelimit",
            str(userdata_partition["bytes"]),
            target_path,
        ],
        text=True,
    ).strip()

    try:
        features = (
            "none,has_journal,ext_attr,dir_index,filetype,extent,casefold,"
            "sparse_super,large_file,huge_file,uninit_bg,dir_nlink,extra_isize,"
            "quota,project,verity"
        )
        journal_size = "4" if fixture else "64"
        command(
            log,
            "userdata-format",
            "mke2fs",
            "-F",
            "-t",
            "ext4",
            "-b",
            "4096",
            "-I",
            "512",
            "-i",
            "16384",
            "-m",
            "0",
            "-O",
            features,
            "-E",
            "encoding=utf8-12.1,lazy_itable_init=0,lazy_journal_init=0,nodiscard",
            "-J",
            "size=" + journal_size,
            "-M",
            "/data",
            loop_device,
        )
        command(log, "userdata-fsck", "e2fsck", "-fn", loop_device)
    finally:
        subprocess.run(["losetup", "-d", loop_device], check=True)


def _commit_planned_gpt(
    plan,
    target_layout,
    destination_fd,
    target_path,
    log,
    state,
    transaction,
    fault,
):
    """Commit backup GPT first, then primary GPT, and verify preserved entries."""
    table, primary_header, backup_header = gpt_payload(
        target_layout,
        plan["new_partitions"],
    )
    state["phase"] = "committing GPT"
    save(log, "status.json", state)
    transaction["gpt_started"] = True

    backup_table_offset = (target_layout["backup"] - 32) * 512
    backup_header_offset = target_layout["backup"] * 512
    write_all(destination_fd, table, backup_table_offset)
    write_all(destination_fd, backup_header, backup_header_offset)
    os.fsync(destination_fd)

    if fault == "gpt":
        raise RuntimeError("Injected GPT commit failure")
    if fault == "gpt-interrupt":
        raise KeyboardInterrupt("Injected GPT commit interruption")

    write_all(destination_fd, table, 1024)
    write_all(destination_fd, primary_header, 512)
    os.fsync(destination_fd)

    updated_layout = read_layout(target_path)
    entries_by_index = {
        partition["index"]: partition
        for partition in updated_layout["parts"]
    }
    for original in plan["existing_partitions"]:
        require(
            entries_by_index[original["index"]] == original,
            "Existing Windows GPT entry changed",
        )

    state.update(
        phase="installed; boot registration pending",
        gpt_committed=True,
    )
    save(log, "status.json", state)


def _restore_original_gpt(target_path, target_layout, destination_fd):
    """Restore and read back the exact original primary and backup GPT data."""
    backup_table_offset = (target_layout["backup"] - 32) * 512
    write_all(destination_fd, target_layout["tail"], backup_table_offset)

    original_primary = (
        target_layout["mbr"]
        + target_layout["header"]
        + target_layout["table"]
    )
    write_all(destination_fd, original_primary, 0)
    os.fsync(destination_fd)
    require(
        read_layout(target_path)["hash"] == target_layout["hash"],
        "GPT rollback verification failed",
    )


def _cleanup_payloads(payloads):
    """Remove the temporary workspace that owns prepared partition images."""
    workspace_roots = {
        pathlib.Path(path).parent
        for path in payloads.values()
    }
    for workspace in workspace_roots:
        shutil.rmtree(workspace, ignore_errors=True)


def _write_and_commit_plan(
    plan,
    source_path,
    target_path,
    target_layout,
    payloads,
    log,
    state,
    fixture,
    fault,
):
    """Write only planned extents, verify content, then commit GPT transactionally."""
    state.update(
        phase="writing unallocated space",
        gpt_committed=False,
        windows_partitions_untouched=True,
        source_readonly=True,
    )
    save(log, "status.json", state)

    source_fd = None
    destination_fd = None
    transaction = {"gpt_started": False}

    try:
        source_fd = os.open(source_path, os.O_RDONLY)
        destination_fd = os.open(target_path, os.O_RDWR)
        writer = Writer(destination_fd, plan)
        require(
            identity(source_path, fixture) == plan["source"]
            and identity(target_path, fixture) == plan["target"],
            "Disk identity changed before writes",
        )
        if not fixture:
            fcntl.ioctl(source_fd, 0x125D, struct.pack("I", 1))
            source_readonly = struct.unpack(
                "I",
                fcntl.ioctl(source_fd, 0x125E, bytes(4)),
            )[0]
            require(source_readonly == 1, "Could not protect source read-only")

        fcntl.flock(destination_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _copy_non_userdata_partitions(
            plan,
            source_fd,
            destination_fd,
            writer,
            source_path,
            target_path,
            payloads,
            log,
            state,
            fault,
        )

        userdata_partition = next(
            partition
            for partition in plan["new_partitions"]
            if partition["name"] == "userdata"
        )
        _format_userdata_partition(
            target_path,
            userdata_partition,
            log,
            fixture,
        )

        require(
            identity(source_path, fixture) == plan["source"]
            and identity(target_path, fixture) == plan["target"],
            "Disk identity changed during copy",
        )
        require(
            read_layout(source_path)["hash"] == plan["source_gpt_sha256"],
            "Source GPT changed during copy",
        )
        require(
            read_layout(target_path)["hash"] == plan["target_gpt_sha256"],
            "Destination GPT changed during copy",
        )

        _commit_planned_gpt(
            plan,
            target_layout,
            destination_fd,
            target_path,
            log,
            state,
            transaction,
            fault,
        )
    except BaseException as exc:
        if transaction["gpt_started"]:
            _restore_original_gpt(target_path, target_layout, destination_fd)
        state.update(
            phase="failed; original GPT retained/restored",
            error=repr(exc),
            gpt_committed=False,
        )
        save(log, "status.json", state)
        raise
    finally:
        try:
            if destination_fd is not None:
                os.close(destination_fd)
        finally:
            try:
                if source_fd is not None:
                    os.close(source_fd)
            finally:
                _cleanup_payloads(payloads)


def _boot_order(output):
    match = re.search(r"^BootOrder:\s*(.*)$", output, re.M)
    return match.group(1).strip() if match else None


def _boot_entry_ids(output):
    return set(re.findall(r"^Boot([0-9A-Fa-f]{4})[ *]", output, re.M))


def _register_uefi_entry(plan, target_path, log, state):
    """Append the new boot entry without changing the existing Windows priority."""
    with open(target_path, "rb") as target_stream:
        try:
            fcntl.ioctl(target_stream, 0x125F)
        except OSError as exc:
            state["partition_reread_warning"] = repr(exc)

    try:
        before = subprocess.check_output(["efibootmgr", "-v"], text=True)
        (log / "uefi-before.txt").write_text(before)

        efi_partition = next(
            partition
            for partition in plan["new_partitions"]
            if partition["source_name"] == "EFI-SYSTEM"
        )
        command(
            log,
            "uefi-create",
            "efibootmgr",
            "--create-only",
            "--disk",
            target_path,
            "--part",
            efi_partition["index"],
            "--label",
            "GBRUNCH",
            "--loader",
            r"\EFI\BOOT\BOOTX64.EFI",
        )

        created = subprocess.check_output(["efibootmgr", "-v"], text=True)
        added_entries = _boot_entry_ids(created) - _boot_entry_ids(before)
        require(
            len(added_entries) == 1,
            "Could not identify newly created UEFI entry",
        )

        old_order = _boot_order(before)
        require(bool(old_order), "Existing Windows boot order is unavailable")
        new_order = old_order + "," + next(iter(added_entries))

        try:
            command(log, "uefi-append", "efibootmgr", "--bootorder", new_order)
            after = subprocess.check_output(["efibootmgr", "-v"], text=True)
            require(
                _boot_order(after) == new_order,
                "UEFI boot order verification failed",
            )
        except Exception:
            command(
                log,
                "uefi-order-restore",
                "efibootmgr",
                "--bootorder",
                old_order,
            )
            raise

        (log / "uefi-after.txt").write_text(after)
        state["uefi_entry_created"] = True
    except Exception as exc:
        state["uefi_registration_error"] = repr(exc)
        state["uefi_entry_created"] = False


def apply_plan(plan, log, assets, confirmation, fixture=False, fault=None):
    """Apply a confirmed plan in explicit prepare, copy, GPT, and boot phases."""
    source_path, target_path = _validate_apply_request(
        plan,
        log,
        confirmation,
        fixture,
    )
    source_layout, target_layout = _inspect_apply_disks(
        plan,
        source_path,
        target_path,
        fixture,
    )
    _save_original_gpt_snapshot(log, target_layout)

    # Payload generation is a preparation phase: it must finish before disk writes.
    payloads, state = _prepare_apply_payloads(
        plan,
        log,
        assets,
        source_layout,
    )
    _write_and_commit_plan(
        plan,
        source_path,
        target_path,
        target_layout,
        payloads,
        log,
        state,
        fixture,
        fault,
    )

    # UEFI registration is deliberately post-commit and cannot roll back copied data.
    if not fixture:
        _register_uefi_entry(plan, target_path, log, state)

    state["phase"] = "complete"
    state["source_gpt_unchanged"] = (
        read_layout(source_path)["hash"] == plan["source_gpt_sha256"]
    )
    save(log, "status.json", state)
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--userdata-gib", type=int, default=32)
    parser.add_argument("--plan", type=pathlib.Path, required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--confirm")
    parser.add_argument("--logs", type=pathlib.Path)
    parser.add_argument(
        "--assets",
        type=pathlib.Path,
        default=pathlib.Path("/installer"),
    )
    parser.add_argument("--fixture", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.apply:
        require(
            args.logs is not None and args.confirm is not None,
            "Apply requires logs and exact confirmation",
        )
        plan = json.loads(args.plan.read_text())
        requested_source = str(pathlib.Path(args.source).resolve())
        requested_target = str(pathlib.Path(args.target).resolve())
        require(
            requested_source == plan["source"]["path"]
            and requested_target == plan["target"]["path"],
            "Requested disks differ from saved plan",
        )
        result = apply_plan(
            plan,
            args.logs,
            args.assets,
            args.confirm,
            args.fixture,
        )
        print(json.dumps(result, indent=2))
        return

    require(not args.plan.exists(), "Refusing to overwrite a plan")
    plan = make_plan(
        args.source,
        args.target,
        args.userdata_gib,
        args.fixture,
    )
    args.plan.write_text(json.dumps(plan, indent=2) + "\n")
    print(json.dumps(plan, indent=2))
    print(
        "To apply this exact plan, confirmation is INSTALL "
        + plan["plan_sha256"][:12]
    )


if __name__=='__main__':main()
