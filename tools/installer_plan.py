#!/usr/bin/env python3
"""Device identity, source/Windows policy and immutable partition planning.

This module has no write path. It inspects disks and produces/revalidates plans.
GPT byte layouts remain owned by disk_layout.py.
"""

import fcntl
import hashlib
import json
import os
import pathlib
import stat
import struct
import uuid

from disk_layout import capacity, read_layout, require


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
