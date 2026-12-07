#!/usr/bin/env python3
"""GPT layout primitives shared by installers, builders and recovery tools.

This module owns GPT parsing, geometry validation and metadata generation.
It does not select target devices or perform writes; callers own those policies.
"""
import fcntl
import hashlib
import os
import stat
import struct
import uuid
import zlib

SECTOR_SIZE = 512
GPT_ENTRY_SIZE = 128
GPT_HEADER_SIZE = 92
GPT_SIGNATURE = b"EFI PART"
PROTECTIVE_MBR_SIGNATURE = b"\x55\xaa"


def require(condition, message):
    """Raise a stable validation error instead of relying on optimizable assert."""
    if not condition:
        raise ValueError(message)


def read_exact(stream, length, description):
    data = stream.read(length)
    require(
        len(data) == length,
        f"Truncated {description}: expected {length} bytes",
    )
    return data


def u32(data, offset):
    """Read one little-endian unsigned 32-bit field from a binary structure."""
    return struct.unpack_from("<I", data, offset)[0]


def capacity(path):
    """Return byte capacity for a regular image or a block device."""
    info = os.stat(path)
    if stat.S_ISREG(info.st_mode):
        return info.st_size

    with open(path, "rb", buffering=0) as stream:
        return struct.unpack(
            "Q", fcntl.ioctl(stream, 0x80081272, bytes(8))
        )[0]


def _header_crc(header):
    header_size = struct.unpack_from("<I", header, 12)[0]
    require(
        GPT_HEADER_SIZE <= header_size <= len(header),
        "Invalid GPT header size",
    )
    crc_data = bytearray(header[:header_size])
    stored_crc = struct.unpack_from("<I", crc_data, 16)[0]
    crc_data[16:20] = bytes(4)
    return stored_crc, zlib.crc32(crc_data)


def gpt(stream):
    """Read partitions after validating both GPT headers and both entry arrays."""
    stream.seek(0, os.SEEK_END)
    image_size = stream.tell()
    require(image_size >= 2 * SECTOR_SIZE, "Image is too small to contain GPT")

    stream.seek(SECTOR_SIZE)
    primary_header = read_exact(stream, SECTOR_SIZE, "primary GPT header")
    require(primary_header[:8] == GPT_SIGNATURE, "Invalid primary GPT signature")

    primary_crc, computed_primary_crc = _header_crc(primary_header)
    require(
        computed_primary_crc == primary_crc,
        "Primary GPT header CRC mismatch",
    )

    primary_table_lba, entry_count, entry_size = struct.unpack_from(
        "<QII", primary_header, 72
    )
    require(entry_count > 0, "Primary GPT has no partition entries")
    require(
        entry_size >= GPT_ENTRY_SIZE and entry_size % 8 == 0,
        "Invalid GPT entry size",
    )

    table_bytes = entry_count * entry_size
    require(
        primary_table_lba * SECTOR_SIZE + table_bytes <= image_size,
        "Primary GPT entry array exceeds image",
    )
    stream.seek(primary_table_lba * SECTOR_SIZE)
    primary_entries = read_exact(
        stream, table_bytes, "primary GPT entry array"
    )
    primary_table_crc = struct.unpack_from("<I", primary_header, 88)[0]
    require(
        zlib.crc32(primary_entries) == primary_table_crc,
        "Primary GPT entry-array CRC mismatch",
    )

    backup_lba = struct.unpack_from("<Q", primary_header, 32)[0]
    require(
        backup_lba * SECTOR_SIZE + SECTOR_SIZE <= image_size,
        "Backup GPT header exceeds image",
    )
    stream.seek(backup_lba * SECTOR_SIZE)
    backup_header = read_exact(stream, SECTOR_SIZE, "backup GPT header")
    require(backup_header[:8] == GPT_SIGNATURE, "Invalid backup GPT signature")

    backup_crc, computed_backup_crc = _header_crc(backup_header)
    require(
        computed_backup_crc == backup_crc,
        "Backup GPT header CRC mismatch",
    )

    backup_table_lba, backup_count, backup_entry_size = struct.unpack_from(
        "<QII", backup_header, 72
    )
    require(
        (backup_count, backup_entry_size) == (entry_count, entry_size),
        "Primary and backup GPT geometries differ",
    )

    backup_table_bytes = backup_count * backup_entry_size
    require(
        backup_table_lba * SECTOR_SIZE + backup_table_bytes <= image_size,
        "Backup GPT entry array exceeds image",
    )
    stream.seek(backup_table_lba * SECTOR_SIZE)
    backup_entries = read_exact(
        stream, backup_table_bytes, "backup GPT entry array"
    )
    backup_table_crc = struct.unpack_from("<I", backup_header, 88)[0]
    require(
        zlib.crc32(backup_entries) == backup_table_crc,
        "Backup GPT entry-array CRC mismatch",
    )
    require(
        backup_entries == primary_entries,
        "Primary and backup GPT entry arrays differ",
    )

    partitions = []
    for index in range(entry_count):
        start = index * entry_size
        entry = primary_entries[start : start + entry_size]
        if not any(entry[:16]):
            continue

        first_lba, last_lba, attributes = struct.unpack_from(
            "<QQQ", entry, 32
        )
        require(
            first_lba <= last_lba,
            f"Invalid LBA range in GPT entry {index + 1}",
        )
        name = entry[56:128].decode("utf-16le").rstrip("\0")
        partitions.append(
            {
                "index": index + 1,
                "name": name,
                "offset": first_lba * SECTOR_SIZE,
                "bytes": (last_lba - first_lba + 1) * SECTOR_SIZE,
                "first_lba": first_lba,
                "last_lba": last_lba,
                "attributes": attributes,
                "type_guid": str(uuid.UUID(bytes_le=entry[:16])),
                "guid": str(uuid.UUID(bytes_le=entry[16:32])),
            }
        )

    return partitions


def read_layout(
    path,
    allowed_entry_counts=(128,),
    allow_hybrid_mbr=False,
    require_backup_at_end=True,
):
    """Read a validated GPT snapshot while applying the caller's media policy."""
    with open(path, "rb", buffering=0) as stream:
        partitions = gpt(stream)
        stream.seek(0)
        mbr = read_exact(stream, SECTOR_SIZE, "protective MBR")
        header = read_exact(stream, SECTOR_SIZE, "primary GPT header")

        table_lba, entry_count, entry_size = struct.unpack_from(
            "<QII", header, 72
        )
        require(
            table_lba == 2
            and entry_count in allowed_entry_counts
            and entry_size == GPT_ENTRY_SIZE,
            "Unsupported GPT geometry",
        )

        table_bytes = entry_count * entry_size
        require(
            table_bytes > 0 and table_bytes % SECTOR_SIZE == 0,
            "GPT entry array must occupy whole sectors",
        )
        table_sectors = table_bytes // SECTOR_SIZE
        backup_lba = struct.unpack_from("<Q", header, 32)[0]
        image_size = capacity(path)
        require(
            backup_lba * SECTOR_SIZE + SECTOR_SIZE <= image_size,
            "Backup GPT header exceeds disk",
        )
        if require_backup_at_end:
            require(
                (backup_lba + 1) * SECTOR_SIZE == image_size,
                "GPT must already match disk size",
            )

        stream.seek(backup_lba * SECTOR_SIZE)
        backup_header = read_exact(
            stream, SECTOR_SIZE, "backup GPT header"
        )
        require(
            backup_header[:8] == GPT_SIGNATURE,
            "Invalid backup GPT header",
        )
        backup_table_lba, backup_count, backup_entry_size = struct.unpack_from(
            "<QII", backup_header, 72
        )
        require(
            (backup_count, backup_entry_size) == (entry_count, entry_size),
            "Primary/backup GPT geometry differs",
        )
        require(
            backup_table_lba + table_sectors == backup_lba,
            "Backup GPT entry array is not adjacent to its header",
        )

        stream.seek(table_lba * SECTOR_SIZE)
        table = read_exact(stream, table_bytes, "primary GPT entry array")
        stream.seek(backup_table_lba * SECTOR_SIZE)
        tail = read_exact(
            stream, table_bytes + SECTOR_SIZE, "backup GPT entry array and header"
        )
        require(
            tail[:table_bytes] == table,
            "Primary/backup GPT entry arrays differ",
        )

    require(
        mbr[510:512] == PROTECTIVE_MBR_SIGNATURE,
        "Invalid protective MBR signature",
    )
    has_protective_entry = any(
        mbr[446 + index * 16 + 4] == 0xEE
        for index in range(4)
    )
    require(has_protective_entry, "Protective GPT MBR entry is missing")

    if not allow_hybrid_mbr:
        require(
            mbr[450] == 0xEE
            and all(mbr[446 + index * 16 + 4] == 0 for index in (1, 2, 3)),
            "Hybrid MBR refused",
        )

    spans = sorted(
        (part["offset"], part["offset"] + part["bytes"])
        for part in partitions
    )
    require(
        all(left[1] <= right[0] for left, right in zip(spans, spans[1:])),
        "Overlapping GPT partitions",
    )
    first_usable_lba, last_usable_lba = struct.unpack_from(
        "<QQ", header, 40
    )
    require(
        all(
            first_usable_lba * SECTOR_SIZE <= start
            < end <= (last_usable_lba + 1) * SECTOR_SIZE
            for start, end in spans
        ),
        "Partition outside usable GPT range",
    )

    snapshot_hash = hashlib.sha256(
        mbr + header + table + tail
    ).hexdigest()
    return {
        "parts": partitions,
        "mbr": mbr,
        "header": header,
        "table": table,
        "tail": tail,
        "backup": backup_lba,
        "table_sectors": table_sectors,
        "hash": snapshot_hash,
    }


def next_free_gpt_index(table, entry_count, entry_size=GPT_ENTRY_SIZE, reserved=()):
    """Return the first unused one-based GPT entry index."""
    require(
        entry_size == GPT_ENTRY_SIZE
        and len(table) == entry_count * entry_size,
        "Unsupported GPT entry geometry",
    )
    reserved_indices = set(reserved)

    for zero_based_index in range(entry_count):
        index = zero_based_index + 1
        entry_start = zero_based_index * entry_size
        entry_type_guid = table[entry_start : entry_start + 16]
        if index not in reserved_indices and not any(entry_type_guid):
            return index

    raise ValueError("GPT has no free partition entry")


def _updated_header_crc(header):
    header_size = struct.unpack_from("<I", header, 12)[0]
    require(
        GPT_HEADER_SIZE <= header_size <= len(header),
        "Invalid GPT header size",
    )
    struct.pack_into("<I", header, 16, 0)
    crc = zlib.crc32(header[:header_size])
    struct.pack_into("<I", header, 16, crc)


def gpt_payload(layout, new_partitions, disk_bytes=None):
    """Create matching primary/backup GPT metadata for additional partitions."""
    table = bytearray(layout["table"])
    header = bytearray(layout["header"])

    table_lba, entry_count, entry_size = struct.unpack_from(
        "<QII", header, 72
    )
    require(
        entry_size == GPT_ENTRY_SIZE
        and len(table) == entry_count * entry_size
        and len(table) % SECTOR_SIZE == 0,
        "Unsupported GPT entry-table geometry",
    )
    table_sectors = len(table) // SECTOR_SIZE
    require(table_sectors > 0, "GPT entry table is empty")

    added_spans = []
    for partition in new_partitions:
        index = partition["index"]
        require(
            1 <= index <= entry_count,
            "Planned GPT entry index is outside the entry table",
        )
        entry_offset = (index - 1) * entry_size
        entry_end = entry_offset + entry_size
        require(
            not any(table[entry_offset:entry_end]),
            "Planned GPT slot is occupied",
        )

        offset = partition["offset"]
        size = partition["bytes"]
        require(
            offset >= 0
            and offset % SECTOR_SIZE == 0
            and size > 0
            and size % SECTOR_SIZE == 0,
            "GPT partition offset and size must be positive sector multiples",
        )
        first_lba = offset // SECTOR_SIZE
        last_lba = (offset + size) // SECTOR_SIZE - 1
        added_spans.append((first_lba, last_lba))

        entry = bytearray(entry_size)
        entry[:16] = uuid.UUID(partition["type_guid"]).bytes_le
        entry[16:32] = uuid.UUID(partition["guid"]).bytes_le
        struct.pack_into(
            "<QQQ",
            entry,
            32,
            first_lba,
            last_lba,
            partition["attributes"],
        )

        encoded_name = partition["name"].encode("utf-16le")
        require(
            len(encoded_name) <= 72,
            "GPT partition name is too long",
        )
        entry[56 : 56 + len(encoded_name)] = encoded_name
        table[entry_offset:entry_end] = entry

    backup_lba = layout["backup"]
    if disk_bytes is not None:
        require(
            disk_bytes > 0 and disk_bytes % SECTOR_SIZE == 0,
            "Disk size must be a positive sector multiple",
        )
        backup_lba = disk_bytes // SECTOR_SIZE - 1
        require(
            backup_lba > table_sectors + 2,
            "Disk is too small for the expanded GPT",
        )
        struct.pack_into("<Q", header, 32, backup_lba)
        last_usable_lba = backup_lba - table_sectors - 1
        struct.pack_into("<Q", header, 48, last_usable_lba)

    first_usable_lba, last_usable_lba = struct.unpack_from(
        "<QQ", header, 40
    )
    for first_lba, last_lba in added_spans:
        require(
            first_usable_lba <= first_lba <= last_lba <= last_usable_lba,
            "New partition is outside the GPT usable LBA range",
        )

    existing_spans = [
        (
            partition["offset"] // SECTOR_SIZE,
            (partition["offset"] + partition["bytes"]) // SECTOR_SIZE - 1,
        )
        for partition in layout.get("parts", ())
    ]
    all_spans = sorted(existing_spans + added_spans)
    require(
        all(left[1] < right[0] for left, right in zip(all_spans, all_spans[1:])),
        "New GPT partitions overlap existing or planned partitions",
    )

    table_crc = zlib.crc32(table)
    struct.pack_into("<I", header, 88, table_crc)
    _updated_header_crc(header)

    backup_header = bytearray(header)
    struct.pack_into("<QQ", backup_header, 24, backup_lba, 1)
    backup_table_lba = backup_lba - table_sectors
    struct.pack_into("<Q", backup_header, 72, backup_table_lba)
    _updated_header_crc(backup_header)

    return bytes(table), bytes(header), bytes(backup_header)


# Compatibility name retained for callers that previously imported gpt().
read_gpt_partitions = gpt
