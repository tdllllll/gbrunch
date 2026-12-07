#!/usr/bin/env python3
"""Read-only GPT, Android boot v3/v4 and liblp inspector; no mounts/root needed."""
import argparse
import gzip
import hashlib
import json
import pathlib
import struct
import subprocess

from disk_layout import gpt, read_exact, require, u32


def align(value, boundary):
    require(boundary > 0, "Alignment must be positive")
    return (value + boundary - 1) // boundary * boundary


def digest(data):
    return hashlib.sha256(data).hexdigest()


def writejson(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def _check_table_range(offset, count, entry_size, available, name, minimum_size):
    require(offset <= available, f"{name} table starts outside liblp metadata")
    if count:
        require(entry_size >= minimum_size, f"Invalid {name} entry size")
        require(count * entry_size <= available - offset, f"{name} table exceeds liblp metadata")


def liblp(stream, base):
    """Parse Android liblp metadata while validating table bounds and checksums."""
    stream.seek(base + 4096)
    geometry = read_exact(stream, 4096, "liblp geometry")
    require(u32(geometry, 0) == 0x616c4467, "Invalid liblp geometry magic")

    geometry_size = u32(geometry, 4)
    require(48 <= geometry_size <= len(geometry), "Invalid liblp geometry header size")
    geometry_for_crc = bytearray(geometry[:geometry_size])
    geometry_crc = geometry[8:40]
    geometry_for_crc[8:40] = bytes(32)
    require(digest(geometry_for_crc) == geometry_crc.hex(), "liblp geometry checksum mismatch")

    slot_size, slot_count, logical_block_size = struct.unpack_from("<III", geometry, 40)
    require(slot_size > 0 and slot_count > 0, "Invalid liblp metadata slot geometry")

    slots = []
    for slot_index in range(slot_count * 2):
        stream.seek(base + 12288 + slot_index * slot_size)
        metadata = read_exact(stream, slot_size, f"liblp metadata slot {slot_index}")

        if u32(metadata, 0) != 0x414c5030:
            slots.append({"slot": slot_index, "empty": True})
            continue

        header_size = u32(metadata, 8)
        require(128 <= header_size <= slot_size, "Invalid liblp metadata header size")
        table_bytes = u32(metadata, 44)
        require(header_size + table_bytes <= slot_size, "liblp tables exceed metadata slot")

        header_for_crc = bytearray(metadata[:header_size])
        header_crc = metadata[12:44]
        header_for_crc[12:44] = bytes(32)
        require(digest(header_for_crc) == header_crc.hex(), "liblp metadata header checksum mismatch")
        tables = metadata[header_size : header_size + table_bytes]
        require(digest(tables) == metadata[48:80].hex(), "liblp metadata tables checksum mismatch")

        partition_offset, partition_count, partition_size = struct.unpack_from("<III", metadata, 80)
        extent_offset, extent_count, extent_size = struct.unpack_from("<III", metadata, 92)
        group_offset, group_count, group_size = struct.unpack_from("<III", metadata, 104)
        device_offset, device_count, device_size = struct.unpack_from("<III", metadata, 116)

        _check_table_range(partition_offset, partition_count, partition_size, table_bytes, "partition", 52)
        _check_table_range(extent_offset, extent_count, extent_size, table_bytes, "extent", 24)
        _check_table_range(group_offset, group_count, group_size, table_bytes, "group", 48)
        _check_table_range(device_offset, device_count, device_size, table_bytes, "block-device", 64)

        groups = []
        for index in range(group_count):
            start = header_size + group_offset + index * group_size
            row = metadata[start : start + group_size]
            groups.append(
                dict(
                    name=row[:36].split(b"\0")[0].decode(),
                    flags=u32(row, 36),
                    max_bytes=struct.unpack_from("<Q", row, 40)[0],
                )
            )

        devices = []
        for index in range(device_count):
            start = header_size + device_offset + index * device_size
            row = metadata[start : start + device_size]
            devices.append(
                dict(
                    first_logical_sector=struct.unpack_from("<Q", row, 0)[0],
                    alignment=u32(row, 8),
                    alignment_offset=u32(row, 12),
                    bytes=struct.unpack_from("<Q", row, 16)[0],
                    name=row[24:60].split(b"\0")[0].decode(),
                    flags=u32(row, 60),
                )
            )

        partitions = []
        for index in range(partition_count):
            start = header_size + partition_offset + index * partition_size
            row = metadata[start : start + partition_size]
            first_extent, num_extents, group = struct.unpack_from("<III", row, 40)
            require(first_extent + num_extents <= extent_count, "Partition references missing liblp extents")
            require(group < group_count or group_count == 0, "Partition references missing liblp group")

            extents = []
            for extent_index in range(first_extent, first_extent + num_extents):
                extent_start = header_size + extent_offset + extent_index * extent_size
                extent = metadata[extent_start : extent_start + extent_size]
                num_sectors, target_type, target_sector, source = struct.unpack_from("<QIQI", extent, 0)
                extents.append(
                    dict(
                        bytes=num_sectors * 512,
                        target_type=target_type,
                        target_sector=target_sector,
                        source=source,
                        absolute_offset=base + target_sector * 512 if target_type == 0 else None,
                    )
                )

            partitions.append(
                dict(
                    name=row[:36].split(b"\0")[0].decode(),
                    attributes=u32(row, 36),
                    group=group,
                    bytes=sum(extent["bytes"] for extent in extents),
                    extents=extents,
                )
            )

        slots.append(
            dict(
                slot=slot_index,
                version=list(struct.unpack_from("<HH", metadata, 4)),
                header_bytes=header_size,
                flags=u32(metadata, 128) if header_size >= 132 else None,
                partitions=partitions,
                groups=groups,
                block_devices=devices,
            )
        )

    return dict(
        metadata_max_size=slot_size,
        metadata_slot_count=slot_count,
        logical_block_size=logical_block_size,
        slots=slots,
    )


def decompress(data):
    if data.startswith(b"\x1f\x8b"):
        return gzip.decompress(data)
    if data[:4] in (bytes.fromhex("02214c18"), bytes.fromhex("04224d18")):
        return subprocess.check_output(["lz4", "-d", "-c"], input=data)
    if data.startswith(b"070701"):
        return data
    raise ValueError("Unknown ramdisk compression " + data[:16].hex())


def extract_cpio(data, output):
    """Extract regular files only; record symlinks and ownership without privileged writes."""
    output.mkdir(exist_ok=True)
    position = 0
    rows = []

    while position + 110 <= len(data):
        magic = data[position : position + 6]
        if magic not in (b"070701", b"070702"):
            break

        values = [
            int(data[position + 6 + index * 8 : position + 14 + index * 8], 16)
            for index in range(13)
        ]
        mode, uid, gid, mtime, size, name_size = (
            values[1],
            values[2],
            values[3],
            values[5],
            values[6],
            values[11],
        )
        require(name_size > 0, "Invalid CPIO filename length")
        name_end = position + 110 + name_size
        require(name_end <= len(data), "Truncated CPIO filename")
        name_data = data[position + 110 : name_end]
        require(name_data.endswith(b"\0"), "CPIO filename is not NUL-terminated")
        name = name_data[:-1].decode()
        data_start = align(name_end, 4)
        data_end = data_start + size
        require(data_end <= len(data), f"Truncated CPIO payload for {name!r}")
        file_data = data[data_start:data_end]
        position = align(data_end, 4)

        if name == "TRAILER!!!":
            break

        relative_path = pathlib.PurePosixPath(name)
        require(
            not relative_path.is_absolute() and ".." not in relative_path.parts,
            f"Unsafe CPIO path: {name!r}",
        )

        row = dict(name=name, mode=oct(mode), uid=uid, gid=gid, mtime=mtime, bytes=size)
        file_type = mode & 0o170000
        if file_type == 0o100000:
            destination_parent = output
            for component in relative_path.parts[:-1]:
                destination_parent = destination_parent / component
                require(not destination_parent.is_symlink(), f"Refusing symlinked CPIO directory: {destination_parent}")
                destination_parent.mkdir(exist_ok=True)
            destination = destination_parent / relative_path.name
            require(not destination.is_symlink(), f"Refusing to overwrite symlink: {destination}")
            require(
                destination.parent.resolve().is_relative_to(output.resolve()),
                f"CPIO destination escapes output directory: {destination}",
            )
            destination.write_bytes(file_data)
            row["sha256"] = digest(file_data)
        elif file_type == 0o120000:
            row["symlink"] = file_data.decode(errors="replace")
        rows.append(row)

    writejson(output / "cpio-inventory.json", rows)


def _save_boot_component(destination, filename, payload):
    """Write one extracted boot component and return its integrity metadata."""
    path = destination / filename
    path.write_bytes(payload)
    return {
        "file": filename,
        "bytes": len(payload),
        "sha256": digest(payload),
    }


def _inspect_android_boot(data, info, destination):
    """Extract kernel and ramdisk from Android boot header versions 3 and 4."""
    require(len(data) >= 1580, "Truncated Android boot image header")
    version = u32(data, 40)
    require(
        version in (3, 4),
        f"Unsupported Android boot header version: {version}",
    )
    if version == 4:
        require(
            len(data) >= 1584,
            "Truncated Android boot v4 signature-size field",
        )

    kernel_size, ramdisk_size = struct.unpack_from("<II", data, 8)
    header_size = u32(data, 20)
    kernel_start = 4096
    ramdisk_start = kernel_start + align(kernel_size, 4096)
    require(
        kernel_start + kernel_size <= len(data),
        "Android kernel exceeds boot image",
    )
    require(
        ramdisk_start + ramdisk_size <= len(data),
        "Android ramdisk exceeds boot image",
    )

    info.update(
        header_version=version,
        header_bytes=header_size,
        kernel_bytes=kernel_size,
        ramdisk_bytes=ramdisk_size,
        os_version_raw=u32(data, 16),
        cmdline=data[44:1580].split(b"\0")[0].decode(),
        signature_bytes=u32(data, 1580) if version == 4 else 0,
    )
    if kernel_size:
        info["kernel"] = _save_boot_component(
            destination,
            "kernel",
            data[kernel_start : kernel_start + kernel_size],
        )

    if ramdisk_size:
        ramdisk = data[ramdisk_start : ramdisk_start + ramdisk_size]
        _save_boot_component(destination, "ramdisk", ramdisk)
        unpacked = decompress(ramdisk)
        _save_boot_component(destination, "ramdisk.cpio", unpacked)
        extract_cpio(unpacked, destination / "ramdisk-files")


def _inspect_vendor_boot(data, info, destination):
    """Extract vendor ramdisk fragments and bootconfig from v3/v4 images."""
    require(len(data) >= 2128, "Truncated vendor boot image header")
    version, page_size = struct.unpack_from("<II", data, 8)
    require(
        version in (3, 4),
        f"Unsupported vendor boot header version: {version}",
    )
    require(
        page_size >= 512 and page_size & (page_size - 1) == 0,
        "Invalid vendor boot page size",
    )

    ramdisk_size = u32(data, 24)
    header_size = u32(data, 2096)
    dtb_size = u32(data, 2100)
    require(
        2128 <= header_size <= len(data),
        "Invalid vendor boot header size",
    )

    ramdisk_start = align(header_size, page_size)
    dtb_start = ramdisk_start + align(ramdisk_size, page_size)
    require(
        ramdisk_start + ramdisk_size <= len(data),
        "Vendor ramdisk exceeds image",
    )
    require(
        dtb_start + dtb_size <= len(data),
        "Vendor DTB exceeds image",
    )
    info.update(
        header_version=version,
        page_size=page_size,
        header_bytes=header_size,
        ramdisk_bytes=ramdisk_size,
        dtb_bytes=dtb_size,
        cmdline=data[28:2076].split(b"\0")[0].decode(),
        board_name=data[2080:2096].split(b"\0")[0].decode(),
    )

    if dtb_size:
        _save_boot_component(
            destination,
            "dtb",
            data[dtb_start : dtb_start + dtb_size],
        )

    table_bytes, fragment_count, entry_size, bootconfig_size = (
        struct.unpack_from("<IIII", data, 2112)
    )
    require(
        entry_size >= 108 or fragment_count == 0,
        "Invalid vendor ramdisk fragment entry size",
    )
    require(
        fragment_count * entry_size <= table_bytes,
        "Vendor ramdisk fragment table is truncated",
    )
    table_start = dtb_start + align(dtb_size, page_size)
    bootconfig_start = table_start + align(table_bytes, page_size)
    require(
        bootconfig_start + bootconfig_size <= len(data),
        "Vendor bootconfig exceeds image",
    )
    info.update(
        table_bytes=table_bytes,
        fragment_count=fragment_count,
        entry_bytes=entry_size,
        bootconfig_bytes=bootconfig_size,
        fragments=[],
    )

    for index in range(fragment_count):
        entry_start = table_start + index * entry_size
        entry = data[entry_start : entry_start + entry_size]
        require(
            len(entry) == entry_size,
            "Vendor ramdisk fragment entry is truncated",
        )
        fragment_size, fragment_offset, fragment_type = struct.unpack_from(
            "<III",
            entry,
        )
        fragment_name = entry[12:44].split(b"\0")[0].decode() or "platform"
        require(
            all(char.isalnum() or char in "_-" for char in fragment_name),
            f"Unsafe vendor ramdisk fragment name: {fragment_name!r}",
        )
        require(
            fragment_offset + fragment_size <= ramdisk_size,
            f"Vendor ramdisk fragment {fragment_name!r} exceeds ramdisk",
        )

        fragment_start = ramdisk_start + fragment_offset
        fragment = data[fragment_start : fragment_start + fragment_size]
        output_name = f"fragment-{index}-{fragment_name}"
        info["fragments"].append(
            dict(
                index=index,
                name=fragment_name,
                type=fragment_type,
                offset=fragment_offset,
                bytes=fragment_size,
                board_id=list(struct.unpack_from("<16I", entry, 44)),
            )
        )
        _save_boot_component(destination, output_name, fragment)
        unpacked = decompress(fragment)
        _save_boot_component(destination, output_name + ".cpio", unpacked)
        extract_cpio(unpacked, destination / (output_name + "-files"))

    _save_boot_component(
        destination,
        "bootconfig",
        data[bootconfig_start : bootconfig_start + bootconfig_size],
    )


def boot(data, name, output):
    """Inspect an Android boot or vendor-boot image and extract its components."""
    require(
        bool(name)
        and name not in (".", "..")
        and all(char.isalnum() or char in "_-." for char in name),
        f"Unsafe boot image output name: {name!r}",
    )
    destination = output / name
    destination.mkdir(exist_ok=True)
    info = {"bytes": len(data), "sha256": digest(data)}

    if data[:8] == b"ANDROID!":
        _inspect_android_boot(data, info, destination)
    elif data[:8] == b"VNDRBOOT":
        _inspect_vendor_boot(data, info, destination)
    else:
        info["magic"] = data[:16].hex()

    writejson(destination / "header.json", info)
    return info


def copy_range(stream, start, length, destination):
    hasher = hashlib.sha256()
    with destination.open("wb") as output:
        stream.seek(start)
        remaining = length
        while remaining:
            block_size = min(remaining, 8 << 20)
            block = stream.read(block_size)
            require(len(block) == block_size, "Short read while extracting image range")
            hasher.update(block)
            if not block.strip(b"\0"):
                output.seek(len(block), 1)
            else:
                output.write(block)
            remaining -= len(block)
        output.truncate()
    return hasher.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("image", type=pathlib.Path)
    parser.add_argument("out", type=pathlib.Path)
    parser.add_argument("--extract-logical", nargs="*", default=[])
    parser.add_argument("--include-b", action="store_true")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    with args.image.open("rb") as stream:
        partitions = gpt(stream)
        writejson(args.out / "gpt.json", partitions)

        for partition in partitions:
            name = partition["name"]
            is_boot_image = name.startswith(("boot_", "init_boot_", "vendor_boot_"))
            if not (is_boot_image or name.startswith("vbmeta") or name in ("misc", "bootloader_a", "pvmfw_a")):
                continue
            if name.endswith("_b") and not name.startswith("vbmeta") and not args.include_b:
                continue

            destination = args.out / (name + ".img")
            copy_range(stream, partition["offset"], partition["bytes"], destination)
            if is_boot_image:
                boot(destination.read_bytes(), name, args.out)

        super_partition = next((part for part in partitions if part["name"] == "super"), None)
        require(super_partition is not None, "GPT image has no super partition")
        logical = liblp(stream, super_partition["offset"])
        writejson(args.out / "super.json", logical)

        for partition in logical["slots"][0]["partitions"]:
            if partition["name"] not in args.extract_logical:
                continue
            destination = args.out / (partition["name"] + ".img")
            hasher = hashlib.sha256()
            with destination.open("wb") as output:
                for extent in partition["extents"]:
                    require(
                        extent["target_type"] == 0 and extent["source"] == 0,
                        f"Unsupported non-linear extent in {partition['name']!r}",
                    )
                    stream.seek(extent["absolute_offset"])
                    remaining = extent["bytes"]
                    while remaining:
                        block_size = min(remaining, 8 << 20)
                        block = stream.read(block_size)
                        require(len(block) == block_size, f"Short read in {partition['name']!r}")
                        output.write(block)
                        hasher.update(block)
                        remaining -= len(block)
            writejson(
                args.out / (partition["name"] + "-hash.json"),
                dict(bytes=partition["bytes"], sha256=hasher.hexdigest()),
            )

    print(json.dumps(partitions, indent=2))


if __name__ == "__main__":
    main()
