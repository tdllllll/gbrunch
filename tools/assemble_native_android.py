#!/usr/bin/env python3
"""Assemble a local Google recovery view using an isolated Linux build-tool VM.

Only new regular output files are accepted. Proprietary recovery and generated
vendor/ramdisk stay local. The default entry is HP/QEMU-gated; other hardware
requires explicit experimental selection.
"""
import argparse
import gzip
import hashlib
import json
import os
import pathlib
import shutil
import stat
import struct
import subprocess
import tempfile

from disk_layout import (
    gpt_payload,
    next_free_gpt_index,
    read_layout,
    require,
    u32,
)
from dualboot_installer import sha_file
from googlebook_boot_menu import render as render_boot_menu
from inspect_recovery import align, decompress
from prepare_recovery import resolve_recovery


MiB = 1 << 20
GPT_TYPE_GUID = "0fc63daf-8483-4772-8e79-3d69d8477de4"
GOOGLE_PARTITION_GUIDS = {
    "GBRUNCH": "4ab7c001-7400-4bab-b412-43cbd52b9fb1",
    "GBVENDOR": "4ab7c002-7400-4bab-b412-43cbd52b9fb1",
    "GBLOG": "4ab7c003-7400-4bab-b412-43cbd52b9fb1",
}
EFI_TYPE_GUID = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"


def run(*args, **kwargs):
    """Run a local build tool and fail immediately on a non-zero exit status."""
    return subprocess.run(
        [str(argument) for argument in args],
        check=True,
        **kwargs,
    )


def write_image(view, source, offset):
    """Write a file into a qcow2 view without shell-quoting its path."""
    # qemu-io's command parser does not safely accept arbitrary path spaces.
    # A short owned symlink avoids copying large local vendor/compat images.
    with tempfile.TemporaryDirectory(prefix="gbrunch-io-", dir="/tmp") as temp_dir:
        alias = pathlib.Path(temp_dir) / "payload"
        alias.symlink_to(source.resolve())
        write_command = (
            f"write -s {alias} {offset} {source.stat().st_size}"
        )
        run("qemu-io", "-f", "qcow2", "-c", write_command, view)


def entry(name, data, mode, inode):
    """Encode one newc (070701) CPIO record."""
    encoded_name = name.encode() + b"\0"
    fields = [
        inode,
        mode,
        0,
        0,
        1,
        0,
        len(data),
        0,
        0,
        0,
        0,
        len(encoded_name),
        0,
    ]
    header = b"070701" + b"".join(
        f"{value:08x}".encode()
        for value in fields
    )
    record = header + encoded_name
    record += bytes(-len(record) % 4)
    record += data
    record += bytes(-len(data) % 4)
    return record


def original_boot_parts(blobs):
    """Extract the original kernel and ramdisks from Android boot v4 images."""
    boot_image = blobs["boot_a"]
    require(
        boot_image[:8] == b"ANDROID!" and u32(boot_image, 40) == 4,
        "Unsupported boot_a header",
    )
    kernel_size = u32(boot_image, 8)
    kernel_end = 4096 + kernel_size
    require(
        kernel_end <= len(boot_image),
        "boot_a kernel exceeds partition image",
    )
    kernel = boot_image[4096:kernel_end]

    init_boot_image = blobs["init_boot_a"]
    require(
        init_boot_image[:8] == b"ANDROID!"
        and u32(init_boot_image, 40) == 4,
        "Unsupported init_boot_a header",
    )
    init_kernel_size = u32(init_boot_image, 8)
    init_ramdisk_size = u32(init_boot_image, 12)
    init_ramdisk_start = 4096 + align(init_kernel_size, 4096)
    init_ramdisk_end = init_ramdisk_start + init_ramdisk_size
    require(
        init_ramdisk_end <= len(init_boot_image),
        "init_boot_a ramdisk exceeds partition image",
    )
    generic_ramdisk = decompress(
        init_boot_image[init_ramdisk_start:init_ramdisk_end]
    )

    vendor_boot_image = blobs["vendor_boot_a"]
    require(
        vendor_boot_image[:8] == b"VNDRBOOT"
        and u32(vendor_boot_image, 8) == 4,
        "Unsupported vendor_boot_a header",
    )
    page_size = u32(vendor_boot_image, 12)
    require(
        page_size >= 512 and page_size & (page_size - 1) == 0,
        "Invalid vendor boot page size",
    )

    platform_ramdisk_size = u32(vendor_boot_image, 24)
    header_size = u32(vendor_boot_image, 2096)
    dtb_size = u32(vendor_boot_image, 2100)
    require(
        2128 <= header_size <= len(vendor_boot_image),
        "Invalid vendor boot header size",
    )

    platform_ramdisk_start = align(header_size, page_size)
    platform_ramdisk_end = platform_ramdisk_start + platform_ramdisk_size
    require(
        platform_ramdisk_end <= len(vendor_boot_image),
        "vendor_boot_a ramdisk exceeds partition image",
    )

    fragment_table_start = (
        platform_ramdisk_start
        + align(platform_ramdisk_size, page_size)
        + align(dtb_size, page_size)
    )
    fragment_entry_size = u32(vendor_boot_image, 2120)
    fragment_count = u32(vendor_boot_image, 2116)
    require(
        fragment_entry_size >= 108 or fragment_count == 0,
        "Invalid vendor ramdisk fragment table entry size",
    )
    fragment_table_end = (
        fragment_table_start + fragment_count * fragment_entry_size
    )
    require(
        fragment_table_end <= len(vendor_boot_image),
        "Truncated vendor ramdisk fragment table",
    )

    required_fragments = []
    for fragment_index in (0, 2):
        require(
            fragment_index < fragment_count,
            "Required vendor ramdisk fragment is missing",
        )
        fragment_size, fragment_offset = struct.unpack_from(
            "<II",
            vendor_boot_image,
            fragment_table_start + fragment_index * fragment_entry_size,
        )
        require(
            fragment_offset + fragment_size <= platform_ramdisk_size,
            "Vendor ramdisk fragment exceeds platform ramdisk",
        )
        start = platform_ramdisk_start + fragment_offset
        end = start + fragment_size
        required_fragments.append(
            decompress(vendor_boot_image[start:end])
        )

    vendor_ramdisk = b"".join(required_fragments)
    return kernel, vendor_ramdisk + generic_ramdisk


def recovery(args):
    """Resolve the supplied official recovery input to a pinned raw image."""
    return resolve_recovery(
        args.recovery_raw,
        args.recovery_zip,
        args.cache,
    )


def _validate_output_path(output, parser):
    if (
        output.exists()
        or output.is_symlink()
        or str(output).startswith("/dev/")
        or not output.parent.is_dir()
    ):
        parser.error(
            "Output must be a NEW regular file in an existing directory."
        )


def _verify_build_tools():
    required_tools = [
        "qemu-system-x86_64",
        "qemu-img",
        "qemu-io",
        "mcopy",
        "mformat",
        "lz4",
    ]
    for tool in required_tools:
        if not shutil.which(tool):
            raise FileNotFoundError(
                f"Missing program: {tool} "
                "(macOS: brew install qemu mtools lz4)"
            )


def _load_asset_manifest(assets):
    manifest = json.loads((assets / "native-assets.json").read_text())
    for name, expected_hash in manifest["files"].items():
        actual_hash = sha_file(assets / name)
        if actual_hash != expected_hash:
            raise ValueError("Asset hash mismatch: " + name)
    return manifest


def _read_source_partitions(base_image, layout):
    """Read the boot partitions needed to reconstruct the local boot payload."""
    partitions_by_name = {
        partition["name"]: partition
        for partition in layout["parts"]
    }
    blobs = {}
    required_names = (
        "boot_a",
        "init_boot_a",
        "vendor_boot_a",
        "vbmeta_a",
    )

    with base_image.open("rb") as source:
        for name in required_names:
            partition = partitions_by_name[name]
            source.seek(partition["offset"])
            data = source.read(partition["bytes"])
            if len(data) != partition["bytes"]:
                raise ValueError(
                    "Short read from recovery partition " + name
                )
            blobs[name] = data

    return partitions_by_name, blobs


def _run_vendor_build_vm(base_image, assets, output, work_dir):
    """Run the isolated, no-network Linux vendor builder on readonly recovery."""
    work_fat = work_dir / "work.fat"
    with work_fat.open("xb") as image:
        image.truncate(1 << 30)

    run(
        "mformat",
        "-i",
        work_fat,
        "-F",
        "-T",
        "2097152",
        "::",
    )
    build_marker = work_dir / "GBRUNCH-BUILD-MARKER.txt"
    build_marker.write_text("GBRUNCH local build-tool work disk\n")
    run("mcopy", "-i", work_fat, build_marker, "::/")

    print(
        "Deriving vendor and matching modules in isolated Linux build VM...",
        flush=True,
    )
    vm_command = [
        "qemu-system-x86_64",
        "-machine",
        "q35",
        "-accel",
        "tcg",
        "-cpu",
        "qemu64",
        "-m",
        "1024",
        "-smp",
        "2",
        "-vga",
        "none",
        "-display",
        "none",
        "-serial",
        "stdio",
        "-monitor",
        "none",
        "-net",
        "none",
        "-no-reboot",
        "-kernel",
        assets / "tool-linux-kernel",
        "-initrd",
        assets / "tool-initrd.gz",
        "-append",
        "rdinit=/init console=ttyS0,115200 loglevel=6 panic=0 gbrunch.toolvm=1",
        "-drive",
        f"if=none,id=work,format=raw,file={work_fat}",
        "-device",
        "virtio-blk-pci,drive=work",
        "-drive",
        f"if=none,id=recovery,format=raw,readonly=on,file={base_image}",
        "-device",
        "virtio-blk-pci,drive=recovery",
    ]

    vm_log = output.with_name(output.name + ".build-vm.log")
    with vm_log.open("wb") as log:
        run(
            *vm_command,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            timeout=900,
        )

    status = subprocess.check_output(
        ["mcopy", "-i", str(work_fat), "::/status.txt", "-"]
    ).strip()
    require(
        status == b"0",
        "Local build failed; inspect .build-vm.log",
    )

    result = json.loads(
        subprocess.check_output(
            ["mcopy", "-i", str(work_fat), "::/result.json", "-"]
        )
    )
    vendor_image = work_dir / "vendor.erofs"
    run("mcopy", "-i", work_fat, "::/vendor.erofs", vendor_image)
    require(
        sha_file(vendor_image) == result["vendor_sha256"]
        and vendor_image.stat().st_size == result["vendor_bytes"],
        "Vendor image hash/size differs from VM result",
    )
    return work_fat, vendor_image, result


def _build_module_overlay(work_fat, assets, manifest):
    """Collect verified modules and firmware into a deterministic CPIO overlay."""
    extra_files = {}
    module_dependencies = []
    module_aliases = []
    modules = manifest["modules"]
    module_files_by_name = {
        module["name"]: module["file"]
        for module in modules
    }

    for module in modules:
        module_data = subprocess.check_output(
            [
                "mcopy",
                "-i",
                str(work_fat),
                "::/modules/" + module["file"],
                "-",
            ]
        )
        require(
            hashlib.sha256(module_data).hexdigest() == module["sha256"],
            "Kernel module hash mismatch: " + module["file"],
        )
        extra_files["lib/modules/" + module["file"]] = (
            stat.S_IFREG | 0o644,
            module_data,
        )

        dependencies = [
            "/lib/modules/"
            + module_files_by_name[name.replace("-", "_")]
            for name in module["depends"]
        ]
        dependency_line = "/lib/modules/" + module["file"] + ":"
        if dependencies:
            dependency_line += " " + " ".join(dependencies)
        module_dependencies.append(dependency_line)
        module_aliases.extend(
            "alias " + alias + " " + module["name"]
            for alias in module["aliases"]
        )

    for firmware in manifest["firmware"]:
        firmware_path = assets / "firmware" / firmware["name"]
        firmware_data = firmware_path.read_bytes()
        require(
            hashlib.sha256(firmware_data).hexdigest() == firmware["sha256"],
            "Firmware hash mismatch: " + firmware["name"],
        )
        extra_files["lib/firmware/" + firmware["name"]] = (
            stat.S_IFREG | 0o644,
            firmware_data,
        )

    module_metadata = {
        "modules.load": "\n".join(module["file"] for module in modules),
        "modules.load.recovery": "\n".join(
            module["file"] for module in modules
        ),
        "modules.dep": "\n".join(module_dependencies),
        "modules.alias": "\n".join(module_aliases),
        "modules.softdep": "",
        "modules.options": "",
    }
    for name, contents in module_metadata.items():
        extra_files["lib/modules/" + name] = (
            stat.S_IFREG | 0o644,
            (contents + "\n").encode(),
        )

    fstab = (assets / "fstab.android-desktop").read_bytes()
    extra_files["first_stage_ramdisk/fstab.android-desktop"] = (
        stat.S_IFREG | 0o644,
        fstab,
    )

    directory_names = (
        "lib",
        "lib/modules",
        "lib/firmware",
        "lib/firmware/i915",
    )
    for name in directory_names:
        extra_files[name] = (stat.S_IFDIR | 0o755, b"")

    overlay_records = [
        entry(name, data, mode, 970000 + index)
        for index, (name, (mode, data)) in enumerate(
            sorted(extra_files.items())
        )
    ]
    overlay_records.append(entry("TRAILER!!!", b"", 0, 979999))
    return b"".join(overlay_records)


def _build_kernel_and_initrd(work_dir, work_fat, assets, manifest, blobs):
    kernel, original_ramdisk = original_boot_parts(blobs)
    require(
        hashlib.sha256(kernel).hexdigest()
        == manifest["google_kernel_sha256"],
        "Original Google kernel hash mismatch",
    )
    (work_dir / "kernel").write_bytes(kernel)

    module_overlay = _build_module_overlay(work_fat, assets, manifest)
    combined_ramdisk = original_ramdisk + module_overlay
    initrd_path = work_dir / "initrd.gz"
    initrd_path.write_bytes(gzip.compress(combined_ramdisk, mtime=0))

    # All verified VM outputs have been read; release the large scratch disk.
    work_fat.unlink()
    return kernel, initrd_path


def _prepare_boot_images(work_dir, assets, manifest, partitions, blobs, kernel, initrd):
    """Build the separate GBRUNCH EFI and diagnostic log FAT images."""
    vbmeta = blobs["vbmeta_a"]
    vbmeta_size = (
        256
        + int.from_bytes(vbmeta[12:20], "big")
        + int.from_bytes(vbmeta[20:28], "big")
    )
    command_line = (
        manifest["cmdline"]
        .replace("BOOT_GUID", partitions["boot_a"]["guid"])
        .replace("VBMETA_SIZE", str(vbmeta_size))
        .replace(
            "VBMETA_DIGEST",
            hashlib.sha256(vbmeta[:vbmeta_size]).hexdigest(),
        )
    )

    grub_config = work_dir / "grub.cfg"
    grub_config.write_text(render_boot_menu(command_line))

    efi_image = work_dir / "esp.fat"
    shutil.copyfile(assets / "esp-template.fat", efi_image)
    boot_files = (
        (kernel, "kernel"),
        (initrd, "initrd.gz"),
        (grub_config, "grub.cfg"),
    )
    for source_file, destination_name in boot_files:
        run(
            "mcopy",
            "-o",
            "-i",
            efi_image,
            source_file,
            "::/EFI/GBRUNCH/" + destination_name,
        )

    log_image = work_dir / "logs.fat"
    with log_image.open("xb") as image:
        image.truncate(256 * MiB)
    run(
        "mformat",
        "-i",
        log_image,
        "-F",
        "-T",
        "524288",
        "-v",
        "GBRUNCH_LOG",
        "::",
    )

    log_marker = work_dir / "GBRUNCH-NATIVE-LOGS.txt"
    log_marker.write_text("GBRUNCH independent Android diagnostic logs\n")
    run("mcopy", "-i", log_image, log_marker, "::/")
    return command_line, efi_image, log_image


def _protective_mbr_with_disk_size(mbr, last_lba):
    """Update the protective MBR size field while preserving other bytes."""
    updated_mbr = bytearray(mbr)
    require(
        updated_mbr[510:512] == b"\x55\xaa" and updated_mbr[450] == 0xEE,
        "Invalid protective MBR before GPT expansion",
    )
    updated_mbr[458:462] = min(last_lba, 0xFFFFFFFF).to_bytes(4, "little")
    return updated_mbr


def _append_output_partitions(base_image, layout, assets, vendor_image, log_image):
    """Describe the three appended partitions and build their expanded GPT."""
    original_header = layout["header"]
    table_lba, entry_count, entry_size = struct.unpack_from(
        "<QII",
        original_header,
        72,
    )
    original_table = bytearray(layout["table"])

    cursor = (
        (base_image.stat().st_size + MiB - 1) // MiB
    ) * MiB
    appended_images = (
        ("GBRUNCH", assets / "compat.ext4"),
        ("GBVENDOR", vendor_image),
        ("GBLOG", log_image),
    )
    new_partitions = []
    appended = []
    reserved_slots = []

    for name, image_path in appended_images:
        partition_size = ((image_path.stat().st_size + MiB - 1) // MiB) * MiB
        slot = next_free_gpt_index(
            original_table,
            entry_count,
            entry_size,
            reserved_slots,
        )
        reserved_slots.append(slot)

        new_partitions.append(
            dict(
                index=slot,
                name=name,
                type_guid=GPT_TYPE_GUID,
                guid=GOOGLE_PARTITION_GUIDS[name],
                offset=cursor,
                bytes=partition_size,
                attributes=0,
            )
        )
        appended.append(
            {
                "name": name,
                "index": slot,
                "offset": cursor,
                "bytes": partition_size,
                "file": str(image_path),
            }
        )
        cursor += partition_size

    table_sectors = len(original_table) // 512
    last_lba = cursor // 512 + table_sectors
    disk_bytes = (last_lba + 1) * 512
    new_table, primary_header, backup_header = gpt_payload(
        layout,
        new_partitions,
        disk_bytes=disk_bytes,
    )
    updated_mbr = _protective_mbr_with_disk_size(layout["mbr"], last_lba)

    return {
        "mbr": updated_mbr,
        "table_lba": table_lba,
        "table_sectors": table_sectors,
        "last_lba": last_lba,
        "disk_bytes": disk_bytes,
        "table": new_table,
        "primary_header": primary_header,
        "backup_header": backup_header,
        "appended": appended,
    }


def _write_output_disk_view(
    work_dir,
    base_image,
    output,
    output_format,
    layout,
    gpt_update,
    efi_image,
    log_image,
):
    """Create a qcow2 overlay, write metadata/payloads, then finalize its format."""
    view = work_dir / "native.qcow2"
    run(
        "qemu-img",
        "create",
        "-f",
        "qcow2",
        "-F",
        "raw",
        "-b",
        base_image,
        view,
        gpt_update["disk_bytes"],
    )

    table = gpt_update["table"]
    table_sectors = gpt_update["table_sectors"]
    last_lba = gpt_update["last_lba"]
    patches = (
        ("mbr", 0, gpt_update["mbr"]),
        ("header", 512, gpt_update["primary_header"]),
        ("table", gpt_update["table_lba"] * 512, table),
        ("backup-table", (last_lba - table_sectors) * 512, table),
        ("backup-header", last_lba * 512, gpt_update["backup_header"]),
    )
    for name, offset, data in patches:
        patch_path = work_dir / (name + ".bin")
        patch_path.write_bytes(data)
        write_image(view, patch_path, offset)

    efi_partition = next(
        (
            partition
            for partition in layout["parts"]
            if partition["type_guid"] == EFI_TYPE_GUID
        ),
        None,
    )
    require(
        efi_partition is not None
        and efi_image.stat().st_size <= efi_partition["bytes"],
        "EFI payload exceeds original EFI partition",
    )

    payload_writes = [(efi_partition["offset"], efi_image)]
    payload_writes.extend(
        (partition["offset"], pathlib.Path(partition["file"]))
        for partition in gpt_update["appended"]
    )
    for offset, image_path in payload_writes:
        if image_path == log_image:
            # New appended space reads as zero; skip empty FAT data clusters.
            with image_path.open("rb") as image:
                chunk_index = 0
                for chunk in iter(lambda: image.read(1 << 20), b""):
                    if chunk.strip(b"\0"):
                        chunk_path = work_dir / "log-chunk.bin"
                        chunk_path.write_bytes(chunk)
                        write_image(
                            view,
                            chunk_path,
                            offset + chunk_index * (1 << 20),
                        )
                    chunk_index += 1
        else:
            write_image(view, image_path, offset)

    if output_format == "raw":
        run(
            "qemu-img",
            "convert",
            "-f",
            "qcow2",
            "-O",
            "raw",
            "-S",
            "64k",
            view,
            output,
        )
    else:
        shutil.move(view, output)
        # Live USB persistence mount paths can change across reboots.
        # Keep the verified base reference relative to the finished view.
        run(
            "qemu-img",
            "rebase",
            "-u",
            "-f",
            "qcow2",
            "-F",
            "raw",
            "-b",
            os.path.relpath(base_image, output.parent),
            output,
        )


def _write_output_manifest(
    output,
    base_image,
    manifest,
    vendor_result,
    appended_partitions,
    command_line,
    output_format,
):
    appended_for_report = [
        {
            key: value
            for key, value in partition.items()
            if key != "file"
        }
        for partition in appended_partitions
    ]
    report = {
        "scope": "local experimental Android image; HP interface not yet tested",
        "physical_boot_enabled": manifest["physical_boot_enabled"],
        "original_raw_sha256": sha_file(base_image),
        "system_preservation": (
            "All original GPT records retained; EFI changed only in output; "
            "original super/system/vendor bytes untouched"
        ),
        "vendor": vendor_result,
        "appended_partitions": appended_for_report,
        "cmdline": command_line,
        "format": output_format,
        "userdata_encryption": "disabled for this experiment",
        "output_sha256": sha_file(output),
        "distribution": "local use only; do not upload this image",
    }
    report_path = output.with_name(output.name + ".manifest.json")
    report_path.write_text(json.dumps(report, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    recovery_source = parser.add_mutually_exclusive_group(required=True)
    recovery_source.add_argument("--download", action="store_true")
    recovery_source.add_argument("--recovery-zip", type=pathlib.Path)
    recovery_source.add_argument("--recovery-raw", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument(
        "--cache",
        type=pathlib.Path,
        default=pathlib.Path("google-recovery-cache"),
    )
    parser.add_argument(
        "--assets",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent,
    )
    parser.add_argument("--format", choices=("raw", "qcow2"), default="raw")
    args = parser.parse_args()

    output = args.output.absolute()
    args.cache = args.cache.resolve()
    assets = args.assets.resolve()

    _validate_output_path(output, parser)
    _verify_build_tools()
    manifest = _load_asset_manifest(assets)

    args.cache.mkdir(parents=True, exist_ok=True)
    base_image = recovery(args)
    layout = read_layout(base_image)
    partitions, blobs = _read_source_partitions(base_image, layout)

    with tempfile.TemporaryDirectory(
        prefix="gbrunch-native-",
        dir=args.cache,
    ) as temporary_directory:
        work_dir = pathlib.Path(temporary_directory)

        work_fat, vendor_image, vendor_result = _run_vendor_build_vm(
            base_image,
            assets,
            output,
            work_dir,
        )
        kernel, initrd = _build_kernel_and_initrd(
            work_dir,
            work_fat,
            assets,
            manifest,
            blobs,
        )
        command_line, efi_image, log_image = _prepare_boot_images(
            work_dir,
            assets,
            manifest,
            partitions,
            blobs,
            kernel,
            initrd,
        )
        gpt_update = _append_output_partitions(
            base_image,
            layout,
            assets,
            vendor_image,
            log_image,
        )
        _write_output_disk_view(
            work_dir,
            base_image,
            output,
            args.format,
            layout,
            gpt_update,
            efi_image,
            log_image,
        )
        _write_output_manifest(
            output,
            base_image,
            manifest,
            vendor_result,
            gpt_update["appended"],
            command_line,
            args.format,
        )

    print("Prepared local experimental image:", output, flush=True)


if __name__ == "__main__":
    main()
