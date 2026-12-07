#!/usr/bin/env python3
"""Build a local, QEMU-only UEFI research image.

The output is a disposable research view, never a physical-disk target. Original
Google partition extents and bytes remain backed by the read-only recovery image;
only the copied EFI view and the appended compatibility partition are changed.
"""

import argparse
import gzip
import hashlib
import json
import pathlib
import shutil
import struct
import subprocess
import tempfile

from disk_layout import (
    gpt_payload,
    next_free_gpt_index,
    read_layout,
    require,
)
from dualboot_installer import sha_file
from inspect_recovery import boot
from prepare_recovery import resolve_recovery


SECTOR_SIZE = 512
MIB = 1 << 20
ESP_TYPE_GUID = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
LINUX_FILESYSTEM_GUID = "0fc63daf-8483-4772-8e79-3d69d8477de4"
GBRUNCH_PARTITION_GUID = "4ab7c001-7400-4bab-b412-43cbd52b9fb1"
BOOT_PARTITION_NAMES = (
    "boot_a",
    "init_boot_a",
    "vendor_boot_a",
    "vbmeta_a",
)


def run(*args):
    """Execute one build tool and fail immediately on a non-zero exit status."""
    subprocess.run(
        [str(argument) for argument in args],
        check=True,
    )


def cpio_file(name, data, inode):
    """Encode one regular-file newc record followed by a CPIO trailer."""
    encoded_name = name.encode() + b"\0"
    fields = [
        inode,
        0o100644,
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

    trailer_name = b"TRAILER!!!\0"
    trailer_fields = [
        inode + 1,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        len(trailer_name),
        0,
    ]
    trailer = b"070701" + b"".join(
        f"{value:08x}".encode()
        for value in trailer_fields
    )
    trailer += trailer_name
    return record + trailer + bytes(-len(trailer) % 4)


def append_gpt_partition(layout, name, type_guid, guid, offset, byte_count):
    """Build updated GPT metadata for one new partition appended to the image."""
    require(
        offset % SECTOR_SIZE == 0
        and byte_count > 0
        and byte_count % SECTOR_SIZE == 0,
        "New partition offset and size must be 512-byte aligned.",
    )

    existing_partitions = layout["parts"]
    last_existing_byte = max(
        (
            partition["offset"] + partition["bytes"]
            for partition in existing_partitions
        ),
        default=0,
    )
    require(
        offset >= last_existing_byte,
        "New partition must be appended after existing partitions.",
    )

    entry_size = 128
    table = layout["table"]
    entry_count = len(table) // entry_size
    slot = next_free_gpt_index(table, entry_count, entry_size)
    table_sectors = len(table) // SECTOR_SIZE

    first_lba = offset // SECTOR_SIZE
    last_lba = (offset + byte_count) // SECTOR_SIZE - 1
    backup_lba = last_lba + table_sectors + 1
    partition = {
        "index": slot,
        "name": name,
        "type_guid": type_guid,
        "guid": guid,
        "offset": offset,
        "bytes": byte_count,
        "attributes": 0,
    }

    new_table, primary_header, backup_header = gpt_payload(
        layout,
        [partition],
        disk_bytes=(backup_lba + 1) * SECTOR_SIZE,
    )

    protective_mbr = bytearray(layout["mbr"])
    require(
        protective_mbr[510:512] == b"\x55\xaa"
        and protective_mbr[450] == 0xEE,
        "Invalid protective MBR before partition append.",
    )
    struct.pack_into(
        "<I",
        protective_mbr,
        458,
        min(backup_lba, 0xFFFFFFFF),
    )

    primary_table_lba = struct.unpack_from(
        "<Q",
        layout["header"],
        72,
    )[0]
    return {
        "index": slot,
        "first_lba": first_lba,
        "last_lba": last_lba,
        "backup_lba": backup_lba,
        "backup_table_lba": backup_lba - table_sectors,
        "primary_table_lba": primary_table_lba,
        "mbr": bytes(protective_mbr),
        "header": primary_header,
        "table": new_table,
        "backup_header": backup_header,
    }


def build_argument_parser():
    """Define the source, output and format contract for this research builder."""
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--download", action="store_true")
    source.add_argument("--recovery-zip", type=pathlib.Path)
    source.add_argument("--recovery-raw", type=pathlib.Path)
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
    return parser


def validate_build_environment(args, parser):
    """Reject unsafe output paths and report missing local build dependencies."""
    output = args.output.absolute()
    assets = args.assets.resolve()

    require(
        not output.exists()
        and not output.is_symlink()
        and not str(output).startswith("/dev/"),
        "Output must be a new regular file, never a device or existing path.",
    )
    require(
        output.parent.is_dir(),
        "Output directory must already exist.",
    )

    for program in ("qemu-img", "qemu-io", "mcopy", "lz4"):
        if shutil.which(program) is None:
            parser.error("Missing program: " + program)

    return output, assets


def verify_assets(assets):
    """Check every file declared by the local asset manifest before building."""
    manifest_path = assets / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    for filename, expected_hash in manifest["files"].items():
        actual_hash = sha_file(assets / filename)
        require(
            actual_hash == expected_hash,
            "Asset hash mismatch: " + filename,
        )
    return manifest


def read_source_boot_partitions(recovery, layout):
    """Read the small set of boot metadata partitions needed to rebuild the EFI view."""
    partitions_by_name = {
        partition["name"]: partition
        for partition in layout["parts"]
    }
    blobs = {}

    with recovery.open("rb") as source_stream:
        for name in BOOT_PARTITION_NAMES:
            partition = partitions_by_name[name]
            source_stream.seek(partition["offset"])
            payload = source_stream.read(partition["bytes"])
            require(
                len(payload) == partition["bytes"],
                "Short recovery partition read: " + name,
            )
            blobs[name] = payload

    return partitions_by_name, blobs


def build_research_initrd(workspace, blobs, assets):
    """Combine the source ramdisk fragments with the local desktop fstab overlay."""
    for name in ("boot_a", "init_boot_a", "vendor_boot_a"):
        boot(blobs[name], name, workspace)

    initrd = (
        workspace / "vendor_boot_a" / "fragment-0-platform.cpio"
    ).read_bytes()
    initrd += (
        workspace / "vendor_boot_a" / "fragment-2-dlkm.cpio"
    ).read_bytes()
    initrd += (workspace / "init_boot_a" / "ramdisk.cpio").read_bytes()
    initrd += cpio_file(
        "lib/modules/modules.load",
        b"# GBRUNCH: board-specific early loads suppressed\n",
        900000,
    )
    initrd += cpio_file(
        "first_stage_ramdisk/fstab.android-desktop",
        (assets / "fstab.android-desktop").read_bytes(),
        900002,
    )

    compressed_initrd = gzip.compress(initrd, mtime=0)
    output_path = workspace / "initrd.gz"
    output_path.write_bytes(compressed_initrd)
    return output_path


def build_kernel_command_line(partitions_by_name, vbmeta):
    """Create the deterministic Android command line for this QEMU-only image."""
    require(
        len(vbmeta) >= 256,
        "vbmeta_a is shorter than its fixed header",
    )
    authentication_bytes = int.from_bytes(vbmeta[12:20], "big")
    auxiliary_bytes = int.from_bytes(vbmeta[20:28], "big")
    vbmeta_size = 256 + authentication_bytes + auxiliary_bytes
    require(
        vbmeta_size <= len(vbmeta),
        "vbmeta_a declares more data than its source partition contains",
    )

    arguments = [
        "rdinit=/init",
        "root=/dev/ram0",
        "console=ttyS0,115200",
        "earlycon=uart8250,io,0x3f8,115200",
        "8250.nr_uarts=4",
        "panic=0",
        "loglevel=8",
        "ignore_loglevel",
        "printk.time=1",
        "printk.devkmsg=on",
        "log_buf_len=8M",
        "initcall_debug",
        "androidboot.init_log_level=debug",
        "androidboot.hardware=android-desktop",
        "androidboot.hardware.platform=android-desktop",
        "androidboot.slot_suffix=_a",
        "androidboot.force_normal_boot=1",
        "androidboot.boot_part_uuid=" + partitions_by_name["boot_a"]["guid"],
        "androidboot.vbmeta.size=" + str(vbmeta_size),
        "androidboot.vbmeta.hash_alg=sha256",
        "androidboot.vbmeta.digest=" + hashlib.sha256(
            vbmeta[:vbmeta_size]
        ).hexdigest(),
        "androidboot.vbmeta.device_state=unlocked",
        "androidboot.verifiedbootstate=orange",
        "androidboot.veritymode=enforcing",
        "androidboot.hypervisor.protected_vm.supported=0",
        "androidboot.vendor.apex.com.android.hardware.keymint.strongbox.desktop=none",
        "androidboot.init_rc=/oem/init.gbrunch.rc",
    ]
    return " ".join(arguments)


def write_grub_configuration(workspace, command_line):
    """Write a QEMU-gated GRUB menu for the local experimental image."""
    template = """set timeout=5
set default=0
serial --unit=0 --speed=115200
terminal_output console serial
menuentry 'GBRUNCH Android research boot (QEMU only)' {
 insmod smbios
 smbios --type=1 --get-string=4 --set=system_vendor
 if [ "$system_vendor" = "QEMU" ]; then
  linux /EFI/GBRUNCH/kernel CMDLINE
  initrd /EFI/GBRUNCH/initrd.gz
 else
  echo 'Use the separate HP diagnostic image on physical hardware.'
  echo 'Android graphics, security and firmware audit remain incomplete.'
  sleep 15
 fi
}
menuentry 'UEFI firmware settings' { fwsetup }
"""
    config = template.replace("CMDLINE", command_line)
    output_path = workspace / "grub.cfg"
    output_path.write_text(config)
    return output_path


def build_efi_image(assets, workspace, initrd_path, grub_config):
    """Prepare the separate FAT EFI image without touching the source recovery."""
    efi_image = workspace / "esp.fat"
    shutil.copyfile(assets / "esp-template.fat", efi_image)

    copies = (
        (
            workspace / "boot_a" / "kernel",
            "::/EFI/GBRUNCH/kernel",
        ),
        (
            initrd_path,
            "::/EFI/GBRUNCH/initrd.gz",
        ),
        (
            grub_config,
            "::/EFI/GBRUNCH/grub.cfg",
        ),
    )
    for source, destination in copies:
        run(
            "mcopy",
            "-o",
            "-i",
            efi_image,
            source,
            destination,
        )

    return efi_image


def select_efi_partition(partitions):
    """Find the original EFI System Partition whose extent will be replaced in the view."""
    efi_partition = next(
        (
            partition
            for partition in partitions
            if partition["name"] == "EFI-SYSTEM"
        ),
        None,
    )
    if efi_partition is None:
        efi_partition = next(
            partition
            for partition in partitions
            if partition["type_guid"] == ESP_TYPE_GUID
        )
    return efi_partition


def create_research_qcow2(
    recovery,
    layout,
    partitions_by_name,
    efi_image,
    assets,
    workspace,
):
    """Create a sparse QCOW2 snapshot with EFI, compatibility and GPT updates."""
    compatibility_image = assets / "compat.ext4"
    start = (
        (recovery.stat().st_size + MIB - 1) // MIB
    ) * MIB
    compatibility_bytes = (
        (compatibility_image.stat().st_size + SECTOR_SIZE - 1)
        // SECTOR_SIZE
    ) * SECTOR_SIZE
    gpt_update = append_gpt_partition(
        layout,
        "GBRUNCH",
        LINUX_FILESYSTEM_GUID,
        GBRUNCH_PARTITION_GUID,
        start,
        compatibility_bytes,
    )

    efi_partition = select_efi_partition(layout["parts"])
    require(
        efi_image.stat().st_size <= efi_partition["bytes"],
        "EFI template exceeds original EFI partition",
    )

    last_lba = gpt_update["backup_lba"]
    view = workspace / "view.qcow2"
    run(
        "qemu-img",
        "create",
        "-f",
        "qcow2",
        "-F",
        "raw",
        "-b",
        recovery,
        view,
        (last_lba + 1) * SECTOR_SIZE,
    )

    metadata_patches = (
        ("mbr", 0, gpt_update["mbr"]),
        ("header", SECTOR_SIZE, gpt_update["header"]),
        (
            "table",
            gpt_update["primary_table_lba"] * SECTOR_SIZE,
            gpt_update["table"],
        ),
        (
            "backup-table",
            gpt_update["backup_table_lba"] * SECTOR_SIZE,
            gpt_update["table"],
        ),
        (
            "backup-header",
            last_lba * SECTOR_SIZE,
            gpt_update["backup_header"],
        ),
    )
    for patch_name, offset, payload in metadata_patches:
        patch_path = workspace / (patch_name + ".bin")
        patch_path.write_bytes(payload)
        run(
            "qemu-io",
            "-f",
            "qcow2",
            "-c",
            f"write -s {patch_path} {offset} {len(payload)}",
            view,
        )

    payload_patches = (
        (compatibility_image, start),
        (efi_image, efi_partition["offset"]),
    )
    for source_path, offset in payload_patches:
        patch_path = workspace / (source_path.name + ".patch")
        shutil.copyfile(source_path, patch_path)
        run(
            "qemu-io",
            "-f",
            "qcow2",
            "-c",
            f"write -s {patch_path} {offset} {patch_path.stat().st_size}",
            view,
        )

    return view, gpt_update, efi_partition, start


def write_output_image(view, output, image_format):
    """Materialize the requested image format at the new output path."""
    if image_format == "raw":
        run("qemu-img", "convert", "-f", "qcow2", "-O", "raw", view, output)
    else:
        shutil.copyfile(view, output)


def write_output_manifest(
    output,
    recovery,
    image_format,
    command_line,
    gpt_update,
):
    """Record input/output hashes, preservation boundaries and research limits."""
    manifest = {
        "scope": "QEMU-only experimental UEFI image; no working desktop",
        "original_recovery": str(recovery),
        "original_raw_sha256": sha_file(recovery),
        "preservation": (
            "All original GPT extents/GUIDs retained; original "
            "system/vendor/super bytes untouched. EFI replaced in output view only."
        ),
        "output_format": image_format,
        "output_sha256": sha_file(output),
        "cmdline": command_line,
        "boot_gate": (
            "GRUB SMBIOS manufacturer must equal QEMU; physical HP uses "
            "separate diagnostics"
        ),
        "userdata_encryption": "Disabled in VM diagnostic fstab only",
        "remaining": (
            "Graphics, software-security VINTF/SELinux, bare-metal firmware "
            "audit and HP drivers"
        ),
        "appended_partition": {
            "index": gpt_update["index"],
            "first_lba": gpt_update["first_lba"],
            "last_lba": gpt_update["last_lba"],
        },
    }
    manifest_path = output.with_name(output.name + ".manifest.json")
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")


def build_research_image(args, parser):
    """Run source verification, local assembly, QCOW2 patching and output packaging."""
    output, assets = validate_build_environment(args, parser)
    verify_assets(assets)
    args.cache.mkdir(parents=True, exist_ok=True)

    recovery = resolve_recovery(
        args.recovery_raw,
        args.recovery_zip,
        args.cache,
    )
    layout = read_layout(recovery)
    partitions_by_name, blobs = read_source_boot_partitions(recovery, layout)

    with tempfile.TemporaryDirectory(prefix="gbrunch-lab-") as temporary:
        workspace = pathlib.Path(temporary)
        initrd_path = build_research_initrd(workspace, blobs, assets)
        command_line = build_kernel_command_line(
            partitions_by_name,
            blobs["vbmeta_a"],
        )
        grub_config = write_grub_configuration(workspace, command_line)
        efi_image = build_efi_image(
            assets,
            workspace,
            initrd_path,
            grub_config,
        )
        efi_partition = select_efi_partition(layout["parts"])
        require(
            efi_image.stat().st_size <= efi_partition["bytes"],
            "EFI template exceeds original EFI partition",
        )

        view, gpt_update, _, _ = create_research_qcow2(
            recovery,
            layout,
            partitions_by_name,
            efi_image,
            assets,
            workspace,
        )
        write_output_image(view, output, args.format)

    write_output_manifest(
        output,
        recovery,
        args.format,
        command_line,
        gpt_update,
    )
    print("Prepared research image:", output, flush=True)


def main(argv=None):
    """Parse CLI options and build one local QEMU-only research image."""
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    build_research_image(args, parser)


if __name__ == "__main__":
    main()
