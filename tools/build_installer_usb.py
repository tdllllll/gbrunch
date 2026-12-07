#!/usr/bin/env python3
"""Redistributable Linux installer USB; no Google recovery/vendor/kernel bytes."""
import gzip
import hashlib
import json
import lzma
import os
import pathlib
import re
import shutil
import stat
import struct
import subprocess
import uuid
import zlib

from prepare_native_android_gpu import entry


ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "build/dualboot-installer"
LOCAL = ROOT / "tools/local"
DEPENDENCIES = ROOT / "tools/installer-deps"
MODULE_ROOT = ROOT / "tools/hp-kernel/usr/lib/modules"

SOURCE_TOOLS = (
    "googlebook_boot_menu.py",
    "dualboot_installer.py",
    "disk_layout.py",
    "prepare_recovery.py",
    "toolbox_source.py",
    "installer_apply.py",
    "installer_plan.py",
    "inspect_recovery.py",
    "installer_console.py",
    "test_installer_guest.py",
    "test_installed_layout.py",
    "standalone_bootstrap.py",
    "prepare_standalone_guest.py",
)
REQUIRED_MODULES = (
    "nvme",
    "vmd",
    "xhci_pci",
    "usb_storage",
    "uas",
    "sd_mod",
    "vfat",
    "nls_cp437",
    "nls_ascii",
    "nls_utf8",
    "usbhid",
    "hid_generic",
    "evdev",
    "efivarfs",
    "crc32c_generic",
    "crc32c_intel",
    "ext4",
    "virtio_pci",
    "virtio_blk",
    "simpledrm",
    "efifb",
    "fbcon",
)


def build_environment():
    environment = os.environ.copy()
    environment["LD_LIBRARY_PATH"] = (
        str(DEPENDENCIES / "usr/lib/x86_64-linux-gnu")
        + ":"
        + str(LOCAL / "usr/lib/x86_64-linux-gnu")
    )
    return environment


def run(environment, *args, **kwargs):
    return subprocess.run(
        [str(argument) for argument in args],
        env=environment,
        check=True,
        **kwargs,
    )


def add_payload(files, origins, name, data, mode=stat.S_IFREG | 0o644, source="owned source"):
    files[name] = (mode, data)
    origins[name] = {
        "source": str(source),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def copy_payload(files, origins, source_path, destination, executable=False):
    source_path = pathlib.Path(source_path)
    mode = stat.S_IFREG | (0o755 if executable else 0o644)
    add_payload(
        files,
        origins,
        destination,
        source_path.read_bytes(),
        mode,
        source_path,
    )


def add_executable_with_libraries(files, origins, environment, source, destination):
    """Copy an executable and the shared libraries reported by ldd."""
    source = pathlib.Path(source)
    copy_payload(files, origins, source, destination, executable=True)
    dependencies = subprocess.check_output(
        ["ldd", str(source)],
        env=environment,
        text=True,
        stderr=subprocess.DEVNULL,
    )

    for line in dependencies.splitlines():
        match = (
            re.search(r"=>\s+(/\S+)\s+\(", line)
            or re.search(r"^\s*(/\S+)\s+\(", line)
        )
        if not match:
            continue

        library = pathlib.Path(match.group(1))
        destination = (
            "lib64/" + library.name
            if library.name.startswith("ld-linux")
            else "lib/x86_64-linux-gnu/" + library.name
        )
        copy_payload(
            files,
            origins,
            library,
            destination,
            executable=True,
        )


def read_module_info(module_bytes):
    """Read .modinfo entries from an ELF64 kernel module."""
    section_table_offset = struct.unpack_from("<Q", module_bytes, 40)[0]
    section_header_size, section_count, string_table_index = struct.unpack_from(
        "<HHH",
        module_bytes,
        58,
    )
    sections = [
        struct.unpack_from(
            "<IIQQQQIIQQ",
            module_bytes,
            section_table_offset + index * section_header_size,
        )
        for index in range(section_count)
    ]
    string_section = sections[string_table_index]
    section_names = module_bytes[
        string_section[4]:string_section[4] + string_section[5]
    ]

    for section in sections:
        name_end = section_names.find(b"\0", section[0])
        name = section_names[section[0]:name_end]
        if name == b".modinfo":
            start = section[4]
            end = start + section[5]
            return [
                value.decode()
                for value in module_bytes[start:end].split(b"\0")
                if value
            ]
    return []


def index_kernel_modules(kernel_root):
    return {
        path.name.removesuffix(".ko.xz").replace("-", "_"): path
        for path in kernel_root.rglob("*.ko.xz")
    }


def select_module_closure(module_names, module_index, files, origins):
    """Add a dependency-first module closure to the initrd payload."""
    selected = {}
    load_order = []

    def select(name):
        normalized_name = name.replace("-", "_")
        if normalized_name in selected or normalized_name not in module_index:
            return

        source_path = module_index[normalized_name]
        module_bytes = lzma.decompress(source_path.read_bytes())
        metadata = read_module_info(module_bytes)

        selected[normalized_name] = (
            source_path.name.removesuffix(".xz"),
            module_bytes,
            metadata,
        )
        dependency_value = next(
            (
                item[8:]
                for item in metadata
                if item.startswith("depends=")
            ),
            "",
        )
        for dependency in dependency_value.split(","):
            if dependency:
                select(dependency)

        filename = source_path.name.removesuffix(".xz")
        add_payload(
            files,
            origins,
            "installer-modules/" + filename,
            module_bytes,
            source=source_path,
        )
        load_order.append(filename)

    for module_name in module_names:
        select(module_name)
    return selected, load_order


def add_parent_directories(files, origins):
    """Ensure each initrd path has an explicit directory record."""
    for name in list(files):
        for parent in pathlib.PurePosixPath(name).parents:
            parent_name = str(parent)
            if parent_name != "." and parent_name not in files:
                add_payload(
                    files,
                    origins,
                    parent_name,
                    b"",
                    stat.S_IFDIR | 0o755,
                )


def build_runtime_payload(root, output, environment, internal_loader):
    """Collect installer tools, matching modules, and runtime initrd content."""
    files = {}
    origins = {}

    for name in ("mcopy", "mdir", "mformat", "mlabel"):
        add_executable_with_libraries(
            files,
            origins,
            environment,
            LOCAL / "usr/bin" / name,
            "bin/" + name,
        )

    host_executables = (
        (LOCAL / "usr/sbin/fsck.fat", "bin/fsck.fat"),
        (pathlib.Path("/usr/sbin/blkid"), "bin/blkid"),
        (pathlib.Path("/usr/sbin/losetup"), "bin/losetup"),
        (DEPENDENCIES / "usr/bin/efibootmgr", "bin/efibootmgr"),
    )
    for source, destination in host_executables:
        add_executable_with_libraries(
            files,
            origins,
            environment,
            source,
            destination,
        )

    # glibc codepage converters are required by mtools for FAT names.
    gconv_root = pathlib.Path("/usr/lib/x86_64-linux-gnu/gconv")
    for path in gconv_root.rglob("*"):
        if path.is_file():
            relative = path.relative_to(gconv_root)
            copy_payload(
                files,
                origins,
                path,
                "usr/lib/x86_64-linux-gnu/gconv/" + str(relative),
            )

    for name in SOURCE_TOOLS:
        copy_payload(
            files,
            origins,
            root / "tools" / name,
            "installer/" + name,
        )
    copy_payload(
        files,
        origins,
        internal_loader,
        "installer/internal-BOOTX64.EFI",
    )

    # Matching Debian module closure for physical NVMe/USB, keyboard, EFI
    # variables, and ext4 work/test files. No network or GPU acceleration is
    # needed by this installer.
    version = next(MODULE_ROOT.iterdir()).name
    kernel_root = MODULE_ROOT / version
    module_index = index_kernel_modules(kernel_root)
    selected_modules, module_order = select_module_closure(
        REQUIRED_MODULES,
        module_index,
        files,
        origins,
    )
    add_payload(
        files,
        origins,
        "etc/installer-module-order",
        ("\n".join(module_order) + "\n").encode(),
    )

    base_directories = ("installer", "installer-modules", "logs", "work")
    for directory in base_directories:
        add_payload(
            files,
            origins,
            directory,
            b"",
            stat.S_IFDIR | 0o755,
        )
    copy_payload(
        files,
        origins,
        root / "tools/installer_init.sh",
        "init",
        executable=True,
    )
    add_parent_directories(files, origins)

    extra_cpio = b"".join(
        entry(name, data, mode, 1100000 + index)
        for index, (name, (mode, data)) in enumerate(sorted(files.items()))
    )
    extra_cpio += entry("TRAILER!!!", b"", 0, 1199999)

    base_initrd = gzip.decompress(
        (root / "build/userdata-maintenance/initrd.gz").read_bytes()
    )
    initrd_path = output / "initrd.gz"
    initrd_path.write_bytes(
        gzip.compress(
            base_initrd + extra_cpio,
            compresslevel=6,
            mtime=0,
        )
    )

    kernel_path = output / "linux-kernel"
    if not kernel_path.exists():
        shutil.copyfile(
            root / "tools/hp-kernel/boot" / ("vmlinuz-" + version),
            kernel_path,
        )

    manifest = {
        "scope": "Linux installer only; no Google OS bytes",
        "kernel_sha256": hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
        "initrd_sha256": hashlib.sha256(initrd_path.read_bytes()).hexdigest(),
        "files": origins,
        "modules": module_order,
    }
    (output / "runtime-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n"
    )
    return version, kernel_path, initrd_path, module_order


def _partition_entry(partition):
    entry_bytes = bytearray(128)
    entry_bytes[:16] = uuid.UUID(partition["type"]).bytes_le
    entry_bytes[16:32] = uuid.UUID(partition["guid"]).bytes_le
    first_lba = partition["offset"] // 512
    last_lba = (
        partition["offset"] + partition["bytes"]
    ) // 512 - 1
    struct.pack_into("<QQQ", entry_bytes, 32, first_lba, last_lba, 0)
    encoded_name = partition["name"].encode("utf-16le")
    entry_bytes[56:56 + len(encoded_name)] = encoded_name
    return entry_bytes


def _gpt_header(partition_table, sectors, current_lba, backup_lba, table_lba):
    header = bytearray(512)
    header[:8] = b"EFI PART"
    struct.pack_into("<IIII", header, 8, 0x10000, 92, 0, 0)
    struct.pack_into(
        "<QQQQ",
        header,
        24,
        current_lba,
        backup_lba,
        34,
        sectors - 34,
    )
    header[56:72] = uuid.UUID(
        "11a27468-79ab-48ec-acda-2ed304f964b5"
    ).bytes_le
    struct.pack_into(
        "<QIII",
        header,
        72,
        table_lba,
        128,
        128,
        zlib.crc32(partition_table),
    )
    struct.pack_into("<I", header, 16, zlib.crc32(header[:92]))
    return header


def gpt_image(path, partitions, size):
    """Write a new regular-file GPT disk with primary and backup metadata."""
    sectors = size // 512
    partition_table = bytearray(16384)
    for index, partition in enumerate(partitions):
        partition_entry = _partition_entry(partition)
        start = index * 128
        partition_table[start:start + 128] = partition_entry

    primary_header = _gpt_header(
        partition_table,
        sectors,
        current_lba=1,
        backup_lba=sectors - 1,
        table_lba=2,
    )
    backup_header = bytearray(primary_header)
    struct.pack_into("<QQ", backup_header, 24, sectors - 1, 1)
    struct.pack_into("<Q", backup_header, 72, sectors - 33)
    struct.pack_into("<I", backup_header, 16, 0)
    struct.pack_into(
        "<I",
        backup_header,
        16,
        zlib.crc32(backup_header[:92]),
    )

    protective_mbr = bytearray(512)
    protective_mbr[450] = 0xEE
    struct.pack_into("<II", protective_mbr, 454, 1, sectors - 1)
    protective_mbr[510:] = b"\x55\xaa"

    path = pathlib.Path(path)
    with path.open("wb") as disk:
        disk.truncate(size)
        metadata_writes = (
            (0, protective_mbr),
            (512, primary_header),
            (1024, partition_table),
            ((sectors - 33) * 512, partition_table),
            ((sectors - 1) * 512, backup_header),
        )
        for offset, data in metadata_writes:
            disk.seek(offset)
            disk.write(data)

        for partition in partitions:
            image_path = pathlib.Path(partition["file"])
            with image_path.open("rb") as source:
                position = 0
                while position < partition["bytes"]:
                    block = source.read(
                        min(1 << 20, partition["bytes"] - position)
                    )
                    if not block:
                        break
                    if block.strip(b"\0"):
                        disk.seek(partition["offset"] + position)
                        disk.write(block)
                    position += len(block)


def build_internal_bootloader(output, environment):
    """Build the EFI loader that searches only the new internal ESP label."""
    redirect = output / "internal-redirect.cfg"
    redirect.write_text(
        "insmod part_gpt\n"
        "insmod fat\n"
        "search --no-floppy --label --set=root GBRUNCH_INT\n"
        "configfile /EFI/GBRUNCH/grub.cfg\n"
    )
    loader = output / "internal-BOOTX64.EFI"
    run(
        environment,
        LOCAL / "usr/bin/grub-mkstandalone",
        "-O",
        "x86_64-efi",
        "-d",
        LOCAL / "usr/lib/grub/x86_64-efi",
        "--fonts=",
        "--locales=",
        "-o",
        loader,
        f"boot/grub/grub.cfg={redirect}",
    )
    return loader


def build_usb_bootloader(output, environment):
    """Build the USB bootstrap and the installer menu."""
    redirect = output / "usb-redirect.cfg"
    redirect.write_text(
        "insmod part_gpt\n"
        "insmod fat\n"
        "search --no-floppy --label --set=root GBINSTALL_E\n"
        "configfile /EFI/GBRUNCH/grub.cfg\n"
    )

    loader = output / "BOOTX64.EFI"
    run(
        environment,
        LOCAL / "usr/bin/grub-mkstandalone",
        "-O",
        "x86_64-efi",
        "-d",
        LOCAL / "usr/lib/grub/x86_64-efi",
        "--fonts=",
        "--locales=",
        "-o",
        loader,
        f"boot/grub/grub.cfg={redirect}",
    )

    config = output / "grub.cfg"
    config.write_text(
        "set timeout=5\n"
        "set default=0\n"
        "menuentry 'GBRUNCH installer: inspect disks first' {\n"
        " linux /EFI/GBRUNCH/linux-kernel "
        "rdinit=/init console=tty0 console=ttyS0,115200 "
        "loglevel=4 gbrunch.installer=1\n"
        " initrd /EFI/GBRUNCH/initrd.gz\n"
        "}\n"
        "menuentry 'UEFI firmware settings' { fwsetup }\n"
    )
    return loader, config


def build_fat_volumes(output, environment, loader, config, kernel, initrd):
    """Create the dedicated EFI and log FAT volumes for the installer USB."""
    efi_image = output / "efi.fat"
    log_image = output / "logs.fat"
    for image, label in (
        (efi_image, "GBINSTALL_E"),
        (log_image, "GBINSTALL"),
    ):
        with image.open("wb") as stream:
            stream.truncate(128 << 20)
        run(
            environment,
            LOCAL / "usr/bin/mformat",
            "-i",
            image,
            "-F",
            "-v",
            label,
            "::",
        )

    run(
        environment,
        LOCAL / "usr/bin/mmd",
        "-i",
        efi_image,
        "::/EFI",
        "::/EFI/BOOT",
        "::/EFI/GBRUNCH",
    )
    efi_files = (
        (loader, "BOOT/BOOTX64.EFI"),
        (kernel, "GBRUNCH/linux-kernel"),
        (initrd, "GBRUNCH/initrd.gz"),
        (config, "GBRUNCH/grub.cfg"),
    )
    for source, destination in efi_files:
        run(
            environment,
            LOCAL / "usr/bin/mcopy",
            "-i",
            efi_image,
            source,
            "::/EFI/" + destination,
        )

    marker = output / "GBRUNCH-INSTALLER.txt"
    marker.write_text("GBRUNCH Linux dualboot installer v1\n")
    run(
        environment,
        LOCAL / "usr/bin/mcopy",
        "-i",
        log_image,
        marker,
        "::/",
    )
    return efi_image, log_image


def build_installer_image(output, efi_image, log_image):
    """Write the 260MiB USB GPT image and its reproducibility manifest."""
    partitions = [
        {
            "name": "GBINSTALL_E",
            "guid": "4fe080cf-cb3e-4bd2-96f8-944140950d72",
            "type": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
            "offset": 1 << 20,
            "bytes": 128 << 20,
            "file": str(efi_image),
        },
        {
            "name": "GBINSTALL",
            "guid": "3718f757-a9fb-4556-a10d-a7907eafda47",
            "type": "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7",
            "offset": 129 << 20,
            "bytes": 128 << 20,
            "file": str(log_image),
        },
    ]
    image = output / "gbrunch-installer-v1.img"
    gpt_image(image, partitions, 260 << 20)

    manifest = {
        "parts": partitions,
        "bytes": image.stat().st_size,
        "sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
        "google_images_included": False,
    }
    (output / "usb-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n"
    )


def main():
    output = pathlib.Path(
        os.environ.get("GBRUNCH_INSTALLER_BUILD", str(DEFAULT_OUTPUT))
    )
    output.mkdir(exist_ok=True)
    environment = build_environment()

    internal_loader = build_internal_bootloader(output, environment)
    version, kernel, initrd, module_order = build_runtime_payload(
        ROOT,
        output,
        environment,
        internal_loader,
    )

    usb_loader, config = build_usb_bootloader(output, environment)
    efi_image, log_image = build_fat_volumes(
        output,
        environment,
        usb_loader,
        config,
        kernel,
        initrd,
    )
    build_installer_image(output, efi_image, log_image)
    print(output)


if __name__ == "__main__":
    main()
