#!/usr/bin/env python3
"""Build an owned EFI diagnostic disk file; never opens host block devices."""
import gzip
import hashlib
import json
import lzma
import os
import pathlib
import struct
import subprocess
import uuid
import zlib


ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "build/hp-diagnostics"
LOCAL = ROOT / "tools/local"
MODULE_ROOT = ROOT / "tools/hp-kernel/usr/lib/modules"

CORE_MODULES = (
    "nvme",
    "xhci_pci",
    "ehci_pci",
    "uhci_hcd",
    "usb_storage",
    "uas",
    "sd_mod",
    "vfat",
    "nls_cp437",
    "nls_ascii",
    "nls_utf8",
    "evdev",
    "pinctrl_meteorlake",
    "idma64",
    "usbhid",
    "hid_generic",
    "hid_multitouch",
    "i2c_hid_acpi",
    "intel_lpss_pci",
    "intel_lpss_acpi",
    "i2c_designware_platform",
    "i2c_designware_pci",
    "virtio_pci",
    "virtio_blk",
)
EXTRA_MODULES = (
    "iwlwifi",
    "iwlmvm",
    "btusb",
    "btintel",
    "uvcvideo",
    "intel_ish_ipc",
    "intel_ishtp_hid",
    "hid_sensor_hub",
    "hid_sensor_accel_3d",
    "hid_sensor_gyro_3d",
    "hid_sensor_incl_3d",
    "hid_sensor_rotation",
    "hp_wmi",
    "intel_vbtn",
    "wmi_bmof",
    "thunderbolt",
    "snd_soc_hdac_hda",
    "snd_soc_hda_codec",
    "snd_sof_pci_intel_mtl",
    "snd_soc_skl_hda_dsp",
    "snd_soc_sof_sdw",
    "snd_hda_scodec_cs35l41_i2c",
    "snd_hda_scodec_cs35l41_spi",
    "snd_hda_codec_realtek",
    "snd_hda_codec_hdmi",
    "snd_hda_intel",
    "mei_me",
    "mei_pxp",
    "mei_hdcp",
    "mei_gsc_proxy",
    "i915",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def build_environment(root=ROOT, local=LOCAL):
    """Create the isolated host-tool environment used by the image builder."""
    environment = os.environ.copy()
    environment["LD_LIBRARY_PATH"] = str(
        local / "usr/lib/x86_64-linux-gnu"
    )
    environment["PATH"] = (
        str(local / "usr/bin")
        + ":"
        + str(local / "usr/sbin")
        + ":"
        + environment["PATH"]
    )
    return environment


def run(environment, *args):
    return subprocess.run(
        [str(argument) for argument in args],
        env=environment,
        check=True,
    )


def compile_probe_tools(root, output, environment):
    """Compile the small, static C probes used by the diagnostic initrd."""
    run(
        environment,
        "gcc",
        "-O2",
        "-static",
        "-Wall",
        "-Wextra",
        "-o",
        output / "hp-media-id",
        root / "tools/hp_media_id.c",
    )

    probe_programs = (
        ("hp-input-probe", "hp_input_probe.c", ()),
        ("hp-camera-probe", "hp_camera_probe.c", ()),
        ("hp-suspend-test", "hp_suspend_test.c", ()),
        ("hp-cpu-gfni", "test_gfni.c", ()),
        ("hp-cpu-vnni", "test_vnni.c", ("-DEMULATED_AVX",)),
    )
    for executable, source_name, flags in probe_programs:
        run(
            environment,
            "gcc",
            "-O2",
            "-static",
            *flags,
            "-o",
            output / executable,
            root / "tools" / source_name,
        )

    run(
        environment,
        "gcc",
        "-O2",
        "-static",
        "-D__user=",
        "-I",
        root / "tools/hp-uapi",
        "-o",
        output / "hp-device-probe",
        root / "tools/hp_device_probe.c",
    )
    run(
        environment,
        "gcc",
        "-O2",
        "-static",
        "-Wall",
        "-Wextra",
        "-D__user=",
        "-I",
        root / "tools/hp-uapi",
        "-o",
        output / "hp-xe-graphics",
        root / "tools/hp_xe_graphics.c",
    )


def read_module_info(module_bytes):
    """Return ELF .modinfo strings from one decompressed kernel module."""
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
        section_name = section_names[section[0]:name_end]
        if section_name == b".modinfo":
            start = section[4]
            end = start + section[5]
            return [
                value.decode()
                for value in module_bytes[start:end].split(b"\0")
                if value
            ]
    return []


def index_kernel_modules(kernel_dir):
    return {
        path.name.removesuffix(".xz").removesuffix(".ko").replace("-", "_"): path
        for path in kernel_dir.rglob("*.ko.xz")
    }


def select_module_closure(module_names, module_index):
    """Return selected modules in dependency-first order with parsed metadata."""
    selected = {}
    load_order = []

    def select(name):
        normalized_name = name.replace("-", "_")
        if normalized_name in selected or normalized_name not in module_index:
            return

        module_path = module_index[normalized_name]
        module_bytes = lzma.decompress(module_path.read_bytes())
        metadata = read_module_info(module_bytes)
        selected[normalized_name] = (
            module_path.name.removesuffix(".xz"),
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

        load_order.append(normalized_name)

    for module_name in module_names:
        select(module_name)
    return selected, load_order


def _cpio_record(name, mode, data=b"", inode=1):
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
    record = b"070701" + b"".join(
        f"{value:08x}".encode()
        for value in fields
    )
    record += encoded_name
    record += bytes(-len(record) % 4)
    record += data
    record += bytes(-len(data) % 4)
    return record


def _append_directory_tree(add_record, source_root, destination_root):
    add_record(destination_root, 0o040755)
    for path in sorted(source_root.rglob("*")):
        relative_path = (
            destination_root + "/" + str(path.relative_to(source_root))
        )
        if path.is_symlink():
            add_record(
                relative_path,
                0o120777,
                os.readlink(path).encode(),
            )
        elif path.is_dir():
            add_record(relative_path, 0o040755)
        elif path.is_file():
            add_record(relative_path, 0o100644, path.read_bytes())


def build_initrd(
    mode,
    root,
    output,
    version,
    kernel_dir,
    busybox,
    applets,
    selected_modules,
    core_order,
    extra_order,
):
    """Package one diagnostic initramfs mode into a deterministic gzip image."""
    records = []

    def add_record(name, mode_bits, data=b""):
        records.append(
            _cpio_record(
                name,
                mode_bits,
                data,
                inode=len(records) + 1,
            )
        )

    base_directories = (
        "bin",
        "dev",
        "etc",
        "proc",
        "sys",
        "run",
        "tmp",
        "modules",
        "usr",
        "usr/share",
        "lib",
        "lib64",
        "lib/x86_64-linux-gnu",
        "lib/modules",
        "lib/modules/" + version,
    )
    for directory in base_directories:
        add_record(directory, 0o040755)

    add_record("bin/busybox", 0o100755, busybox)
    for applet in applets:
        if applet != "busybox":
            add_record("bin/" + applet, 0o120777, b"busybox")

    add_record(
        "bin/hp-media-id",
        0o100755,
        (output / "hp-media-id").read_bytes(),
    )
    add_record(
        "etc/gbrunch-mode",
        0o100644,
        (mode + "\n").encode(),
    )
    add_record(
        "init",
        0o100755,
        (root / "tools/hp_probe_init.sh").read_bytes(),
    )

    if mode == "linux":
        add_record(
            "etc/module-load-order",
            0o100644,
            (
                "\n".join(
                    selected_modules[name][0]
                    for name in core_order
                )
                + "\n"
            ).encode(),
        )
        add_record(
            "etc/extra-module-load-order",
            0o100644,
            (
                "\n".join(
                    selected_modules[name][0]
                    for name in extra_order
                )
                + "\n"
            ).encode(),
        )
        add_record(
            "etc/google-cmdline",
            0o100644,
            (
                b"rdinit=/init loglevel=8 ignore_loglevel printk.time=1 "
                b"printk.devkmsg=on log_buf_len=8M initcall_debug panic=0 "
                b"console=ttyS0,115200 earlycon=uart8250,io,0x3f8,115200 "
                b"8250.nr_uarts=4 gbrunch.batch=1\n"
            ),
        )

        probe_executables = (
            "hp-input-probe",
            "hp-camera-probe",
            "hp-device-probe",
            "hp-suspend-test",
            "hp-cpu-gfni",
            "hp-cpu-vnni",
        )
        for executable in probe_executables:
            add_record(
                "bin/" + executable,
                0o100755,
                (output / executable).read_bytes(),
            )

        add_record(
            "etc/hp-batch-packages.json",
            0o100644,
            (root / "evidence/hp-batch-packages.json").read_bytes(),
        )

        batch_root = root / "tools/hp-batch"
        batch_programs = (
            ("usr/sbin/kexec", "bin/kexec"),
            ("usr/sbin/iw", "bin/iw"),
            ("usr/bin/aplay", "bin/aplay"),
            ("usr/bin/speaker-test", "bin/speaker-test"),
        )
        for source_name, destination_name in batch_programs:
            add_record(
                destination_name,
                0o100755,
                (batch_root / source_name).read_bytes(),
            )

        batch_libraries = batch_root / "usr/lib/x86_64-linux-gnu"
        for library in sorted(batch_libraries.glob("*.so*")):
            if library.is_file():
                add_record(
                    "lib/x86_64-linux-gnu/" + library.name,
                    0o100755,
                    library.read_bytes(),
                )

        add_record(
            "lib64/ld-linux-x86-64.so.2",
            0o100755,
            (batch_libraries / "ld-linux-x86-64.so.2").read_bytes(),
        )
        _append_directory_tree(
            add_record,
            batch_root / "usr/lib/firmware",
            "lib/firmware",
        )
        _append_directory_tree(
            add_record,
            batch_root / "usr/share/alsa",
            "usr/share/alsa",
        )
        _append_directory_tree(
            add_record,
            batch_root / "usr/share/doc",
            "usr/share/doc",
        )
        sound_assets = batch_root / "usr/share/sounds/alsa"
        if sound_assets.exists():
            _append_directory_tree(
                add_record,
                sound_assets,
                "usr/share/sounds/alsa",
            )

        add_record(
            "etc/asound.conf",
            0o100644,
            b"</usr/share/alsa/alsa.conf>\n",
        )
        add_record(
            "bin/hp-batch-tests",
            0o100755,
            (root / "tools/hp_batch_tests.sh").read_bytes(),
        )

        dependency_lines = []
        alias_lines = []
        for module_name in core_order + extra_order:
            filename, module_bytes, module_metadata = (
                selected_modules[module_name]
            )
            add_record(
                "lib/modules/" + version + "/" + filename,
                0o100644,
                module_bytes,
            )

            dependency_value = next(
                (
                    item[8:]
                    for item in module_metadata
                    if item.startswith("depends=")
                ),
                "",
            )
            dependencies = [
                selected_modules[dependency.replace("-", "_")][0]
                for dependency in dependency_value.split(",")
                if dependency.replace("-", "_") in selected_modules
            ]
            dependency_lines.append(
                filename + ": " + " ".join(dependencies)
            )
            alias_lines.extend(
                "alias " + item[6:] + " " + module_name
                for item in module_metadata
                if item.startswith("alias=")
            )

        add_record(
            "lib/modules/" + version + "/modules.dep",
            0o100644,
            ("\n".join(dependency_lines) + "\n").encode(),
        )
        add_record(
            "lib/modules/" + version + "/modules.alias",
            0o100644,
            ("\n".join(alias_lines) + "\n").encode(),
        )
        add_record(
            "lib/modules/" + version + "/modules.builtin",
            0o100644,
            (kernel_dir / "modules.builtin").read_bytes(),
        )
    else:
        xe_root = root / "build/xe-probe"
        require(
            (xe_root / "manifest.json").exists(),
            "Run prepare_original_xe.py first",
        )
        for directory in ("xe", "lib/firmware", "lib/firmware/i915"):
            add_record(directory, 0o040755)

        for module in sorted((xe_root / "modules").iterdir()):
            add_record(
                "xe/" + module.name,
                0o100644,
                module.read_bytes(),
            )
        for firmware in sorted((xe_root / "firmware/i915").iterdir()):
            add_record(
                "lib/firmware/i915/" + firmware.name,
                0o100644,
                firmware.read_bytes(),
            )

        add_record(
            "bin/hp-xe-graphics",
            0o100755,
            (output / "hp-xe-graphics").read_bytes(),
        )
        add_record(
            "etc/xe-load-order",
            0o100644,
            (xe_root / "module-load-order").read_bytes(),
        )
        add_record(
            "etc/xe-manifest.json",
            0o100644,
            (xe_root / "manifest.json").read_bytes(),
        )

        original_modules = (
            root
            / "extracted/ruby/system_dlkm_a-files/lib/modules"
        )
        for name in (
            "virtio_pci_modern_dev",
            "virtio_pci_legacy_dev",
            "virtio_pci",
            "virtio_blk",
        ):
            add_record(
                "modules/" + name + ".ko",
                0o100644,
                (original_modules / (name + ".ko")).read_bytes(),
            )

    records.append(_cpio_record("TRAILER!!!", 0, inode=len(records) + 1))
    initrd_path = output / (mode + "-initrd.gz")
    initrd_path.write_bytes(
        gzip.compress(
            b"".join(records),
            compresslevel=6,
            mtime=0,
        )
    )
    return initrd_path


def build_grub_menu(output, linux_kernel, google_kernel, linux_initrd, google_initrd):
    """Write the menu for the Linux tests, original Google kernel and Xe checks."""
    verbose = (
        "rdinit=/init loglevel=8 ignore_loglevel printk.time=1 "
        "printk.devkmsg=on log_buf_len=8M initcall_debug panic=0"
    )
    linux_command_line = verbose + " console=ttyS0,115200 console=tty0 nomodeset"
    google_command_line = (
        verbose
        + " console=ttyS0,115200 earlycon=uart8250,io,0x3f8,115200 "
        "8250.nr_uarts=4"
    )

    menu = (
        "serial --unit=0 --speed=115200\n"
        "terminal_output console serial\n"
        "terminal_input console serial\n"
        "set timeout=12\n"
        "set default=4\n"
        "set pager=1\n"
        'menuentry "1. Full HP test batch, then Google kernel (recommended)" {\n'
        " linux /EFI/GBRUNCH/linux-kernel "
        + linux_command_line.replace(" nomodeset", "")
        + " gbrunch.batch=1\n"
        " initrd /EFI/GBRUNCH/linux-initrd.gz\n"
        "}\n"
        'menuentry "2. Original Google kernel + Intel Xe - logs, then powers off" {\n'
        ' echo "The Google kernel has no graphical text console. The screen may stop updating."\n'
        ' echo "Wait up to 90 seconds, then read GBRUNCH-LOGS on this USB drive from macOS."\n'
        " sleep 5\n"
        " linux /EFI/GBRUNCH/google-kernel "
        + google_command_line
        + "\n"
        " initrd /EFI/GBRUNCH/google-initrd.gz\n"
        "}\n"
        'menuentry "3. Firmware setup" {\n'
        " fwsetup\n"
        "}\n"
        'menuentry "4. Linux automatic test (powers off)" {\n'
        " linux /EFI/GBRUNCH/linux-kernel "
        + linux_command_line
        + " gbrunch.autopoweroff=1\n"
        " initrd /EFI/GBRUNCH/linux-initrd.gz\n"
        "}\n"
        'menuentry "5. FINAL Xe render + color bars test (default, powers off)" {\n'
        " linux /EFI/GBRUNCH/google-kernel "
        + google_command_line
        + " gbrunch.autopoweroff=1 gbrunch.graphics=1\n"
        " initrd /EFI/GBRUNCH/google-initrd.gz\n"
        "}\n"
        'menuentry "6. Basic inventory only - fallback console, no extra drivers" {\n'
        " linux /EFI/GBRUNCH/linux-kernel "
        + linux_command_line
        + "\n"
        " initrd /EFI/GBRUNCH/linux-initrd.gz\n"
        "}\n"
    )
    (output / "grub.cfg").write_text(menu)
    redirect = (
        "insmod part_gpt\n"
        "insmod fat\n"
        "search --no-floppy --fs-uuid --set=root 4742-4832\n"
        "configfile /EFI/GBRUNCH/grub.cfg\n"
    )
    (output / "redirect.cfg").write_text(redirect)
    return linux_command_line, google_command_line


def build_efi_system_partition(output, local, environment, linux_kernel, google_kernel, linux_initrd, google_initrd):
    """Build the owned FAT ESP and install its GRUB loader and diagnostic payloads."""
    run(
        environment,
        local / "usr/bin/grub-mkstandalone",
        "-O",
        "x86_64-efi",
        "-d",
        local / "usr/lib/grub/x86_64-efi",
        "--fonts=",
        "--locales=",
        "-o",
        output / "BOOTX64.EFI",
        f"boot/grub/grub.cfg={output}/redirect.cfg",
    )

    esp_image = output / "esp.fat"
    with esp_image.open("wb") as image:
        image.truncate(256 * 1024 * 1024)
    run(
        environment,
        local / "usr/sbin/mkfs.fat",
        "-F",
        "32",
        "-i",
        "47424832",
        "-n",
        "GBRUNCH_HP",
        esp_image,
    )
    run(
        environment,
        local / "usr/bin/mmd",
        "-i",
        esp_image,
        "::/EFI",
        "::/EFI/BOOT",
        "::/EFI/GBRUNCH",
        "::/GBRUNCH-LOGS",
    )

    files = {
        output / "BOOTX64.EFI": "/EFI/BOOT/BOOTX64.EFI",
        output / "grub.cfg": "/EFI/GBRUNCH/grub.cfg",
        linux_kernel: "/EFI/GBRUNCH/linux-kernel",
        google_kernel: "/EFI/GBRUNCH/google-kernel",
        linux_initrd: "/EFI/GBRUNCH/linux-initrd.gz",
        google_initrd: "/EFI/GBRUNCH/google-initrd.gz",
    }

    marker = output / "GBRUNCH-MEDIA.TXT"
    marker.write_text(
        "GBRUNCH-HP-DIAGNOSTICS-v1-4b475242-4750-4812-9e53-f143c82f517a\n"
    )
    files[marker] = "/GBRUNCH-MEDIA.TXT"

    readme = output / "README-FIRST.txt"
    readme.write_text(
        "GBRUNCH HP diagnostic media. This does not start the Googlebook desktop.\n"
        "Boot option 1 provides a visible Linux console. Option 2 tests the unchanged Googlebook kernel.\n"
        "Logs are written only to this marked drive, under GBRUNCH-LOGS. Internal filesystems are not mounted.\n"
        "The EFI loader is unsigned. Full recovery images must be downloaded separately from Google.\n"
    )
    files[readme] = "/README-FIRST.txt"

    for source, destination in files.items():
        run(
            environment,
            local / "usr/bin/mcopy",
            "-o",
            "-i",
            esp_image,
            source,
            "::" + destination,
        )
    return esp_image


def _gpt_header(table, total_sectors, current_lba, backup_lba, table_lba):
    header = bytearray(512)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        header,
        0,
        b"EFI PART",
        0x10000,
        92,
        0,
        0,
        current_lba,
        backup_lba,
        34,
        total_sectors - 34,
        uuid.UUID("47504812-5242-4b47-9e53-f143c82f517a").bytes_le,
        table_lba,
        128,
        128,
        zlib.crc32(table),
    )
    struct.pack_into("<I", header, 16, zlib.crc32(header[:92]))
    return header


def build_diagnostic_disk(output, esp_image):
    """Assemble the protective MBR, both GPT copies and the owned EFI image."""
    total_sectors = (258 * 1024 * 1024) // 512
    first_lba = 2048
    last_lba = first_lba + esp_image.stat().st_size // 512 - 1

    partition_table = bytearray(16384)
    partition_table[:16] = uuid.UUID(
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
    ).bytes_le
    partition_table[16:32] = uuid.UUID(
        "47504813-5242-4b47-9e53-f143c82f517a"
    ).bytes_le
    struct.pack_into(
        "<QQQ",
        partition_table,
        32,
        first_lba,
        last_lba,
        0,
    )
    partition_name = "GBRUNCH-HP-ESP".encode("utf-16le")
    partition_table[56:56 + len(partition_name)] = partition_name

    primary_header = _gpt_header(
        partition_table,
        total_sectors,
        1,
        total_sectors - 1,
        2,
    )
    backup_header = _gpt_header(
        partition_table,
        total_sectors,
        total_sectors - 1,
        1,
        total_sectors - 33,
    )

    disk_image = output / "gbrunch-hp-diagnostics.img"
    with disk_image.open("wb") as disk:
        disk.truncate(total_sectors * 512)
        protective_mbr = bytearray(512)
        protective_mbr[446:462] = struct.pack(
            "<B3sB3sII",
            0,
            b"\0\x02\0",
            0xEE,
            b"\xff" * 3,
            1,
            total_sectors - 1,
        )
        protective_mbr[510:] = b"\x55\xaa"
        disk.write(protective_mbr)
        disk.write(primary_header)
        disk.write(partition_table)

        disk.seek(first_lba * 512)
        with esp_image.open("rb") as esp:
            while True:
                block = esp.read(1 << 20)
                if not block:
                    break
                disk.write(block)

        disk.seek((total_sectors - 33) * 512)
        disk.write(partition_table)
        disk.write(backup_header)

    return disk_image


def write_build_manifest(output, disk_image, version, selected_modules, extra_names, linux_command_line, google_command_line, linux_kernel, google_kernel):
    manifest = {
        "purpose": "HP diagnostic disk, no Googlebook desktop/system partitions",
        "disk_bytes": disk_image.stat().st_size,
        "disk_sha256": hashlib.sha256(disk_image.read_bytes()).hexdigest(),
        "google_kernel_sha256": hashlib.sha256(google_kernel.read_bytes()).hexdigest(),
        "linux_kernel_version": version,
        "linux_kernel_sha256": hashlib.sha256(linux_kernel.read_bytes()).hexdigest(),
        "linux_module_count": len(selected_modules),
        "extra_module_targets": list(extra_names),
        "missing_extra_modules": [
            name for name in extra_names
            if name.replace("-", "_") not in selected_modules
        ],
        "cmdlines": {
            "linux": linux_command_line,
            "google": google_command_line,
        },
        "log_write_gate": (
            "GPT disk GUID and partition GUID and CRCs + FAT serial + marker; "
            "exactly one candidate"
        ),
        "secure_boot": "unsigned experimental EFI loader",
        "default": "full Linux batch then original Google kernel via kexec",
        "full_android": "not included",
        "firmware_services": "none; volatile Linux driver firmware loading only",
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (output / "SHA256SUMS").write_text(
        manifest["disk_sha256"] + "  " + disk_image.name + "\n"
    )
    print(json.dumps(manifest, indent=2))


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    environment = build_environment()
    compile_probe_tools(ROOT, OUT, environment)

    busybox_path = LOCAL / "usr/bin/busybox"
    busybox = busybox_path.read_bytes()
    applets = subprocess.check_output(
        [str(busybox_path), "--list"],
        text=True,
    ).splitlines()

    version = next(MODULE_ROOT.iterdir()).name
    kernel_dir = MODULE_ROOT / version
    module_index = index_kernel_modules(kernel_dir)

    selected_modules, load_order = select_module_closure(
        CORE_MODULES,
        module_index,
    )
    core_order = list(load_order)

    selected_modules, load_order = select_module_closure(
        EXTRA_MODULES,
        module_index,
    ) if False else (selected_modules, load_order)

    # Extend the same closure with optional device modules, preserving already
    # selected core dependencies and the order in which those modules were found.
    optional_modules, optional_order = select_module_closure(
        EXTRA_MODULES,
        {
            name: path
            for name, path in module_index.items()
            if name not in selected_modules
        },
    )
    selected_modules.update(optional_modules)
    load_order.extend(optional_order)
    extra_order = [
        name for name in load_order
        if name not in core_order
    ]

    metadata = [
        {
            "name": name,
            "file": selected_modules[name][0],
            "sha256": hashlib.sha256(selected_modules[name][1]).hexdigest(),
            "modinfo": selected_modules[name][2],
        }
        for name in load_order
    ]
    (OUT / "linux-modules.json").write_text(
        json.dumps(metadata, indent=2) + "\n"
    )

    linux_initrd = build_initrd(
        "linux",
        ROOT,
        OUT,
        version,
        kernel_dir,
        busybox,
        applets,
        selected_modules,
        core_order,
        extra_order,
    )
    google_initrd = build_initrd(
        "google",
        ROOT,
        OUT,
        version,
        kernel_dir,
        busybox,
        applets,
        selected_modules,
        core_order,
        extra_order,
    )
    linux_kernel = ROOT / "tools/hp-kernel/boot" / ("vmlinuz-" + version)
    google_kernel = ROOT / "extracted/ruby/boot_a/kernel"

    linux_command_line, google_command_line = build_grub_menu(
        OUT,
        linux_kernel,
        google_kernel,
        linux_initrd,
        google_initrd,
    )
    esp_image = build_efi_system_partition(
        OUT,
        LOCAL,
        environment,
        linux_kernel,
        google_kernel,
        linux_initrd,
        google_initrd,
    )
    disk_image = build_diagnostic_disk(OUT, esp_image)
    write_build_manifest(
        OUT,
        disk_image,
        version,
        selected_modules,
        EXTRA_MODULES,
        linux_command_line,
        google_command_line,
        linux_kernel,
        google_kernel,
    )


if __name__ == "__main__":
    main()
