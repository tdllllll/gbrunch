#!/usr/bin/env python3
"""Build the V7 standalone installer locally, then prepare one explicitly selected USB."""

import argparse
import datetime
import gzip
import hashlib
import json
import os
import pathlib
import plistlib
import shutil
import subprocess
import sys

TOOL_DIR = pathlib.Path(__file__).resolve().parent
RECOVERY_URL = (
    "https://dl.google.com/device/recovery/ruby-user/"
    "16452207/recovery.zip"
)
SECTOR_SIZE = 512
GIB = 1 << 30
MIN_USB_BYTES = 28 * GIB
MAX_USB_BYTES = 40 * GIB
REQUIRED_PROGRAMS = (
    "qemu-system-x86_64",
    "qemu-img",
    "qemu-io",
    "mcopy",
    "mformat",
    "lz4",
)


def run(*arguments, **kwargs):
    """Run one host preparation command and preserve its explicit arguments."""
    return subprocess.run(
        [str(argument) for argument in arguments],
        check=True,
        **kwargs,
    )


def sha256_file(path):
    """Hash a local asset or cached disk image in bounded memory."""
    hasher = hashlib.sha256()
    with pathlib.Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(8 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def validate_usb_info(info, device_path):
    """Require an external, physical, writable USB whole disk of the expected size."""
    required_fields = (
        info.get("WholeDisk") is True,
        info.get("Internal") is False,
        info.get("VirtualOrPhysical") == "Physical",
        info.get("BusProtocol") == "USB",
        info.get("Writable") is True,
        info.get("DeviceBlockSize") == SECTOR_SIZE,
        info.get("DeviceNode") == device_path,
        MIN_USB_BYTES <= info.get("TotalSize", 0) <= MAX_USB_BYTES,
    )
    if not all(required_fields):
        raise ValueError(
            "Requires an external physical USB whole disk, 28–40 GiB, "
            "writable, with 512-byte sectors. The working Googlebook SSD "
            "and internal disks are refused."
        )
    return info


def disk_info(device_path):
    """Read and validate the selected macOS diskutil identity record."""
    result = subprocess.check_output(
        ["diskutil", "info", "-plist", device_path]
    )
    info = plistlib.loads(result)
    return validate_usb_info(info, device_path)


def build_argument_parser():
    """Define the macOS host wrapper's explicit disk/work/recovery inputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disk", required=True)
    parser.add_argument("--work", type=pathlib.Path, required=True)
    parser.add_argument("--recovery-zip", type=pathlib.Path)
    return parser


def validate_host_environment(args, parser):
    """Require macOS, root, the local toolchain and a comma-free working path."""
    if sys.platform != "darwin":
        parser.error("This wrapper runs on macOS only.")
    if os.geteuid() != 0:
        parser.error(
            "Run with sudo; the preparation VM needs access to the selected raw USB."
        )

    for program in REQUIRED_PROGRAMS:
        if shutil.which(program) is None:
            parser.error(
                "Missing "
                + program
                + ". Install with: brew install qemu mtools lz4"
            )

    work_dir = args.work.expanduser().resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    if "," in str(work_dir) or "," in str(TOOL_DIR):
        raise ValueError(
            "Kit/work paths cannot contain commas because of QEMU option parsing."
        )
    return work_dir


def verify_kit_assets(tool_dir=TOOL_DIR):
    """Verify the redistributable preparation kit before using any of its assets."""
    root = pathlib.Path(tool_dir)
    manifest_path = root / "asset-hashes.json"
    manifest = json.loads(manifest_path.read_text())

    for filename, expected_hash in manifest.items():
        actual_hash = sha256_file(root / filename)
        if actual_hash != expected_hash:
            raise ValueError("Kit asset hash mismatch: " + filename)
    return manifest


def verify_cached_source(source_image, manifest_path):
    """Check a previous QCOW2 build and the read-only official recovery backing file."""
    source = pathlib.Path(source_image)
    manifest_file = pathlib.Path(manifest_path)
    if source.is_symlink() or not source.is_file():
        raise ValueError("Cached source image must be a regular file")
    if not manifest_file.is_file():
        raise ValueError(
            "Incomplete prior build. Preserve logs, then use a new --work directory."
        )

    manifest = json.loads(manifest_file.read_text())
    require = (
        manifest.get("original_raw_sha256")
        == "4f4490415d4db0721fa99ad10abd64b1b05c284b6c0e413907da948561de8c9e"
        and sha256_file(source) == manifest.get("output_sha256")
        and manifest.get("vendor", {}).get("policy_sha256")
        == "098aa91b65df24ff713d5ff0e8c2dd28c6c89224441eaef4398315645cb9cfb8"
    )
    if not require:
        raise ValueError(
            "Cached source validation failed; use a new --work directory."
        )

    info = json.loads(
        subprocess.check_output(
            ["qemu-img", "info", "--output=json", str(source)]
        )
    )
    backing_file = pathlib.Path(info["full-backing-filename"])
    if (
        backing_file.is_symlink()
        or not backing_file.is_file()
        or str(backing_file).startswith("/dev/")
        or sha256_file(backing_file) != manifest["original_raw_sha256"]
    ):
        raise ValueError(
            "Cached official recovery backing file failed validation."
        )
    return manifest, info


def build_source_image(args, work_dir, tool_dir=TOOL_DIR):
    """Reuse a verified local build or assemble one from the pinned official recovery."""
    root = pathlib.Path(tool_dir)
    source_image = work_dir / "source.qcow2"
    manifest_path = work_dir / "source.qcow2.manifest.json"

    if source_image.exists() or source_image.is_symlink():
        manifest, image_info = verify_cached_source(
            source_image,
            manifest_path,
        )
        return source_image, manifest, image_info["virtual-size"]

    print(
        "Building locally from Google. No USB writes yet. Keep this Terminal open. "
        "Build log: "
        + str(work_dir / "assembly.log"),
        flush=True,
    )
    command = [
        sys.executable,
        root / "source/assemble_native_android.py",
        "--output",
        source_image,
        "--cache",
        work_dir,
        "--assets",
        root / "assets",
        "--format",
        "qcow2",
    ]
    if args.recovery_zip:
        command.extend(
            ["--recovery-zip", args.recovery_zip.expanduser().resolve()]
        )
    else:
        command.append("--download")

    with (work_dir / "assembly.log").open("wb") as log:
        run(*command, stdout=log, stderr=subprocess.STDOUT)

    manifest, image_info = verify_cached_source(
        source_image,
        manifest_path,
    )
    return source_image, manifest, image_info["virtual-size"]


def ensure_installer_image(work_dir, tool_dir=TOOL_DIR):
    """Expand the checked installer initramfs image into the working directory."""
    root = pathlib.Path(tool_dir)
    image = pathlib.Path(work_dir) / "installer.img"
    if image.is_symlink():
        raise ValueError("Installer image must not be a symlink")
    if not image.exists():
        with gzip.open(root / "installer.img.gz", "rb") as compressed:
            with image.open("xb") as output:
                shutil.copyfileobj(compressed, output, 1 << 20)
    if not image.is_file():
        raise ValueError("Installer image was not created as a regular file")
    return image


def write_prepare_request(work_dir, usb_metadata, source_bytes, manifest):
    """Persist the source/USB contract consumed by the isolated preparation VM."""
    request = {
        "usb_bytes": usb_metadata["TotalSize"],
        "source_bytes": source_bytes,
        "official_recovery": RECOVERY_URL,
        "assembly_manifest": manifest,
    }
    path = pathlib.Path(work_dir) / "prepare-request.json"
    path.write_text(json.dumps(request, indent=2) + "\n")
    return path


def build_work_image(work_dir):
    """Create a temporary FAT exchange image carrying the installer and request."""
    root = pathlib.Path(work_dir)
    image = root / "prepare-work.fat"
    with image.open("wb") as output:
        output.truncate(512 << 20)

    run("mformat", "-i", image, "-F", "::")
    for filename in ("installer.img", "prepare-request.json"):
        run(
            "mcopy",
            "-i",
            image,
            root / filename,
            "::/",
        )
    return image


def raw_disk_path(device_path):
    """Convert only a whole /dev/diskN path to its corresponding raw device."""
    device = pathlib.Path(device_path)
    if not device.name.startswith("disk") or not device.name[4:].isdigit():
        raise ValueError("Expected a whole-disk path such as /dev/disk4")
    return str(device.with_name("r" + device.name))


def build_preparation_vm_command(raw_usb, work_image, source_image, tool_dir=TOOL_DIR):
    """Expose only the selected USB, exchange image and read-only source QCOW2 to QEMU."""
    root = pathlib.Path(tool_dir)
    return [
        "qemu-system-x86_64",
        "-machine",
        "q35",
        "-accel",
        "tcg",
        "-cpu",
        "qemu64",
        "-m",
        "1536",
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
        root / "linux-kernel",
        "-initrd",
        root / "initrd.gz",
        "-append",
        "rdinit=/init console=ttyS0,115200 loglevel=4 gbrunch.prepare_usb=1",
        "-drive",
        f"if=none,id=usb,format=raw,file={raw_usb}",
        "-device",
        "virtio-blk-pci,drive=usb,serial=GBRUNCH_PREP_USB",
        "-drive",
        f"if=none,id=work,format=raw,file={work_image}",
        "-device",
        "virtio-blk-pci,drive=work",
        "-drive",
        f"if=none,id=source,format=qcow2,readonly=on,file={source_image}",
        "-device",
        "virtio-blk-pci,drive=source",
    ]


def collect_preparation_logs(work_image, work_dir):
    """Copy VM status, report and log files from the FAT exchange image."""
    image = pathlib.Path(work_image)
    destination = pathlib.Path(work_dir)
    filenames = (
        "prepare-log.txt",
        "prepare-result.json",
        "status.txt",
    )
    for filename in filenames:
        subprocess.run(
            [
                "mcopy",
                "-o",
                "-i",
                str(image),
                "::/" + filename,
                str(destination / filename),
            ],
            check=False,
        )


def verify_preparation_result(work_dir):
    """Require both the VM status marker and its structured success report."""
    root = pathlib.Path(work_dir)
    status_path = root / "status.txt"
    result_path = root / "prepare-result.json"
    if not status_path.is_file() or status_path.read_text().strip() != "0":
        raise ValueError(
            "USB preparation failed; preserve all files in " + str(root)
        )
    if not result_path.is_file():
        raise ValueError(
            "USB preparation result is missing; preserve all files in " + str(root)
        )
    result = json.loads(result_path.read_text())
    if not result.get("passed"):
        raise ValueError(
            "USB preparation failed; preserve all files in " + str(root)
        )
    return result


def prepare_selected_usb(device_path, metadata, work_dir, source_image):
    """Confirm the exact disk identity, run the isolated VM and verify its result."""
    original_metadata = dict(metadata)
    print(
        "\nUSB selected: "
        + device_path
        + " | "
        + str(metadata.get("MediaName"))
        + " | %.1f GB" % (metadata["TotalSize"] / 1e9)
    )
    print(
        "All contents of THIS USB will be erased. The working Googlebook SSD "
        "and internal drives are not exposed to the VM."
    )
    confirmation = "ERASE " + device_path
    answer = input(
        "Type exactly " + confirmation + " to prepare it (Enter cancels): "
    ).strip()
    if answer != confirmation:
        print("Cancelled. No USB writes.")
        return None

    current_metadata = disk_info(device_path)
    if current_metadata != original_metadata:
        raise ValueError("USB identity changed; refusing")

    run("diskutil", "unmountDisk", device_path)
    raw_usb = raw_disk_path(device_path)
    work_image = build_work_image(work_dir)
    command = build_preparation_vm_command(
        raw_usb,
        work_image,
        source_image,
    )
    with (pathlib.Path(work_dir) / "prepare-vm.log").open("wb") as log:
        try:
            run(
                *command,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=7200,
            )
        finally:
            collect_preparation_logs(work_image, work_dir)

    result = verify_preparation_result(work_dir)
    run("diskutil", "eject", device_path)
    print(
        "USB prepared and readback verified. Boot it on the HP with F9. "
        "Keep the original SSD disconnected. Reports: "
        + str(work_dir)
    )
    return result


def main(argv=None):
    """Validate the host and source, then ask before erasing the selected USB."""
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    work_dir = validate_host_environment(args, parser)
    metadata = disk_info(args.disk)
    verify_kit_assets()
    if (
        shutil.disk_usage(work_dir).free < 25 * GIB
        and not (work_dir / "ruby-recovery.raw").exists()
    ):
        raise ValueError(
            "Need about 25 GiB free in --work for the download, sparse extraction, "
            "and build. Use another mounted Mac drive if needed."
        )

    source_image, manifest, virtual_size = build_source_image(
        args,
        work_dir,
    )
    installer_image = ensure_installer_image(work_dir)
    write_prepare_request(
        work_dir,
        metadata,
        virtual_size,
        manifest,
    )
    work_image = build_work_image(work_dir)
    prepare_selected_usb(
        args.disk,
        metadata,
        work_dir,
        source_image,
    )


if __name__ == "__main__":
    main()
