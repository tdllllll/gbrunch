#!/usr/bin/env python3
"""Versioned local compatibility updater. Select the kit generation with --version."""
import argparse
import hashlib
import json
import math
import os
import pathlib
import plistlib
import re
import subprocess
import sys
import zipfile

from maintain_external_ssd_macos import (
    sha256_file,
    validate_disk_identity,
)


BASE_GUIDS = {
    "GBRUNCH": "4ab7c001-7400-4bab-b412-43cbd52b9fb1",
    "GBVENDOR": "4ab7c002-7400-4bab-b412-43cbd52b9fb1",
}
LOG_GUID = "4ab7c003-7400-4bab-b412-43cbd52b9fb1"
MiB = 1 << 20
ASSETS = pathlib.Path(__file__).resolve().parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args, **kwargs):
    return subprocess.run(
        [str(argument) for argument in args],
        check=True,
        **kwargs,
    )


def validate_targets(result, compat_bytes, vendor_bytes, version):
    """Validate target partition identities and image sizes from the VM result."""
    partitions = result["partitions"]
    partitions_by_name = {
        partition["name"]: partition
        for partition in partitions
    }
    require(
        len(partitions_by_name) == len(partitions),
        "Duplicate partition names in GPT layout",
    )

    partition_spans = sorted(
        (
            partition["offset"],
            partition["offset"] + partition["bytes"],
        )
        for partition in partitions
    )
    require(
        all(
            left[1] <= right[0]
            for left, right in zip(partition_spans, partition_spans[1:])
        ),
        "Overlapping GPT partitions",
    )

    required_guids = dict(BASE_GUIDS)
    if version >= 6:
        required_guids["GBLOG"] = LOG_GUID

    image_sizes = (
        ("GBRUNCH", compat_bytes),
        ("GBVENDOR", vendor_bytes),
    )
    for name, image_size in image_sizes:
        partition = partitions_by_name[name]
        require(
            partition["guid"] == required_guids[name]
            and partition["offset"] % MiB == 0,
            "Unexpected " + name + " partition identity or alignment",
        )
        require(
            0 < image_size <= partition["bytes"]
            and image_size % 512 == 0,
            name + " image exceeds or misaligns its partition",
        )

    if version >= 6:
        log_partition = partitions_by_name["GBLOG"]
        require(
            log_partition["guid"] == LOG_GUID
            and log_partition["offset"] % MiB == 0
            and log_partition["bytes"] == 256 * MiB,
            "Unexpected GBLOG partition identity or geometry",
        )

    require(
        compat_bytes == partitions_by_name["GBRUNCH"]["bytes"] == 64 * MiB,
        "GBRUNCH must remain an exact 64MiB partition",
    )
    require(
        result["source_ssd_readonly"] is True
        and result["graphics_av_checks_passed"] is True,
        "Local vendor build did not pass readonly-source and graphics/AV checks",
    )
    return {
        name: partitions_by_name[name]
        for name in required_guids
    }


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disk", required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--mcopy", required=True)
    parser.add_argument("--mformat", required=True)
    parser.add_argument("--work", required=True, type=pathlib.Path)
    parser.add_argument(
        "--version",
        type=int,
        choices=range(3, 8),
        default=7,
        help="Compatibility kit generation (default: 7).",
    )
    return parser, parser.parse_args()


def identify_disk(disk_path):
    """Read the current macOS disk identity and apply the external-drive policy."""
    metadata = plistlib.loads(
        subprocess.check_output(
            ["diskutil", "info", "-plist", disk_path]
        )
    )
    validate_disk_identity(metadata, disk_path)
    return metadata


def verify_assets(assets, parser):
    manifest = json.loads((assets / "asset-hashes.json").read_text())
    for name, expected_hash in manifest.items():
        if sha256_file(assets / name) != expected_hash:
            parser.error("Asset mismatch: " + name)


def save_status(work_dir, state):
    (work_dir / "host-status.json").write_text(
        json.dumps(state, indent=2) + "\n"
    )


def read_disk_range(raw_disk, work_dir, name, offset, byte_count):
    """Read a MiB-aligned raw-disk range to a new local backup file."""
    require(
        offset % MiB == 0 or offset == 0,
        "Disk backup/read offset must be MiB-aligned",
    )
    destination = work_dir / name
    run(
        "dd",
        "if=" + raw_disk,
        "of=" + str(destination),
        "bs=1m",
        "skip=" + str(offset // MiB),
        "count=" + str(math.ceil(byte_count / MiB)),
        stderr=subprocess.DEVNULL,
    )
    with destination.open("r+b") as backup:
        backup.truncate(byte_count)
    return destination


def check_same_disk(
    disk_path,
    raw_disk,
    original_identity,
    expected_gpt_hash,
    work_dir,
):
    """Refuse writes if the selected device identity or primary GPT has changed."""
    current_identity = identify_disk(disk_path)
    require(
        current_identity["TotalSize"] == original_identity["TotalSize"]
        and current_identity.get("DeviceTreePath")
        == original_identity.get("DeviceTreePath"),
        "Disk identity changed",
    )
    current_primary = read_disk_range(
        raw_disk,
        work_dir,
        "current-primary-gpt.bin",
        0,
        17408,
    )
    require(
        sha256_file(current_primary) == expected_gpt_hash,
        "GPT changed during build; refusing writes",
    )


def write_and_verify_image(raw_disk, work_dir, image, target):
    """Write one prepared image, sync it, and verify exact readback bytes."""
    run(
        "dd",
        "if=" + str(image),
        "of=" + raw_disk,
        "bs=1m",
        "seek=" + str(target["offset"] // MiB),
        "conv=notrunc",
    )
    run("sync")

    readback = read_disk_range(
        raw_disk,
        work_dir,
        "verify-" + target["name"] + ".bin",
        target["offset"],
        image.stat().st_size,
    )
    require(
        sha256_file(readback) == sha256_file(image),
        "Write verification failed: " + target["name"],
    )
    readback.unlink()


def create_work_disk(work_dir, mformat, mcopy, assets):
    work_fat = work_dir / "work.fat"
    with work_fat.open("xb") as image:
        image.truncate(1 << 30)
    run(mformat, "-i", work_fat, "-F", "-T", "2097152", "::")

    marker = work_dir / "GBRUNCH-BUILD-MARKER.txt"
    marker.write_text("GBRUNCH local build-tool work disk\n")
    request = assets / "request.json"
    (work_dir / "request.json").write_bytes(request.read_bytes())

    for name in ("GBRUNCH-BUILD-MARKER.txt", "request.json"):
        run(mcopy, "-i", work_fat, work_dir / name, "::/")
    return work_fat


def run_vendor_build_vm(raw_disk, work_fat, work_dir, assets, qemu):
    """Run the isolated build VM with the external source disk opened readonly."""
    work_drive_path = str(work_fat).replace(",", ",,")
    raw_disk_path = str(raw_disk)
    command = [
        qemu,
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
        "-display",
        "none",
        "-vga",
        "none",
        "-serial",
        "stdio",
        "-monitor",
        "none",
        "-net",
        "none",
        "-no-reboot",
        "-kernel",
        str(assets / "linux-kernel"),
        "-initrd",
        str(assets / "initrd.gz"),
        "-append",
        (
            "rdinit=/init console=ttyS0,115200 loglevel=5 panic=0 "
            "gbrunch.toolvm=1 gbrunch.compat_update=1"
        ),
        "-drive",
        f"if=none,id=work,format=raw,file={work_drive_path}",
        "-device",
        "virtio-blk-pci,drive=work",
        "-drive",
        f"if=none,id=disk,format=raw,file={raw_disk_path},readonly=on",
        "-device",
        "virtio-blk-pci,drive=disk",
    ]

    console_log = work_dir / "vm-console.txt"
    with console_log.open("wb") as output:
        result = subprocess.run(
            command,
            stdout=output,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
    return result


def collect_vm_reports(work_fat, work_dir, mcopy, version):
    report_names = [
        "status.txt",
        "build-log.txt",
        "update-result.json",
        "policy-changes.txt",
        "policy-before.txt",
        "policy-after.txt",
    ]
    if version >= 5:
        report_names.append("graphics-client-audit.txt")

    copied_reports = []
    for name in report_names:
        destination = work_dir / name
        result = subprocess.run(
            [
                mcopy,
                "-i",
                str(work_fat),
                "::/" + name,
                str(destination),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if result.returncode == 0:
            copied_reports.append(destination)
    return copied_reports


def load_and_verify_vendor_result(work_fat, work_dir, mcopy, vm_result):
    require(
        vm_result.returncode == 0
        and (work_dir / "status.txt").read_text().strip() == "0",
        "Local vendor build failed; SSD unchanged",
    )
    result = json.loads((work_dir / "update-result.json").read_text())
    vendor_image = work_dir / "vendor-local.erofs"
    run(
        mcopy,
        "-i",
        work_fat,
        "::/vendor.erofs",
        vendor_image,
    )
    require(
        vendor_image.stat().st_size == result["vendor_bytes"]
        and sha256_file(vendor_image) == result["vendor_sha256"],
        "Local vendor image hash/size mismatch",
    )
    return result, vendor_image


def create_fresh_log_image(work_dir, mformat):
    log_image = work_dir / "fresh-GBLOG.fat"
    with log_image.open("xb") as image:
        image.truncate(256 * MiB)
    run(
        mformat,
        "-i",
        log_image,
        "-F",
        "-T",
        "524288",
        "-v",
        "GBLOG",
        "::",
    )
    return log_image


def save_partition_backups(
    targets,
    disk_path,
    raw_disk,
    original_identity,
    expected_gpt_hash,
    work_dir,
    state,
):
    check_same_disk(
        disk_path,
        raw_disk,
        original_identity,
        expected_gpt_hash,
        work_dir,
    )
    print(
        "Build validated. Saving backups of " + ", ".join(targets) + ".",
        flush=True,
    )

    backups = {}
    for name, target in targets.items():
        backups[name] = read_disk_range(
            raw_disk,
            work_dir,
            "before-" + name + ".bin",
            target["offset"],
            target["bytes"],
        )

    state.update(
        phase="backups saved",
        targets=targets,
        backup_hashes={
            name: sha256_file(path)
            for name, path in backups.items()
        },
    )
    save_status(work_dir, state)
    run("sync")

    check_same_disk(
        disk_path,
        raw_disk,
        original_identity,
        expected_gpt_hash,
        work_dir,
    )
    return backups


def restore_partition_backups(
    targets,
    backups,
    disk_path,
    raw_disk,
    original_identity,
    expected_gpt_hash,
    work_dir,
    state,
):
    state["phase"] = "restoring backups"
    save_status(work_dir, state)
    check_same_disk(
        disk_path,
        raw_disk,
        original_identity,
        expected_gpt_hash,
        work_dir,
    )
    for name in reversed(list(targets)):
        write_and_verify_image(
            raw_disk,
            work_dir,
            backups[name],
            targets[name],
        )
    state["phase"] = "backups restored after failure"
    save_status(work_dir, state)


def apply_partition_updates(
    targets,
    backups,
    compat_image,
    vendor_image,
    fresh_log,
    version,
    disk_path,
    raw_disk,
    original_identity,
    expected_gpt_hash,
    work_dir,
    state,
):
    """Write vendor, compatibility and optional log images with rollback."""
    state.update(
        phase="writing GBVENDOR",
        writes_started=True,
    )
    save_status(work_dir, state)

    try:
        print("Writing and verifying GBVENDOR.", flush=True)
        write_and_verify_image(
            raw_disk,
            work_dir,
            vendor_image,
            targets["GBVENDOR"],
        )

        state["phase"] = "writing GBRUNCH"
        save_status(work_dir, state)
        print("Writing and verifying GBRUNCH.", flush=True)
        write_and_verify_image(
            raw_disk,
            work_dir,
            compat_image,
            targets["GBRUNCH"],
        )

        if version >= 6:
            state["phase"] = "refreshing GBLOG after verified backup"
            save_status(work_dir, state)
            print(
                "Refreshing log space; original logs preserved in before-GBLOG.bin.",
                flush=True,
            )
            write_and_verify_image(
                raw_disk,
                work_dir,
                fresh_log,
                targets["GBLOG"],
            )

        check_same_disk(
            disk_path,
            raw_disk,
            original_identity,
            expected_gpt_hash,
            work_dir,
        )
    except Exception:
        restore_partition_backups(
            targets,
            backups,
            disk_path,
            raw_disk,
            original_identity,
            expected_gpt_hash,
            work_dir,
            state,
        )
        raise


def archive_reports(work_dir, report_files):
    archive = work_dir.with_name(work_dir.name + "-reports.zip")
    with zipfile.ZipFile(
        archive,
        "x",
        compression=zipfile.ZIP_DEFLATED,
    ) as output:
        candidates = [
            work_dir / "disk-identity.plist",
            work_dir / "vm-console.txt",
            work_dir / "host-status.json",
            *report_files,
        ]
        for path in candidates:
            if path.exists():
                output.write(path, path.name)

    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if sudo_uid and sudo_gid:
        owner_uid = int(sudo_uid)
        owner_gid = int(sudo_gid)
        for path in [work_dir, *work_dir.rglob("*"), archive]:
            os.chown(path, owner_uid, owner_gid)

    print("Report archive:", archive, flush=True)
    return archive


def main():
    parser, args = parse_args()
    version = args.version

    if sys.platform != "darwin" or os.geteuid() != 0:
        parser.error("Run on macOS with sudo.")
    if not re.fullmatch(r"/dev/disk[0-9]+", args.disk):
        parser.error("Use an external whole disk, e.g. /dev/disk21.")

    original_identity = identify_disk(args.disk)
    raw_disk = args.disk.replace("/dev/disk", "/dev/rdisk")
    verify_assets(ASSETS, parser)

    work_dir = args.work.absolute()
    if work_dir.exists() or work_dir.is_symlink():
        parser.error(
            "Use a new work directory; keep previous backups/reports."
        )
    work_dir.mkdir(parents=True)
    (work_dir / "disk-identity.plist").write_bytes(
        plistlib.dumps(original_identity)
    )

    state = {
        "phase": "building",
        "disk": args.disk,
        "writes_started": False,
    }
    report_files = []
    success = False

    try:
        save_status(work_dir, state)
        work_fat = create_work_disk(
            work_dir,
            args.mformat,
            args.mcopy,
            ASSETS,
        )

        run("diskutil", "unmountDisk", args.disk)
        print(
            "Building patched vendor from SSD, exposed READ-ONLY. "
            "No recovery download needed.",
            flush=True,
        )
        vm_result = run_vendor_build_vm(
            raw_disk,
            work_fat,
            work_dir,
            ASSETS,
            args.qemu,
        )
        report_files = collect_vm_reports(
            work_fat,
            work_dir,
            args.mcopy,
            version,
        )
        result, vendor_image = load_and_verify_vendor_result(
            work_fat,
            work_dir,
            args.mcopy,
            vm_result,
        )

        compat_image = ASSETS / f"gbrunch-compat-v{version}.ext4"
        targets = validate_targets(
            result,
            compat_image.stat().st_size,
            vendor_image.stat().st_size,
            version,
        )
        fresh_log = (
            create_fresh_log_image(work_dir, args.mformat)
            if version >= 6
            else None
        )

        backups = save_partition_backups(
            targets,
            args.disk,
            raw_disk,
            original_identity,
            result["primary_gpt_sha256"],
            work_dir,
            state,
        )
        apply_partition_updates(
            targets,
            backups,
            compat_image,
            vendor_image,
            fresh_log,
            version,
            args.disk,
            raw_disk,
            original_identity,
            result["primary_gpt_sha256"],
            work_dir,
            state,
        )

        state.update(
            phase="complete",
            gpt_unchanged=True,
            userdata_untouched=True,
        )
        if version >= 6:
            state.update(
                old_logs_saved_to="before-GBLOG.bin",
                log_partition_refreshed=True,
            )
        save_status(work_dir, state)
        success = True
    except Exception as exc:
        state["error"] = repr(exc)
        save_status(work_dir, state)
        print("Update failed:", exc, flush=True)
    finally:
        archive_reports(work_dir, report_files)

    if not success:
        sys.exit(
            "Preserve the work directory and backups. "
            "Do not assume the update succeeded."
        )
    print(
        "Completed update. Keep the local backups; eject the SSD and boot the HP.",
        flush=True,
    )


if __name__ == "__main__":
    main()
