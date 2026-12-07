#!/usr/bin/env python3
"""Payload preparation and transactional installer write implementation."""

import fcntl
import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import tempfile
import uuid

from disk_layout import gpt_payload, read_layout, require
from googlebook_boot_menu import render as render_boot_menu
from installer_plan import (
    BASIC,
    COMPAT_HASH,
    ESP,
    GiB,
    MiB,
    _inspect_source_profile,
    _inspect_windows_target,
    digest,
    identity,
    sha_range,
    unmounted,
    validate_plan_layout,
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
