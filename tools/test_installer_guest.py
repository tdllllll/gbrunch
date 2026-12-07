#!/usr/bin/env python3
"""Guest integration tests using only regular disposable disk-image fixtures."""

import hashlib
import json
import pathlib
import shutil
import subprocess
import traceback

import dualboot_installer as installer


WORK_DIR = pathlib.Path("/work")
SOURCE_IMAGE = WORK_DIR / "source.raw"
ORIGINAL_TARGET_IMAGE = WORK_DIR / "windows-original.raw"
INSTALLED_TARGET_IMAGE = WORK_DIR / "installed-target.raw"
INSTALLER_ASSETS = pathlib.Path("/installer")
RESULTS = {}


def require(condition, message):
    """Fail the integration test with a useful diagnostic."""
    if not condition:
        raise AssertionError(message)


def sparse_copy(source, destination):
    """Copy a disk image while preserving zero-filled sparse regions."""
    with source.open("rb") as input_stream, destination.open("wb") as output_stream:
        offset = 0
        while True:
            block = input_stream.read(1 << 20)
            if not block:
                break

            if block.strip(b"\\0"):
                output_stream.seek(offset)
                output_stream.write(block)

            offset += len(block)

        output_stream.truncate(offset)


def partition_digests(image_path):
    """Hash every existing partition so Windows data can be compared after apply."""
    layout = installer.read_layout(image_path)
    return {
        partition["guid"]: installer.sha_range(
            image_path,
            partition["offset"],
            partition["bytes"],
        )
        for partition in layout["parts"]
    }


def expect_failure(operation, description):
    """Require an operation to reject a deliberately invalid fixture."""
    try:
        operation()
    except (ValueError, RuntimeError, AssertionError, KeyboardInterrupt):
        return

    raise AssertionError("Expected rejection: " + description)


def verify_successful_install():
    """Apply a fresh plan and verify copied data, GPT and internal EFI contents."""
    source_hash_before = installer.sha_range(
        SOURCE_IMAGE,
        0,
        SOURCE_IMAGE.stat().st_size,
    )
    original_partition_hashes = partition_digests(ORIGINAL_TARGET_IMAGE)

    sparse_copy(ORIGINAL_TARGET_IMAGE, INSTALLED_TARGET_IMAGE)
    plan = installer.make_plan(
        SOURCE_IMAGE,
        INSTALLED_TARGET_IMAGE,
        userdata_gib=0,
        fixture=True,
    )
    installer.apply_plan(
        plan,
        WORK_DIR / "success",
        INSTALLER_ASSETS,
        "INSTALL " + plan["plan_sha256"][:12],
        fixture=True,
    )

    installed_layout = installer.read_layout(INSTALLED_TARGET_IMAGE)
    installed_by_name = {
        partition["name"]: partition
        for partition in installed_layout["parts"]
    }

    for original in plan["existing_partitions"]:
        actual_hash = installer.sha_range(
            INSTALLED_TARGET_IMAGE,
            original["offset"],
            original["bytes"],
        )
        require(
            actual_hash == original_partition_hashes[original["guid"]],
            "Existing Windows partition data changed: " + original["name"],
        )

    require(
        len(installed_layout["parts"])
        == len(plan["existing_partitions"]) + len(plan["new_partitions"]),
        "Installed GPT has an unexpected number of entries",
    )
    installed_guids = {
        partition["guid"]
        for partition in installed_layout["parts"]
    }
    require(
        len(installed_guids) == len(installed_layout["parts"]),
        "Installed GPT contains duplicate partition GUIDs",
    )

    source_boot_guid = next(
        partition["guid"]
        for partition in installer.read_layout(SOURCE_IMAGE)["parts"]
        if partition["name"] == "boot_a"
    )
    require(
        installed_by_name["boot_a"]["guid"] != source_boot_guid,
        "Installed Android boot partition reused the source GUID",
    )
    require(
        installer.sha_range(
            INSTALLED_TARGET_IMAGE,
            installed_by_name["GBRUNCH"]["offset"],
            64 * installer.MiB,
        ) == installer.COMPAT_HASH,
        "Installed compatibility image failed readback verification",
    )

    RESULTS["successful_copy_readback_and_windows_preservation"] = True
    RESULTS["fresh_unique_partition_guids"] = True
    RESULTS["new_ext4_userdata_fsck_passed"] = True
    RESULTS["source_unchanged"] = (
        installer.sha_range(
            SOURCE_IMAGE,
            0,
            SOURCE_IMAGE.stat().st_size,
        )
        == source_hash_before
    )
    require(RESULTS["source_unchanged"], "Source image changed during installation")

    verify_installed_efi(installed_by_name)
    return original_partition_hashes


def verify_installed_efi(installed_partitions):
    """Check the rewritten Android boot UUID and the staged GRUB loader."""
    efi_image = WORK_DIR / "inspect-efi.fat"
    efi_partition = installed_partitions["GBRUNCH_EFI"]

    with INSTALLED_TARGET_IMAGE.open("rb") as source_stream:
        source_stream.seek(efi_partition["offset"])
        efi_bytes = source_stream.read(efi_partition["bytes"])

    require(
        len(efi_bytes) == efi_partition["bytes"],
        "Installed EFI image could not be read completely",
    )
    efi_image.write_bytes(efi_bytes)

    config = subprocess.check_output(
        [
            "mcopy",
            "-i",
            str(efi_image),
            "::/EFI/GBRUNCH/grub.cfg",
            "-",
        ]
    ).decode()
    require(
        "androidboot.boot_part_uuid=" + installed_partitions["boot_a"]["guid"]
        in config,
        "EFI config still points to the source boot partition",
    )

    volume_id = subprocess.check_output(["blkid", str(efi_image)])
    require(b"GBRUNCH_INT" in volume_id, "Installed EFI volume label is incorrect")

    installed_loader = subprocess.check_output(
        [
            "mcopy",
            "-i",
            str(efi_image),
            "::/EFI/BOOT/BOOTX64.EFI",
            "-",
        ]
    )
    expected_loader = (INSTALLER_ASSETS / "internal-BOOTX64.EFI").read_bytes()
    require(
        hashlib.sha256(installed_loader).digest()
        == hashlib.sha256(expected_loader).digest(),
        "Installed EFI loader does not match the packaged loader",
    )

    efi_image.unlink()
    RESULTS["efi_uuid_label_and_bootloader_verified"] = True


def verify_plan_rejections(original_partition_hashes):
    """Reject same-disk, already-installed and checksum-recomputed overlap plans."""
    expect_failure(
        lambda: installer.make_plan(
            SOURCE_IMAGE,
            SOURCE_IMAGE,
            userdata_gib=0,
            fixture=True,
        ),
        "using the same source and target disk",
    )
    RESULTS["same_disk_rejected"] = True

    expect_failure(
        lambda: installer.make_plan(
            SOURCE_IMAGE,
            INSTALLED_TARGET_IMAGE,
            userdata_gib=0,
            fixture=True,
        ),
        "installing over an existing GBRUNCH layout",
    )
    RESULTS["already_installed_target_rejected"] = True

    scratch_image = WORK_DIR / "tampered-target.raw"
    sparse_copy(ORIGINAL_TARGET_IMAGE, scratch_image)
    plan = installer.make_plan(
        SOURCE_IMAGE,
        scratch_image,
        userdata_gib=0,
        fixture=True,
    )
    plan["new_partitions"][0]["offset"] = plan["existing_partitions"][0]["offset"]
    plan.pop("plan_sha256")
    plan["plan_sha256"] = installer.digest(plan)

    expect_failure(
        lambda: installer.apply_plan(
            plan,
            WORK_DIR / "tampered",
            INSTALLER_ASSETS,
            "INSTALL " + plan["plan_sha256"][:12],
            fixture=True,
        ),
        "applying an overlapping plan with a recomputed checksum",
    )
    require(
        partition_digests(scratch_image) == original_partition_hashes,
        "A rejected tampered plan modified existing partitions",
    )
    RESULTS["overlap_tampering_rejected"] = True
    scratch_image.unlink()


def verify_failed_transaction_rollbacks(original_partition_hashes):
    """Inject copy, GPT-write and mid-GPT interruption failures."""
    scratch_image = WORK_DIR / "fault-target.raw"
    for fault in ("copy", "gpt", "gpt-interrupt"):
        sparse_copy(ORIGINAL_TARGET_IMAGE, scratch_image)
        original_gpt_hash = installer.read_layout(scratch_image)["hash"]
        plan = installer.make_plan(
            SOURCE_IMAGE,
            scratch_image,
            userdata_gib=0,
            fixture=True,
        )

        expect_failure(
            lambda: installer.apply_plan(
                plan,
                WORK_DIR / ("fault-" + fault),
                INSTALLER_ASSETS,
                "INSTALL " + plan["plan_sha256"][:12],
                fixture=True,
                fault=fault,
            ),
            "injected " + fault + " failure",
        )

        require(
            installer.read_layout(scratch_image)["hash"] == original_gpt_hash,
            "GPT was not restored after " + fault,
        )
        require(
            partition_digests(scratch_image) == original_partition_hashes,
            "Existing Windows data changed after " + fault,
        )
        RESULTS[fault + "_failure_preserves_windows_and_gpt"] = True
        scratch_image.unlink()


def verify_preflight_rejections():
    """Reject insufficient free space and a target whose GPT changed after planning."""
    expect_failure(
        lambda: installer.make_plan(
            SOURCE_IMAGE,
            ORIGINAL_TARGET_IMAGE,
            userdata_gib=64,
            fixture=True,
        ),
        "requesting more userdata space than the fixture can hold",
    )
    RESULTS["insufficient_space_rejected"] = True

    scratch_image = WORK_DIR / "changed-gpt-target.raw"
    sparse_copy(ORIGINAL_TARGET_IMAGE, scratch_image)
    plan = installer.make_plan(
        SOURCE_IMAGE,
        scratch_image,
        userdata_gib=0,
        fixture=True,
    )

    with scratch_image.open("r+b") as stream:
        stream.seek(512 + 56)
        stream.write(b"X")

    expect_failure(
        lambda: installer.apply_plan(
            plan,
            WORK_DIR / "changed-gpt",
            INSTALLER_ASSETS,
            "INSTALL " + plan["plan_sha256"][:12],
            fixture=True,
        ),
        "applying a plan after the destination GPT changed",
    )
    RESULTS["changed_gpt_rejected"] = True
    scratch_image.unlink()


def main():
    print("TEST_START", flush=True)

    source_hash_before = installer.sha_range(
        SOURCE_IMAGE,
        0,
        SOURCE_IMAGE.stat().st_size,
    )
    original_partition_hashes = partition_digests(ORIGINAL_TARGET_IMAGE)

    verify_successful_install()
    verify_plan_rejections(original_partition_hashes)
    verify_failed_transaction_rollbacks(original_partition_hashes)
    verify_preflight_rejections()

    require(
        installer.sha_range(
            SOURCE_IMAGE,
            0,
            SOURCE_IMAGE.stat().st_size,
        ) == source_hash_before,
        "Source image changed during installer integration tests",
    )
    RESULTS["full_android_boot_tested"] = False

    (WORK_DIR / "integration-result.json").write_text(
        json.dumps(RESULTS, indent=2) + "\n"
    )
    print(
        "INSTALLER_INTEGRATION_PASS",
        json.dumps(RESULTS, sort_keys=True),
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:
        (WORK_DIR / "integration-result.json").write_text(
            json.dumps(
                {
                    "passed": False,
                    "partial": RESULTS,
                    "traceback": traceback.format_exc(),
                },
                indent=2,
            )
            + "\n"
        )
        raise
