#!/usr/bin/env python3
"""Stage local assembler assets, excluding all Google recovery-derived bytes."""

import argparse
import hashlib
import json
import pathlib
import shutil

from googlebook_boot_menu import render as render_boot_menu


ROOT = pathlib.Path(__file__).resolve().parents[1]
OUTPUT_ROOT = ROOT / "build/native-assets"
SOURCE_FILES = (
    ("build/local-tool-vm/linux-kernel", "tool-linux-kernel"),
    ("build/local-tool-vm/initrd.gz", "tool-initrd.gz"),
    ("build/compat-probe/compat.ext4", "compat.ext4"),
    ("build/external-lab-assets/esp-template.fat", "esp-template.fat"),
    ("build/vendor-view/fstab.android-desktop", "fstab.android-desktop"),
)
TOOL_FILES = (
    "googlebook_boot_menu.py",
    "assemble_native_android.py",
    "assemble_external_lab.py",
    "inspect_recovery.py",
)


def require(condition, message):
    """Raise a stable input/build error instead of relying on assert statements."""
    if not condition:
        raise ValueError(message)


def reset_output_directory(output_root):
    """Recreate the staging tree so removed inputs cannot survive as stale outputs."""
    output = pathlib.Path(output_root)
    require(
        not output.is_symlink(),
        "Native asset output directory must not be a symlink",
    )
    if output.exists():
        require(
            output.is_dir(),
            "Native asset output path must be a directory",
        )
        shutil.rmtree(output)
    output.mkdir(parents=True)
    return output


def link_asset(source, destination):
    """Hard-link one owned build asset into the staging tree."""
    source_path = pathlib.Path(source)
    destination_path = pathlib.Path(destination)
    require(
        source_path.is_file() and not source_path.is_symlink(),
        "Native build input must be a regular file: " + str(source_path),
    )
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    destination_path.hardlink_to(source_path)
    return destination_path


def stage_base_assets(root, output):
    """Stage the local kernel/initrd, compatibility filesystem, ESP and fstab."""
    repository = pathlib.Path(root)
    destination = pathlib.Path(output)

    for relative_source, relative_destination in SOURCE_FILES:
        link_asset(
            repository / relative_source,
            destination / relative_destination,
        )

    for filename in TOOL_FILES:
        link_asset(
            repository / "tools" / filename,
            destination / filename,
        )


def collect_module_metadata(root):
    """Join the XE build manifest with the extracted modinfo dependency/alias inventory."""
    repository = pathlib.Path(root)
    xe_manifest = json.loads(
        (repository / "build/xe-probe/manifest.json").read_text()
    )
    inventory = json.loads(
        (repository / "evidence/module-inventory.json").read_text()
    )
    inventory_by_file = {
        record["file"]: record
        for record in inventory
    }

    modules = []
    for module in xe_manifest["modules"]:
        source_name = module["source"]
        record = inventory_by_file.get(source_name)
        require(
            record is not None,
            "Missing module inventory record: " + source_name,
        )
        modinfo = record.get("modinfo", [])
        dependency_line = next(
            (
                item[len("depends="):]
                for item in modinfo
                if item.startswith("depends=")
            ),
            "",
        )
        dependencies = [
            dependency
            for dependency in dependency_line.split(",")
            if dependency
        ]
        aliases = [
            item[len("alias="):]
            for item in modinfo
            if item.startswith("alias=")
        ]

        modules.append(
            {
                key: module[key]
                for key in ("name", "file", "sha256")
            }
            | {
                "depends": dependencies,
                "aliases": aliases,
            }
        )

    return modules, xe_manifest["firmware"]


def stage_firmware(root, output, firmware_manifest):
    """Hard-link firmware files from safe relative names under the XE firmware tree."""
    repository = pathlib.Path(root)
    destination = pathlib.Path(output)
    firmware_root = repository / "build/xe-probe/firmware"

    for firmware in firmware_manifest:
        filename = firmware["name"]
        require(
            isinstance(filename, str) and bool(filename),
            "Unsafe firmware path in XE manifest: " + repr(filename),
        )
        relative = pathlib.PurePosixPath(filename)
        require(
            "\\" not in filename
            and not relative.is_absolute()
            and relative.as_posix() == filename
            and all(part not in ("", ".", "..") for part in relative.parts),
            "Unsafe firmware path in XE manifest: " + repr(filename),
        )
        link_asset(
            firmware_root.joinpath(*relative.parts),
            destination / "firmware" / pathlib.Path(*relative.parts),
        )


def build_kernel_command_line(root, manifest):
    """Replace target-specific boot identity and vbmeta fields with build-time tokens."""
    repository = pathlib.Path(root)
    gpt = json.loads(
        (repository / "extracted/ruby/gpt.json").read_text()
    )
    partitions_by_name = {
        partition["name"]: partition
        for partition in gpt
    }
    require(
        "boot_a" in partitions_by_name,
        "Extracted GPT has no boot_a partition",
    )

    command_line = manifest["cmdline"]
    boot_guid = partitions_by_name["boot_a"]["guid"]
    source_argument = "androidboot.boot_part_uuid=" + boot_guid
    require(
        source_argument in command_line,
        "Native command line does not contain the extracted boot_a GUID",
    )
    command_line = command_line.replace(source_argument, "androidboot.boot_part_uuid=BOOT_GUID")

    placeholders = {
        "androidboot.vbmeta.size=": "androidboot.vbmeta.size=VBMETA_SIZE",
        "androidboot.vbmeta.digest=": "androidboot.vbmeta.digest=VBMETA_DIGEST",
    }
    words = command_line.split()
    replaced = set()
    normalized = []
    for word in words:
        matched = next(
            (
                (prefix, placeholder)
                for prefix, placeholder in placeholders.items()
                if word.startswith(prefix)
            ),
            None,
        )
        if matched is None:
            normalized.append(word)
        else:
            prefix, placeholder = matched
            require(
                prefix not in replaced,
                "Native command line contains duplicate " + prefix,
            )
            replaced.add(prefix)
            normalized.append(placeholder)

    require(
        replaced == set(placeholders),
        "Native command line lacks a vbmeta size or digest field",
    )
    return " ".join(normalized)


def build_grub_template(root, enable_tested_hp=False):
    """Normalize the existing GRUB menu or enable the tested HP menu after evidence checks."""
    repository = pathlib.Path(root)
    native_manifest = json.loads(
        (repository / "build/native-android-gpu/uefi-manifest.json").read_text()
    )
    template = (
        repository / "build/native-android-gpu/grub.cfg"
    ).read_text()
    require(
        native_manifest["cmdline"] in template,
        "Native GRUB config does not contain its recorded command line",
    )

    if enable_tested_hp:
        evidence_path = repository / "evidence/native-android-uefi-usb.json"
        require(
            evidence_path.is_file(),
            "HP boot evidence is incomplete; physical boot remains disabled",
        )
        evidence = json.loads(evidence_path.read_text())
        require(
            evidence.get("fat_logs_recovered") is True
            and evidence.get("xe_first_stage_loaded") is True
            and evidence.get("kernel_panic") is False,
            "HP boot evidence is incomplete; physical boot remains disabled",
        )
        return render_boot_menu("CMDLINE", template=True)

    return template.replace(native_manifest["cmdline"], "CMDLINE")


def build_asset_manifest(
    output,
    modules,
    firmware,
    normalized_command_line,
    physical_boot_enabled,
):
    """Create the manifest describing module, firmware and staged-file provenance."""
    destination = pathlib.Path(output)
    return {
        "scope": (
            "open-source build tools, owned configuration and licensed Intel firmware; "
            "no Google recovery bytes"
        ),
        "physical_boot_enabled": physical_boot_enabled,
        "cmdline": normalized_command_line,
        "modules": modules,
        "firmware": firmware,
        "google_kernel_sha256": (
            "7816c5d5b3500093e597b7362ecab103d5a32141b100d3eb7a8b33221fce7f41"
        ),
        "files": {
            str(path.relative_to(destination)): hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
            for path in sorted(destination.rglob("*"))
            if path.is_file()
        },
    }


def build_native_assets(root=ROOT, output_root=OUTPUT_ROOT, enable_tested_hp=False):
    """Stage local assets, normalize the boot template and write one integrity manifest."""
    repository = pathlib.Path(root)
    modules, firmware = collect_module_metadata(repository)
    uefi_manifest = json.loads(
        (repository / "build/native-android-gpu/uefi-manifest.json").read_text()
    )
    command_line = build_kernel_command_line(repository, uefi_manifest)
    grub_template = build_grub_template(repository, enable_tested_hp)

    output = reset_output_directory(output_root)
    stage_base_assets(repository, output)
    stage_firmware(repository, output, firmware)
    (output / "native-grub.cfg").write_text(grub_template)

    manifest = build_asset_manifest(
        output,
        modules,
        firmware,
        command_line,
        enable_tested_hp,
    )
    (output / "native-assets.json").write_text(
        json.dumps(manifest, indent=2) + "\n"
    )
    return output


def build_argument_parser():
    """Expose the single optional evidence-gated physical boot policy."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--enable-tested-hp",
        action="store_true",
        help="Enable the HP menu only when the matching UEFI USB evidence is present.",
    )
    return parser


def main(argv=None):
    """Parse the explicit boot-policy option and stage the local asset directory."""
    args = build_argument_parser().parse_args(argv)
    output = build_native_assets(enable_tested_hp=args.enable_tested_hp)
    print(output)


if __name__ == "__main__":
    main()
