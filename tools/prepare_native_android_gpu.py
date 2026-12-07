#!/usr/bin/env python3
"""Local-only Android first-stage Xe integration. Never writes a recovery/device.

Original boot fragments stay unchanged; the added CPIO carries original GPL Xe
modules, pinned driver firmware and independently generated fstab/module lists.
The resulting ramdisk includes Google components and must not be distributed.
"""
import gzip
import hashlib
import json
import pathlib
import stat

ROOT = pathlib.Path(__file__).resolve().parents[1]
STAGE_ROOT = ROOT / "build/xe-probe"
OUTPUT_ROOT = ROOT / "build/native-android-gpu"
REGULAR_FILE = stat.S_IFREG | 0o644
DIRECTORY = stat.S_IFDIR | 0o755


def require(condition, message):
    if not condition:
        raise ValueError(message)


def entry(name, data, mode, inode):
    """Encode one newc CPIO record, including required four-byte padding."""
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


def read_verified_file(path, expected_sha256, description):
    data = pathlib.Path(path).read_bytes()
    actual_sha256 = hashlib.sha256(data).hexdigest()
    require(
        actual_sha256 == expected_sha256,
        description + " hash mismatch",
    )
    return data


def _metadata_value(metadata, key):
    return next(
        (
            value[len(key) + 1:]
            for value in metadata
            if value.startswith(key + "=")
        ),
        "",
    )


def collect_module_entries(modules, metadata_records, stage):
    """Read/hash modules and derive dependency and alias metadata."""
    metadata_by_source = {
        record["file"]: record["modinfo"]
        for record in metadata_records
    }
    filenames_by_name = {
        module["name"]: module["file"]
        for module in modules
    }

    entries = {}
    dependency_lines = []
    alias_lines = []

    for module in modules:
        module_path = stage / "modules" / module["file"]
        module_data = read_verified_file(
            module_path,
            module["sha256"],
            "Kernel module " + module["file"],
        )
        entries["lib/modules/" + module["file"]] = (
            REGULAR_FILE,
            module_data,
        )

        module_metadata = metadata_by_source[module["source"]]
        dependency_names = _metadata_value(
            module_metadata,
            "depends",
        ).split(",")
        dependencies = [
            "/lib/modules/"
            + filenames_by_name[name.replace("-", "_")]
            for name in dependency_names
            if name
        ]
        dependency_line = "/lib/modules/" + module["file"] + ":"
        if dependencies:
            dependency_line += " " + " ".join(dependencies)
        dependency_lines.append(dependency_line)

        alias_lines.extend(
            "alias " + alias[6:] + " " + module["name"]
            for alias in module_metadata
            if alias.startswith("alias=")
        )

    return entries, dependency_lines, alias_lines


def collect_firmware_entries(firmware_manifest, stage):
    """Read and verify each firmware blob before adding it to the overlay."""
    entries = {}
    for firmware in firmware_manifest:
        firmware_path = stage / "firmware" / firmware["name"]
        data = read_verified_file(
            firmware_path,
            firmware["sha256"],
            "Firmware " + firmware["name"],
        )
        entries["lib/firmware/" + firmware["name"]] = (
            REGULAR_FILE,
            data,
        )
    return entries


def build_module_metadata_entries(
    modules,
    dependency_lines,
    alias_lines,
    fstab,
):
    """Generate the first-stage loader lists, depmod metadata, and fstab copy."""
    module_list = "\n".join(
        module["file"]
        for module in modules
    ) + "\n"
    metadata_files = {
        "modules.load": module_list,
        "modules.load.recovery": module_list,
        "modules.dep": "\n".join(dependency_lines),
        "modules.alias": "\n".join(alias_lines),
        "modules.softdep": "",
        "modules.options": "",
    }

    entries = {
        "lib/modules/" + name: (
            REGULAR_FILE,
            (contents + "\n").encode(),
        )
        for name, contents in metadata_files.items()
    }
    entries["first_stage_ramdisk/fstab.android-desktop"] = (
        REGULAR_FILE,
        fstab,
    )
    return entries


def assemble_overlay(files):
    """Build a deterministic CPIO overlay from path-sorted file records."""
    records = [
        entry(name, data, mode, 970000 + index)
        for index, (name, (mode, data)) in enumerate(sorted(files.items()))
    ]
    records.append(entry("TRAILER!!!", b"", 0, 979999))
    return b"".join(records)


def original_ramdisk_fragments(root=ROOT):
    return [
        root / "extracted/ruby" / relative_path
        for relative_path in (
            "vendor_boot_a/fragment-0-platform.cpio",
            "vendor_boot_a/fragment-2-dlkm.cpio",
            "init_boot_a/ramdisk.cpio",
        )
    ]


def write_initrd(output_dir, fragments, overlay):
    """Append the overlay after the unchanged Google first-stage fragments."""
    fragment_data = [path.read_bytes() for path in fragments]
    initrd_path = output_dir / "initrd.gz"
    initrd_path.write_bytes(
        gzip.compress(
            b"".join(fragment_data) + overlay,
            mtime=0,
        )
    )
    return initrd_path


def write_manifest(output_dir, fragments, modules, firmware, initrd_path):
    result = {
        "scope": (
            "local-only first-stage integration, not HP-ready Android image"
        ),
        "original_fragments": {
            str(path.relative_to(ROOT)): hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
            for path in fragments
        },
        "added_modules": [
            module["file"]
            for module in modules
        ],
        "added_firmware": firmware,
        "initrd_sha256": hashlib.sha256(
            initrd_path.read_bytes()
        ).hexdigest(),
        "system_partitions": "unchanged",
        "vendor": "independent GBVENDOR experiment",
        "physical_android": "not tested",
        "distribution": (
            "scripts only; never package resulting Google ramdisk"
        ),
    }
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return result


def build():
    """Build the local Xe first-stage overlay and its combined ramdisk."""
    OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)

    manifest = json.loads(
        (STAGE_ROOT / "manifest.json").read_text()
    )
    inventory = json.loads(
        (ROOT / "evidence/module-inventory.json").read_text()
    )
    modules = manifest["modules"]
    firmware = manifest["firmware"]

    module_entries, dependency_lines, alias_lines = collect_module_entries(
        modules,
        inventory,
        STAGE_ROOT,
    )
    firmware_entries = collect_firmware_entries(
        firmware,
        STAGE_ROOT,
    )
    fstab = (
        ROOT / "build/vendor-view/fstab.android-desktop"
    ).read_bytes()
    metadata_entries = build_module_metadata_entries(
        modules,
        dependency_lines,
        alias_lines,
        fstab,
    )

    overlay_files = {}
    overlay_files.update(module_entries)
    overlay_files.update(firmware_entries)
    overlay_files.update(metadata_entries)
    overlay_files["gbrunchlogs"] = (DIRECTORY, b"")
    for directory in (
        "lib",
        "lib/modules",
        "lib/firmware",
        "lib/firmware/i915",
    ):
        overlay_files[directory] = (DIRECTORY, b"")

    overlay = assemble_overlay(overlay_files)
    overlay_path = OUTPUT_ROOT / "xe-first-stage-overlay.cpio"
    overlay_path.write_bytes(overlay)

    fragments = original_ramdisk_fragments()
    initrd_path = write_initrd(
        OUTPUT_ROOT,
        fragments,
        overlay,
    )
    return write_manifest(
        OUTPUT_ROOT,
        fragments,
        modules,
        firmware,
        initrd_path,
    )


if __name__ == "__main__":
    build()
