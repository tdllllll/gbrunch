#!/usr/bin/env python3
"""Build local open-source V7 runtime assets without bundling Google-derived binaries."""

import gzip
import hashlib
import json
import pathlib
import shutil
import stat

from prepare_native_android_gpu import entry


ROOT = pathlib.Path(__file__).resolve().parents[1]
OUTPUT_ROOT = pathlib.Path("/tmp/gbrunch-standalone-assets")


def reset_output_directory(output_root):
    """Create a clean output tree and reject symlink/non-directory destinations."""
    output = pathlib.Path(output_root)
    if output.is_symlink():
        raise ValueError("Standalone asset output must not be a symlink")
    if output.exists():
        if not output.is_dir():
            raise ValueError("Standalone asset output must be a directory")
        shutil.rmtree(output)
    output.mkdir(parents=True)
    return output


def copy_native_assets(source_root, output_root):
    """Copy the already validated open-source native asset tree."""
    source = pathlib.Path(source_root)
    output = pathlib.Path(output_root)
    if not source.is_dir():
        raise FileNotFoundError("Native asset staging directory is missing")

    for item in sorted(source.rglob("*")):
        if item.is_symlink():
            raise ValueError("Native asset staging contains a symlink: " + str(item))
        if not item.is_file():
            continue

        destination = output / item.relative_to(source)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(item, destination)


def copy_compatibility_image(source, output_root):
    """Stage the locally built V7 compatibility filesystem."""
    source_path = pathlib.Path(source)
    if not source_path.is_file() or source_path.is_symlink():
        raise FileNotFoundError("V7 compatibility image is missing or not a regular file")
    destination = pathlib.Path(output_root) / "compat.ext4"
    shutil.copyfile(source_path, destination)
    return destination


def build_tool_initrd(root, output_root):
    """Append the local vendor builder and its metadata to the reusable V7 initrd."""
    repository = pathlib.Path(root)
    output = pathlib.Path(output_root)

    required_inputs = (
        repository / "tools/native_vendor_in_vm.py",
        repository / "tools/graphics_client_domains.json",
        repository / "build/local-tool-vm/modules.json",
        repository / "build/gbrunch-compat-v7-kit/initrd.gz",
    )
    for path in required_inputs:
        if not path.is_file():
            raise FileNotFoundError("Standalone initrd input is missing: " + str(path))

    init_script = """#!/bin/sh
export PATH=/bin:/usr/bin PYTHONHOME=/usr PYTHONDONTWRITEBYTECODE=1
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /run
while read module; do insmod /modules/$module 2>/dev/null || true; done < /etc/module-order
mdev -s
if mount -t vfat /dev/vda /work; then
 if [ "$(cat /work/GBRUNCH-BUILD-MARKER.txt)" = 'GBRUNCH local build-tool work disk' ]; then
  python3 /payload/native_vendor_in_vm.py > /work/build-log.txt 2>&1
  result=$?; echo $result > /work/status.txt; cat /work/build-log.txt; sync
 fi
 umount /work
fi
poweroff -f
"""
    extra = entry(
        "init",
        init_script.encode(),
        stat.S_IFREG | 0o755,
        1500001,
    )

    runtime_sources = (
        "native_vendor_in_vm.py",
        "graphics_client_domains.json",
    )
    for index, filename in enumerate(runtime_sources):
        payload = (repository / "tools" / filename).read_bytes()
        extra += entry(
            "payload/" + filename,
            payload,
            stat.S_IFREG | 0o644,
            1500010 + index,
        )

    module_metadata = (
        repository / "build/local-tool-vm/modules.json"
    ).read_bytes()
    extra += entry(
        "payload/modules.json",
        module_metadata,
        stat.S_IFREG | 0o644,
        1500050,
    )
    extra += entry(
        "TRAILER!!!",
        b"",
        0,
        1500099,
    )

    base_initrd = gzip.decompress(
        (repository / "build/gbrunch-compat-v7-kit/initrd.gz").read_bytes()
    )
    output_path = output / "tool-initrd.gz"
    output_path.write_bytes(
        gzip.compress(
            base_initrd + extra,
            compresslevel=6,
            mtime=0,
        )
    )
    return output_path


def copy_rebuild_sources(root, output_root):
    """Copy the small source set needed to reproduce the standalone runtime."""
    repository = pathlib.Path(root)
    output = pathlib.Path(output_root)
    rebuild_root = output / "rebuild-source"
    rebuild_root.mkdir(parents=True, exist_ok=True)

    filenames = (
        "native_vendor_in_vm.py",
        "graphics_client_domains.json",
        "build_standalone_assets.py",
        "googlebook_boot_menu.py",
    )
    for filename in filenames:
        source = repository / "tools" / filename
        if not source.is_file():
            raise FileNotFoundError("Rebuild source is missing: " + str(source))
        shutil.copyfile(source, rebuild_root / filename)


def write_runtime_provenance(root, output_root):
    """Record the base initrd, overlay sources and module metadata hashes."""
    repository = pathlib.Path(root)
    output = pathlib.Path(output_root)
    base_initrd = repository / "build/gbrunch-compat-v7-kit/initrd.gz"
    module_metadata = repository / "build/local-tool-vm/modules.json"
    overlay_names = (
        "native_vendor_in_vm.py",
        "graphics_client_domains.json",
    )

    provenance = {
        "base_v7_initrd_sha256": hashlib.sha256(
            base_initrd.read_bytes()
        ).hexdigest(),
        "overlays": {
            filename: hashlib.sha256(
                (repository / "tools" / filename).read_bytes()
            ).hexdigest()
            for filename in overlay_names
        },
        "module_metadata_sha256": hashlib.sha256(
            module_metadata.read_bytes()
        ).hexdigest(),
        "scope": (
            "GNU/AOSP tools only; module metadata refers to bytes extracted "
            "locally from the official recovery"
        ),
    }
    destination = output / "standalone-runtime-provenance.json"
    destination.write_text(json.dumps(provenance, indent=2) + "\n")
    return provenance


def update_native_asset_manifest(output_root):
    """Apply standalone runtime policy and hash every staged file deterministically."""
    output = pathlib.Path(output_root)
    manifest_path = output / "native-assets.json"
    if not manifest_path.is_file():
        raise FileNotFoundError("Native asset manifest is missing")

    manifest = json.loads(manifest_path.read_text())
    manifest["cmdline"] = manifest["cmdline"].replace(
        "drm.debug=0x1e",
        "drm.debug=0",
    )
    manifest["scope"] = (
        "Open-source standalone V7 local builder; official recovery supplied locally"
    )
    manifest["files"] = {
        str(path.relative_to(output)): hashlib.sha256(
            path.read_bytes()
        ).hexdigest()
        for path in sorted(output.rglob("*"))
        if path.is_file() and path != manifest_path
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def build_standalone_assets(root=ROOT, output_root=OUTPUT_ROOT):
    """Stage validated native assets and produce the standalone initrd/provenance."""
    repository = pathlib.Path(root)
    output = reset_output_directory(output_root)

    copy_native_assets(
        repository / "build/native-assets",
        output,
    )
    copy_compatibility_image(
        repository / "build/compat-wifi-v7/compat.ext4",
        output,
    )
    build_tool_initrd(repository, output)
    shutil.copyfile(
        repository / "tools/googlebook_boot_menu.py",
        output / "googlebook_boot_menu.py",
    )
    copy_rebuild_sources(repository, output)
    write_runtime_provenance(repository, output)
    update_native_asset_manifest(output)
    return output


def main():
    """Build and report the standalone asset directory."""
    output = build_standalone_assets()
    print(output)


if __name__ == "__main__":
    main()
