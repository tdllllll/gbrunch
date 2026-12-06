#!/usr/bin/env python3
"""Restore pinned GBRUNCH build assets into private, unprivileged directories.

Every action verifies the original evidence lock before extracting or staging
files. Nothing is installed into the host OS and no maintainer scripts are run.
"""
import argparse
import hashlib
import json
import lzma
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEBIAN = "https://deb.debian.org/debian/"
TOOLBOX_ASSET_URL = (
    "https://raw.githubusercontent.com/danbyumagic/gbrunch/main/"
    "dist/gbrunch-compatibility-assets-v7.tar.gz"
)
TOOLBOX_ASSET_SHA256 = "ba6eac2e2c1482bb3b0e4f4c1aee658b1dc488cce54e5ccbb2726e01fa3376c3"

HP_BATCH_PACKAGES = (
    "kexec-tools", "libc6", "libxenmisc4.20", "libxenstore4",
    "libxentoolcore1", "libxentoollog1", "libxencall1",
    "libxenforeignmemory1", "libxendevicemodel1", "libxenevtchn1",
    "libxengnttab1", "libxenhypfs1", "iw", "libnl-3-200",
    "libnl-genl-3-200", "alsa-utils", "libasound2t64", "libasound2-data",
    "firmware-intel-graphics", "firmware-intel-misc",
    "firmware-intel-sound", "firmware-iwlwifi", "firmware-sof-signed",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256_file(path, chunk_size=8 << 20):
    hasher = hashlib.sha256()
    with pathlib.Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(chunk_size), b""):
            hasher.update(block)
    return hasher.hexdigest()


def load_json(path):
    return json.loads(pathlib.Path(path).read_text())


def download_verified(url, destination, expected_sha256, expected_size=None):
    destination = pathlib.Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)

    if destination.exists():
        require(
            sha256_file(destination) == expected_sha256,
            f"Existing asset hash mismatch: {destination}",
        )
        if expected_size is not None:
            require(destination.stat().st_size == int(expected_size),
                    f"Existing asset size mismatch: {destination}")
        return destination

    partial = destination.with_name(destination.name + ".part")
    try:
        with urllib.request.urlopen(url, timeout=90) as response, partial.open("wb") as output:
            while block := response.read(8 << 20):
                output.write(block)
        require(
            sha256_file(partial) == expected_sha256,
            f"Downloaded asset SHA256 mismatch: {destination.name}",
        )
        if expected_size is not None:
            require(partial.stat().st_size == int(expected_size),
                    f"Downloaded asset size mismatch: {destination.name}")
        os.replace(partial, destination)
        return destination
    finally:
        partial.unlink(missing_ok=True)


def restore_debian_packages(items, destination, deb_directory):
    """Download and extract a deduplicated set of pinned Debian package records."""
    package_map = {item["Package"]: item for item in items}
    deb_directory = pathlib.Path(deb_directory)
    destination = pathlib.Path(destination)
    deb_directory.mkdir(parents=True, exist_ok=True)
    destination.mkdir(parents=True, exist_ok=True)

    for package, item in sorted(package_map.items()):
        filename = pathlib.Path(item["Filename"]).name
        archive = deb_directory / filename
        download_verified(
            DEBIAN + item["Filename"],
            archive,
            item["SHA256"],
            item.get("Size"),
        )
        subprocess.run(
            ["dpkg-deb", "-x", str(archive), str(destination)],
            check=True,
        )
    print(f"{destination}: restored {len(package_map)} pinned packages")


def bootstrap_toolchains():
    groups = {
        ROOT / "tools/local": [
            "tools/debs/selected.json",
            "evidence/boot-tools.json",
            "evidence/grub-library-tools.json",
            "evidence/grub-efi-libraries.json",
        ],
        ROOT / "tools/qemu": ["evidence/qemu-tools.json"],
    }
    for destination, manifests in groups.items():
        records = []
        for manifest in manifests:
            records.extend(load_json(ROOT / manifest))
        restore_debian_packages(records, destination, ROOT / "tools/debs")


def bootstrap_qemu_build():
    records = load_json(ROOT / "evidence/qemu-build-tools.json")
    restore_debian_packages(records, ROOT / "tools/local", ROOT / "tools/debs")
    python_target = ROOT / "tools/python"
    subprocess.run(
        [
            sys.executable, "-m", "pip", "install",
            "--target", str(python_target),
            "meson==1.12.1", "ninja==1.13.2",
        ],
        check=True,
    )


def bootstrap_hp_kernel():
    item = load_json(ROOT / "evidence/hp-diagnostic-kernel-package.json")
    archive = ROOT / "tools/debs" / pathlib.Path(item["Filename"]).name
    download_verified(
        DEBIAN + item["Filename"],
        archive,
        item["SHA256"],
        item["Size"],
    )
    destination = ROOT / "tools/hp-kernel"
    destination.mkdir(parents=True, exist_ok=True)
    subprocess.run(["dpkg-deb", "-x", str(archive), str(destination)], check=True)
    print("Pinned diagnostic kernel extracted; host kernel was not changed.")


def parse_debian_package_index(path):
    package_map = {}
    raw = lzma.decompress(pathlib.Path(path).read_bytes()).decode()
    for block in raw.split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if line and not line.startswith(" ") and ": " in line:
                key, value = line.split(": ", 1)
                fields[key] = value
        if "Package" in fields:
            package_map[fields["Package"]] = fields
    return package_map


def bootstrap_hp_batch():
    debs = ROOT / "tools/debs"
    manifest = ROOT / "evidence/hp-batch-packages.json"
    if manifest.exists():
        packages = load_json(manifest)
    else:
        pool = {}
        for index in ("Packages.xz", "Packages-firmware.xz"):
            pool.update(parse_debian_package_index(debs / index))
        missing = [name for name in HP_BATCH_PACKAGES if name not in pool]
        require(not missing, "Missing packages from pinned Debian indexes: " + ", ".join(missing))
        packages = [pool[name] for name in HP_BATCH_PACKAGES]
        manifest.write_text(json.dumps(packages, indent=2) + "\n")

    restore_debian_packages(packages, ROOT / "tools/hp-batch", debs)

    headers = ROOT / "tools/hp-uapi"
    for item in load_json(ROOT / "evidence/hp-uapi-headers.json"):
        destination = headers / item["file"]
        download_verified(item["url"], destination, item["sha256"])
    print("Pinned Linux UAPI headers staged.")


def dependency_closure(modules, roots):
    selected = {}
    order = []

    def visit(name):
        name = name.replace("-", "_")
        if name in selected:
            return
        require(name in modules, "Missing original kernel module dependency: " + name)
        module = modules[name]
        selected[name] = module
        depends = next(
            (entry[8:] for entry in module["modinfo"] if entry.startswith("depends=")),
            "",
        )
        for dependency in filter(None, depends.split(",")):
            visit(dependency)
        order.append(name)

    for root in roots:
        visit(root)
    return selected, order


def bootstrap_original_xe():
    output = ROOT / "build/xe-probe"
    output.mkdir(parents=True, exist_ok=True)
    rows = load_json(ROOT / "evidence/module-inventory.json")
    modules = {}
    for module in rows:
        source = module["file"]
        if source.startswith(("system_dlkm_a-files/", "vendor_dlkm_a-files/")):
            name = pathlib.Path(source).stem.replace("-", "_")
            modules[name] = module

    selected, order = dependency_closure(modules, ("xe",))
    core_symbols = load_json(ROOT / "evidence/kernel-symbol-crcs.json")
    staged_modules = output / "modules"
    staged_modules.mkdir(exist_ok=True)
    manifest = []

    for name in order:
        module = selected[name]
        source = ROOT / "extracted/ruby" / module["file"]
        destination = staged_modules / source.name
        require(source.is_file(), f"Original kernel module is missing: {source}")
        compressed = source.read_bytes()
        module_bytes = lzma.decompress(compressed) if compressed.startswith(b"\\xfd7zXZ\\x00") else compressed
        require(
            len(module_bytes) >= 20
            and module_bytes[:4] == b"\\x7fELF"
            and module_bytes[4] == 2
            and struct.unpack_from("<H", module_bytes, 18)[0] == 62,
            f"Module is not an x86-64 ELF object: {name}",
        )
        require(
            hashlib.sha256(module_bytes).hexdigest() == module["sha256"],
            f"Original kernel module SHA256 mismatch: {name}",
        )
        for symbol, crc in module["symbol_crcs"].items():
            if symbol in core_symbols:
                require(
                    int(crc, 16) == int(core_symbols[symbol], 16),
                    f"Kernel symbol CRC mismatch: {name}:{symbol}",
                )
        shutil.copyfile(source, destination)
        manifest.append(
            {
                "name": name,
                "file": destination.name,
                "source": module["file"],
                "sha256": sha256_file(destination),
                "uncompressed_sha256": hashlib.sha256(module_bytes).hexdigest(),
                "elf_machine": "x86_64",
                "signed": module["signed"],
                "vermagic": next(
                    item for item in module["modinfo"] if item.startswith("vermagic=")
                ),
                "core_import_crc_check": "pass",
            }
        )

    (output / "module-load-order").write_text(
        "\n".join(item["file"] for item in manifest) + "\n"
    )

    package = load_json(ROOT / "evidence/xe-firmware-package.json")
    archive = ROOT / "tools/debs" / pathlib.Path(package["Filename"]).name
    download_verified(
        DEBIAN + package["Filename"],
        archive,
        package["SHA256"],
        package["Size"],
    )
    private_sysroot = ROOT / "tools/xe-firmware"
    subprocess.run(
        ["dpkg-deb", "-x", str(archive), str(private_sysroot)],
        check=True,
    )

    firmware_root = private_sysroot / "usr/lib/firmware"
    output_firmware = output / "firmware/i915"
    output_firmware.mkdir(parents=True, exist_ok=True)
    firmware_records = []
    for name in ("mtl_guc_70.bin", "mtl_huc_gsc.bin", "mtl_gsc_1.bin", "mtl_dmc.bin"):
        source = firmware_root / "i915" / name
        if not source.exists():
            source = firmware_root / "i915" / (name + ".xz")
        require(source.is_file(), "Missing pinned Intel firmware: " + name)
        data = source.read_bytes()
        if data.startswith(bytes.fromhex("fd377a585a00")):
            data = lzma.decompress(data)
        destination = output_firmware / name
        destination.write_bytes(data)
        firmware_records.append(
            {
                "name": "i915/" + name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
                "package": package["Version"],
            }
        )

    result = {
        "scope": "original-kernel Xe staging; physical Xe and Android graphics not established",
        "target_gpu": "8086:7d45",
        "modules": manifest,
        "firmware": firmware_records,
        "signature_force": "No force-loading or signature bypass",
        "original_recovery": "unchanged",
    }
    (output / "manifest.json").write_text(json.dumps(result, indent=2) + "\n")
    print(
        json.dumps(
            {
                "modules": len(manifest),
                "firmware_files": len(firmware_records),
                "bytes": sum(
                    (staged_modules / item["file"]).stat().st_size for item in manifest
                ) + sum(item["bytes"] for item in firmware_records),
            },
            indent=2,
        )
    )


def bootstrap_toolbox_assets():
    if (ROOT / "assets").exists():
        raise SystemExit("assets/ already exists; preserve it rather than overwrite.")

    with tempfile.TemporaryDirectory(prefix="gbrunch-assets-") as temporary:
        temporary = pathlib.Path(temporary)
        archive = download_verified(
            TOOLBOX_ASSET_URL,
            temporary / "assets.tar.gz",
            TOOLBOX_ASSET_SHA256,
        )
        unpacked = temporary / "unpacked"
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar.getmembers():
                require(member.isfile() or member.isdir(),
                        "Unexpected archive link or special file.")
            tar.extractall(unpacked, filter="data")

        package = unpacked / "gbrunch-compatibility-assets-v7"
        manifest = load_json(package / "asset-hashes.json")
        for name, expected in manifest.items():
            path = package / name
            require(
                path.resolve().is_relative_to(package.resolve()),
                "Invalid asset manifest path: " + name,
            )
            require(sha256_file(path) == expected, "Asset hash mismatch: " + name)

        shutil.copytree(package / "assets", ROOT / "assets")
        runtime = ROOT / "toolkit/runtime"
        runtime.mkdir(parents=True, exist_ok=True)
        for name in ("internal-BOOTX64.EFI", "trial-BOOTX64.EFI"):
            destination = runtime / name
            expected = manifest["runtime/" + name]
            if destination.exists():
                require(
                    sha256_file(destination) == expected,
                    "Existing loader differs; preserve it: " + str(destination),
                )
            else:
                shutil.copy2(package / "runtime" / name, destination)

    print("Pinned GNU/AOSP/firmware assets installed. Google recovery remains separate.")


ACTIONS = {
    "toolchains": bootstrap_toolchains,
    "qemu-build": bootstrap_qemu_build,
    "hp-kernel": bootstrap_hp_kernel,
    "hp-batch": bootstrap_hp_batch,
    "original-xe": bootstrap_original_xe,
    "toolbox-assets": bootstrap_toolbox_assets,
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=ACTIONS)
    args = parser.parse_args()
    ACTIONS[args.action]()


if __name__ == "__main__":
    main()
