#!/usr/bin/env python3
"""Package owned EFI/compatibility assets, excluding Google's OS, kernel and ramdisks."""

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUTPUT_ROOT = ROOT / "build/external-lab-assets"
ARCHIVE_PATH = ROOT / "build/gbrunch-external-lab-kit.tar.gz"
LOCAL_TOOLS = ROOT / "tools/local"

RECOVERY_URL = (
    "https://dl.google.com/device/recovery/ruby-user/"
    "16452207/recovery.zip"
)
RECOVERY_ZIP_SHA256 = (
    "3c4dc7f636f29a1207e71d001fd2864aa20ce8354faecd2ef1ae47582b977f6c"
)
DONOR_BUILD = "official Android CI aosp_cf_x86_64_only_phone-userdebug 16373615"

REDIRECT_CONFIG = """insmod part_gpt
insmod fat
search --no-floppy --fs-uuid --set=root 4742-4c42
configfile /EFI/GBRUNCH/grub.cfg
"""

README = """GBRUNCH external-image local assembly kit.
No Google OS/kernel/ramdisk is included.
Requires a separately downloaded pinned official Ruby recovery from Google.
macOS: brew install qemu mtools lz4; python3 assemble_external_lab.py --download --output Googlebook-lab.img
Output is a regular disk file, not a write to a physical SSD.
Android startup in this experimental image is gated to QEMU pending hardware/policy/firmware audit.
Use the separate hp-diagnostics image for the first physical HP USB boot.
Software security, graphics and stable Android framework startup remain unfinished.
"""


def build_environment(local_tools=LOCAL_TOOLS):
    """Expose the locally built support-library path to the packaged GNU tools."""
    environment = os.environ.copy()
    environment["LD_LIBRARY_PATH"] = str(
        pathlib.Path(local_tools) / "usr/lib/x86_64-linux-gnu"
    )
    return environment


def run(environment, *arguments):
    """Run one local packaging tool and stop on failure."""
    return subprocess.run(
        [str(argument) for argument in arguments],
        env=environment,
        check=True,
    )


def reset_output_directory(output_root):
    """Recreate the output tree so old files cannot leak into the manifest/archive."""
    output = pathlib.Path(output_root)
    if output.is_symlink():
        raise ValueError("External lab asset output must not be a symlink")
    if output.exists():
        if not output.is_dir():
            raise ValueError("External lab asset output must be a directory")
        shutil.rmtree(output)
    output.mkdir(parents=True)
    return output


def build_grub_loader(output, local_tools=LOCAL_TOOLS, environment=None):
    """Build the small owned EFI loader that redirects into the lab configuration."""
    output_root = pathlib.Path(output)
    tools_root = pathlib.Path(local_tools)
    env = environment or build_environment(tools_root)
    redirect_path = output_root / "redirect.cfg"
    redirect_path.write_text(REDIRECT_CONFIG)

    loader = output_root / "BOOTX64.EFI"
    run(
        env,
        tools_root / "usr/bin/grub-mkstandalone",
        "-O",
        "x86_64-efi",
        "-d",
        tools_root / "usr/lib/grub/x86_64-efi",
        "--fonts=",
        "--locales=",
        "-o",
        loader,
        f"boot/grub/grub.cfg={redirect_path}",
    )
    return loader


def build_efi_template(output, local_tools=LOCAL_TOOLS, environment=None):
    """Create a FAT32 ESP template and place the owned EFI loader in it."""
    output_root = pathlib.Path(output)
    tools_root = pathlib.Path(local_tools)
    env = environment or build_environment(tools_root)
    efi_image = output_root / "esp-template.fat"

    with efi_image.open("wb") as stream:
        stream.truncate(64 * 1024 * 1024)

    run(
        env,
        tools_root / "usr/sbin/mkfs.fat",
        "-F",
        "32",
        "-i",
        "47424c42",
        "-n",
        "GBRUNCH_LAB",
        efi_image,
    )
    run(
        env,
        tools_root / "usr/bin/mmd",
        "-i",
        efi_image,
        "::/EFI",
        "::/EFI/BOOT",
        "::/EFI/GBRUNCH",
    )
    run(
        env,
        tools_root / "usr/bin/mcopy",
        "-i",
        efi_image,
        output_root / "BOOTX64.EFI",
        "::/EFI/BOOT/BOOTX64.EFI",
    )
    return efi_image


def copy_owned_assets(root, output):
    """Copy only the local compatibility filesystem, config and source tooling."""
    repository = pathlib.Path(root)
    output_root = pathlib.Path(output)
    owned_files = (
        (
            repository / "build/compat-probe/compat.ext4",
            output_root / "compat.ext4",
        ),
        (
            repository / "build/compat-probe/files/fstab.android-desktop",
            output_root / "fstab.android-desktop",
        ),
        (
            repository / "tools/inspect_recovery.py",
            output_root / "inspect_recovery.py",
        ),
        (
            repository / "tools/assemble_external_lab.py",
            output_root / "assemble_external_lab.py",
        ),
    )

    for source, destination in owned_files:
        if not source.is_file() or source.is_symlink():
            raise FileNotFoundError(
                "Required owned external-lab asset is missing: " + str(source)
            )
        shutil.copyfile(source, destination)


def write_readme(output):
    """Document asset scope, local recovery requirements and hardware limitations."""
    readme_path = pathlib.Path(output) / "README.txt"
    readme_path.write_text(README)
    return readme_path


def build_asset_manifest(output):
    """Hash each staged owned asset and record the required local recovery provenance."""
    output_root = pathlib.Path(output)
    files = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(output_root.iterdir())
        if path.is_file() and path.name != "manifest.json"
    }
    return {
        "scope": (
            "owned EFI/compatibility assets only; official Google recovery "
            "must be fetched locally"
        ),
        "official_recovery_url": RECOVERY_URL,
        "official_recovery_zip_sha256": RECOVERY_ZIP_SHA256,
        "donor": DONOR_BUILD,
        "boot_gate": (
            "QEMU only; HP should first use the independent diagnostic media"
        ),
        "files": files,
    }


def write_asset_manifest(output):
    """Persist the manifest after every packaged asset has reached its final bytes."""
    manifest = build_asset_manifest(output)
    destination = pathlib.Path(output) / "manifest.json"
    destination.write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def create_archive(output, archive_path):
    """Create the distributable tar.gz containing the owned files and their manifest."""
    output_root = pathlib.Path(output)
    archive = pathlib.Path(archive_path)
    archive.parent.mkdir(parents=True, exist_ok=True)

    with tarfile.open(archive, "w:gz") as tar:
        for path in sorted(output_root.iterdir()):
            tar.add(
                path,
                arcname="gbrunch-external-lab-kit/" + path.name,
                recursive=True,
            )
    return archive


def build_external_lab_assets(
    root=ROOT,
    output_root=OUTPUT_ROOT,
    archive_path=ARCHIVE_PATH,
):
    """Build the EFI template, owned payload files, manifest and archive."""
    repository = pathlib.Path(root)
    local_tools = repository / "tools/local"
    output = reset_output_directory(output_root)
    environment = build_environment(local_tools)

    build_grub_loader(output, local_tools, environment)
    build_efi_template(output, local_tools, environment)
    copy_owned_assets(repository, output)
    write_readme(output)
    write_asset_manifest(output)
    archive = create_archive(output, archive_path)
    return archive


def main():
    """Build and report the external-lab asset archive."""
    archive = build_external_lab_assets()
    print(
        archive,
        archive.stat().st_size,
        hashlib.sha256(archive.read_bytes()).hexdigest(),
    )


if __name__ == "__main__":
    main()
