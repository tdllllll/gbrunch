#!/usr/bin/env python3
"""Package the USB installer or standalone installer from their validated build outputs."""
import argparse
import gzip
import hashlib
import json
import pathlib
import shutil
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[1]

USB_SOURCE = [
    "googlebook_boot_menu.py", "dualboot_installer.py", "installer_plan.py", "installer_apply.py",
    "disk_layout.py", "toolbox_source.py", "prepare_recovery.py", "installer_console.py",
    "installer_init.sh", "build_installer_usb.py", "inspect_recovery.py",
    "prepare_native_android_gpu.py", "prepare_installer_fixtures.py",
    "test_installer_guest.py", "test_installer_vm.py", "test_installed_layout.py",
    "test_installer_uefi.py", "test_installer_usb_boot.py", "test_installer_block.py",
    "test_installer_block_guest.py", "package_installer.py", "build_local_tool_vm.py",
    "build_userdata_vm.py", "maintain_userdata_guest.py", "native_vendor_in_vm.py",
    "extend_vendor_policy.c",
]
STANDALONE_SOURCE = [
    "googlebook_boot_menu.py", "assemble_native_android.py", "assemble_external_lab.py",
    "prepare_recovery.py", "inspect_recovery.py", "dualboot_installer.py", "installer_plan.py",
    "installer_apply.py", "disk_layout.py", "toolbox_source.py", "installer_console.py",
    "installer_init.sh", "standalone_bootstrap.py", "prepare_standalone_guest.py",
    "build_installer_usb.py", "build_standalone_assets.py", "package_installer.py",
    "prepare_native_android_gpu.py", "test_standalone_usb.py",
    "test_standalone_install.py", "test_standalone_install_guest.py",
    "test_standalone_usb_boot.py",
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256_file(path):
    hasher = hashlib.sha256()
    with pathlib.Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(8 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def copy_file(source, destination):
    source = pathlib.Path(source)
    destination = pathlib.Path(destination)
    require(source.is_file(), f"Missing package input: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def copy_source_tree(names, destination):
    for name in names:
        copy_file(ROOT / "tools" / name, destination / name)
    copy_file(
        ROOT / "sources/gbos-vm/image/erofs_metadata.py",
        destination / "erofs_metadata.py",
    )


def write_asset_manifest(stage, exclude=("asset-hashes.json",)):
    hashes = {
        str(path.relative_to(stage)): sha256_file(path)
        for path in stage.rglob("*")
        if path.is_file() and path.name not in exclude
    }
    (stage / "asset-hashes.json").write_text(json.dumps(hashes, indent=2) + "\n")


def create_archive(stage, archive, compression=6):
    archive = pathlib.Path(archive)
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "w:gz", compresslevel=compression) as tar:
        tar.add(stage, arcname=stage.name)
    return {
        "archive": str(archive),
        "bytes": archive.stat().st_size,
        "sha256": sha256_file(archive),
    }


def package_usb():
    build = ROOT / "build/dualboot-installer"
    stage = ROOT / "build/gbrunch-installer-v1-kit"
    stage.mkdir(parents=True, exist_ok=True)

    for name in ("INSTALLER.md", "INSTALLER-LICENSE.txt"):
        copy_file(ROOT / name, stage / name)
    for name in ("runtime-manifest.json", "usb-manifest.json"):
        copy_file(build / name, stage / name)

    copy_source_tree(USB_SOURCE, stage / "source")

    licenses = stage / "licenses"
    licenses.mkdir(exist_ok=True)
    upstream_licenses = ROOT / "build/gbrunch-compat-v7-kit/licenses"
    for path in upstream_licenses.glob("*"):
        if path.is_file():
            copy_file(path, licenses / path.name)

    for base in (
        ROOT / "tools/local/usr/share/doc",
        ROOT / "tools/installer-deps/usr/share/doc",
        ROOT / "tools/hp-kernel/usr/share/doc",
    ):
        for path in base.glob("*/copyright"):
            copy_file(path, licenses / (path.parent.name + ".txt"))

    for name in ("libc6", "util-linux"):
        copy_file(
            pathlib.Path("/usr/share/doc") / name / "copyright",
            licenses / (name + "-installer-host.txt"),
        )

    for source, name in (
        (ROOT / "downloads/installer/manifest.json", "installer-dependencies.json"),
        (ROOT / "evidence/installer-host-packages.txt", "host-packages.txt"),
        (ROOT / "build/userdata-maintenance/runtime-manifest.json", "base-maintenance-runtime.json"),
        (ROOT / "build/local-tool-vm/manifest.json", "base-tool-runtime.json"),
        (ROOT / "evidence/hp-diagnostic-kernel-package.json", "kernel-package.json"),
        (ROOT / "build/gbrunch-compat-v7-kit/SOURCES-AND-LICENSES.txt", "SOURCES-AND-LICENSES.txt"),
    ):
        copy_file(source, stage / name)

    source_notices = stage / "SOURCES-AND-LICENSES.txt"
    with source_notices.open("a") as stream:
        stream.write(
            "\nInstaller additions: mtools, dosfstools, e2fsprogs, util-linux, "
            "efibootmgr and efivar. Debian packages and hashes are recorded in "
            "installer-dependencies.json. Component notices are included under "
            "licenses/. The installer image does not contain Cuttlefish, Intel "
            "firmware, or Google OS payloads.\n"
        )

    validation = stage / "validation"
    validation.mkdir(exist_ok=True)
    validation_files = (
        "installer-vm-test.json", "installer-integration-result.json",
        "installer-uefi-test.json", "installer-usb-boot-test.json",
        "installer-block-test.json", "installer-block.log", "installer-vm.log",
        "installer-uefi-registration.log", "installer-internal-uefi-boot.log",
        "installer-usb-log-listing.txt",
    )
    for name in validation_files:
        copy_file(ROOT / "evidence" / name, validation / name)

    for name in (
        "installer-vm-test.json", "installer-uefi-test.json",
        "installer-usb-boot-test.json", "installer-block-test.json",
    ):
        result = json.loads((validation / name).read_text())
        require(result.get("passed") is True, f"Installer validation did not pass: {name}")

    image = build / "gbrunch-installer-v1.img"
    compressed = stage / "gbrunch-installer-v1.img.gz"
    with image.open("rb") as source, compressed.open("wb") as raw:
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6
        ) as output:
            shutil.copyfileobj(source, output)

    image_hash = json.loads((build / "usb-manifest.json").read_text())["sha256"]
    (stage / "IMAGE-SHA256.txt").write_text(
        image_hash + "  gbrunch-installer-v1.img\n"
    )
    (stage / "START-HERE-MAC.txt").write_text(
        "Read INSTALLER.md before using this experimental installer.\n"
        "Use a spare USB, NOT your working Googlebook SSD.\n"
        "On Windows, shrink C: by about 60000 MB using Disk Management. Leave "
        "the space unallocated. Keep a current Windows backup.\n\n"
        "On Mac:\n"
        "  gunzip -k gbrunch-installer-v1.img.gz\n"
        "  shasum -a 256 -c IMAGE-SHA256.txt\n"
        "  diskutil list external physical\n"
        "Choose the spare USB disk number after checking identity/capacity:\n"
        "  diskutil unmountDisk /dev/diskN\n"
        "  sudo dd if=./gbrunch-installer-v1.img of=/dev/rdiskN bs=4m\n"
        "  sync\n"
        "  diskutil eject /dev/diskN\n"
        "This erases the selected USB. Keep the working Googlebook SSD unchanged.\n"
        "On HP, use F9 to boot the installer USB. Select the internal NVMe only "
        "after inspecting its identity. Review the partition plan and type its "
        "exact INSTALL token. If anything fails, preserve the USB logs and stop.\n"
        "After success, disconnect both external drives and use F9 to select "
        "GBRUNCH. Windows retains boot priority. Internal Android starts with "
        "fresh data; the external SSD remains the fallback.\n"
        "The internal Android boot is not yet proven on the HP. QEMU fixtures do "
        "not prove physical hardware support.\n"
    )

    write_asset_manifest(stage)
    archive = create_archive(stage, ROOT / "build/gbrunch-installer-v1-kit.tar.gz")
    release = {
        **archive,
        "image_sha256": image_hash,
        "google_bytes_included": False,
    }
    (ROOT / "evidence/installer-release.json").write_text(
        json.dumps(release, indent=2) + "\n"
    )
    return release


def package_standalone():
    runtime = pathlib.Path("/tmp/gbrunch-standalone-runtime")
    stage = pathlib.Path("/tmp/gbrunch-standalone-installer-kit")
    asset_source = pathlib.Path("/tmp/gbrunch-standalone-assets")
    stage.mkdir(parents=True, exist_ok=True)
    require(runtime.is_dir() and asset_source.is_dir(),
            "Standalone runtime and asset staging directories are required.")

    for name in ("linux-kernel", "initrd.gz", "runtime-manifest.json", "usb-manifest.json"):
        copy_file(runtime / name, stage / name)
    with (runtime / "gbrunch-installer-v1.img").open("rb") as source:
        with (stage / "installer.img.gz").open("wb") as raw:
            with gzip.GzipFile(
                filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6
            ) as output:
                shutil.copyfileobj(source, output, 1 << 20)

    shutil.copytree(asset_source, stage / "assets", dirs_exist_ok=True)
    copy_file(ROOT / "tools/prepare_standalone_usb_macos.py",
              stage / "prepare_standalone_usb_macos.py")
    copy_source_tree(STANDALONE_SOURCE, stage / "source")
    shutil.copytree(
        ROOT / "build/gbrunch-compat-v7-kit/source",
        stage / "source/v7",
        dirs_exist_ok=True,
    )
    shutil.copytree(
        ROOT / "build/gbrunch-installer-v1-kit/licenses",
        stage / "licenses",
        dirs_exist_ok=True,
    )

    for name in (
        "SOURCES-AND-LICENSES.txt", "INSTALLER-LICENSE.txt",
        "base-maintenance-runtime.json", "base-tool-runtime.json",
        "host-packages.txt", "installer-dependencies.json", "kernel-package.json",
    ):
        copy_file(ROOT / "build/gbrunch-installer-v1-kit" / name, stage / name)
    copy_file(ROOT / "STANDALONE-INSTALLER.md", stage / "START-HERE-MAC.md")
    lock = stage / "evidence" / "ruby-download.json"
    copy_file(ROOT / "evidence/ruby-download.json", lock)

    with (stage / "SOURCES-AND-LICENSES.txt").open("a") as stream:
        stream.write(
            "\nStandalone kit includes the V7 AOSP compatibility layer and "
            "redistributable Intel graphics/Wi-Fi firmware. Source, notices and "
            "provenance are under assets, source/v7 and licenses/. No official "
            "recovery-derived binaries are included; Google-derived outputs are "
            "built locally from the pinned recovery.\n"
        )

    validation = stage / "validation"
    validation.mkdir(exist_ok=True)
    validation_files = (
        "standalone-macos-guards.json", "standalone-source-validation.json",
        "standalone-prepare-result.json", "standalone-install-test.json",
        "standalone-usb-boot-test.json", "installer-vm-test.json",
        "installer-uefi-test.json", "installer-block-test.json",
    )
    for name in validation_files:
        copy_file(ROOT / "evidence" / name, validation / name)
    for name in (
        "standalone-prep-vm.log", "standalone-prepare-log.txt",
        "standalone-install-vm.log", "standalone-usb-log-listing.txt",
    ):
        copy_file(ROOT / "evidence" / name, validation / name)

    forbidden_extensions = {".qcow2", ".raw"}
    forbidden_names = {
        "vendor.erofs", "recovery.zip", "ruby-recovery.zip", "kernel",
        "original-policy.bin", "new-policy.bin",
    }
    for path in stage.rglob("*"):
        if path.is_file():
            require(
                path.suffix not in forbidden_extensions and path.name not in forbidden_names,
                f"Proprietary/local image artifact must not be packaged: {path}",
            )

    write_asset_manifest(stage)
    archive = create_archive(
        stage, pathlib.Path("/tmp/gbrunch-standalone-installer-kit.tar.gz")
    )
    print(json.dumps(archive, indent=2))
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("usb", "standalone"), required=True)
    args = parser.parse_args()
    if args.kind == "usb":
        result = package_usb()
        print(json.dumps(result, indent=2))
    else:
        package_standalone()


if __name__ == "__main__":
    main()
