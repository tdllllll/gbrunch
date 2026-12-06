#!/usr/bin/env python3
"""Add the pinned AX211 PNVM and regulatory database to the V6 compatibility image."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tarfile

from bootstrap import download_verified, require, sha256_file

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOWNLOADS = ROOT / "downloads/hp-radio-firmware"
OUTPUT_DIR = ROOT / "build/compat-wifi-v7"
BASE_IMAGE = ROOT / "build/compat-radio-v6/compat.ext4"
FIRMWARE_COMMIT = "788aadc8f73d93908cf8545b2fc770fb6580a3f2"
PNVM_URL = (
    f"https://gitlab.com/kernel-firmware/linux-firmware/-/raw/"
    f"{FIRMWARE_COMMIT}/iwlwifi-ma-b0-gf-a0.pnvm"
)
PNVM_SHA256 = "3b4f516cd03e402ff814446c3dec83067071a8995b8541cba6d7a1f8fd4c9bbf"
REGDB_URL = "https://www.kernel.org/pub/software/network/wireless-regdb/wireless-regdb-2026.09.03.tar.xz"
REGDB_SHA256 = "b22e0901227b820cd1c280abe681a15b773a5103a5e10dc442e94ebb34cbf58d"
REGDB_MEMBER_PREFIX = "wireless-regdb-2026.09.03/"
REGDB_FILES = {
    "regulatory.db": "regulatory.db",
    "regulatory.db.p7s": "regulatory.db.p7s",
    "LICENSE": "REGDB-LICENSE",
    "wens.x509.pem": "wens.x509.pem",
}
LOCAL_TOOLS = ROOT / "tools/local"


def fetch_firmware_sources():
    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    pnvm_path = DOWNLOADS / "iwlwifi-ma-b0-gf-a0.pnvm"
    regdb_archive = DOWNLOADS / "wireless-regdb-2026.09.03.tar.xz"

    download_verified(PNVM_URL, pnvm_path, PNVM_SHA256)
    download_verified(REGDB_URL, regdb_archive, REGDB_SHA256)

    extracted = {}
    with tarfile.open(regdb_archive, "r:xz") as archive:
        members = {member.name: member for member in archive.getmembers()}
        for source_name, output_name in REGDB_FILES.items():
            member_name = REGDB_MEMBER_PREFIX + source_name
            member = members.get(member_name)
            require(
                member is not None and member.isfile(),
                f"Missing expected regulatory database file: {member_name}",
            )
            source = archive.extractfile(member)
            require(source is not None, f"Unable to read {member_name}")
            destination = DOWNLOADS / output_name
            temporary = destination.with_name(destination.name + ".part")
            try:
                with source, temporary.open("wb") as output:
                    shutil.copyfileobj(source, output)
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temporary, destination)
            finally:
                temporary.unlink(missing_ok=True)
            extracted[source_name] = destination

    verify_regulatory_signature(
        extracted["regulatory.db"],
        extracted["regulatory.db.p7s"],
        extracted["wens.x509.pem"],
    )
    return pnvm_path, extracted


def verify_regulatory_signature(database, signature, certificate):
    subprocess.run(
        [
            "openssl", "cms", "-verify", "-binary", "-inform", "DER",
            "-in", str(signature),
            "-content", str(database),
            "-certfile", str(certificate),
            "-noverify",
            "-out", os.devnull,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def add_firmware_to_image(base_image, output_image, pnvm, regulatory_files):
    require(base_image.is_file(), f"V6 compatibility image is missing: {base_image}")
    require(not output_image.exists(), "Preserve the existing V7 output; use a clean build directory.")
    temporary_image = output_image.with_name(output_image.name + ".part")
    temporary_image.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(base_image, temporary_image)

    environment = os.environ.copy()
    environment["LD_LIBRARY_PATH"] = str(LOCAL_TOOLS / "usr/lib/x86_64-linux-gnu")
    debugfs = LOCAL_TOOLS / "usr/sbin/debugfs"
    fsck = LOCAL_TOOLS / "usr/sbin/e2fsck"
    payloads = {
        "iwlwifi-ma-b0-gf-a0.pnvm": pnvm,
        "regulatory.db": regulatory_files["regulatory.db"],
        "regulatory.db.p7s": regulatory_files["regulatory.db.p7s"],
    }

    commands = []
    records = []
    for name, source in payloads.items():
        destination = "/firmware/" + name
        commands.extend(
            (
                f"write {source} {destination}",
                f"ea_set {destination} security.selinux u:object_r:vendor_firmware_file:s0",
                f"set_inode_field {destination} uid 0",
                f"set_inode_field {destination} gid 0",
                f"set_inode_field {destination} mode 0100644",
            )
        )
        records.append(
            {
                "name": name,
                "bytes": source.stat().st_size,
                "sha256": sha256_file(source),
                "source": PNVM_URL if name.endswith(".pnvm") else REGDB_URL,
            }
        )

    command_file = OUTPUT_DIR / "firmware.commands"
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    command_file.write_text("\n".join(commands) + "\n")
    try:
        with (OUTPUT_DIR / "debugfs.txt").open("w") as log:
            subprocess.run(
                [str(debugfs), "-w", "-f", str(command_file), str(temporary_image)],
                env=environment,
                stdout=log,
                stderr=subprocess.STDOUT,
                check=True,
            )
        subprocess.run(
            [str(fsck), "-fn", str(temporary_image)],
            env=environment,
            check=True,
        )

        manifest = {
            "base_v6_sha256": sha256_file(base_image),
            "v7_sha256": sha256_file(temporary_image),
            "firmware_commit": FIRMWARE_COMMIT,
            "files": records,
            "regdb_archive_sha256": REGDB_SHA256,
            "regdb_detached_signature_verified": True,
            "google_images_modified": False,
            "graphics_configuration_modified": False,
            "hp_tested": False,
        }
        temporary_manifest = OUTPUT_DIR / "manifest.json.part"
        temporary_manifest.write_text(json.dumps(manifest, indent=2) + "\n")
        os.replace(temporary_image, output_image)
        os.replace(temporary_manifest, OUTPUT_DIR / "manifest.json")
        return manifest
    finally:
        temporary_image.unlink(missing_ok=True)


def main():
    pnvm, regulatory_files = fetch_firmware_sources()
    output = OUTPUT_DIR / "compat.ext4"
    manifest = add_firmware_to_image(BASE_IMAGE, output, pnvm, regulatory_files)
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
