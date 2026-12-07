#!/usr/bin/env python3
"""Stage x86 software-security donors locally; do not activate or redistribute them.

Framework-side Trusty services and VINTF still require a compatibility-init design.
"""
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
CUTTLEFISH = ROOT / "extracted/cuttlefish-x86"
OUTPUT = ROOT / "build/compatibility-staging"

SOURCES = {
    "vendor/bin/hw/android.hardware.security.keymint-service.nonsecure":
        CUTTLEFISH / "com.android.hardware.keymint.rust_nonsecure/payload/bin/hw/android.hardware.security.keymint-service.nonsecure",
    "vendor/lib64/gbrunch_keymint/libcrypto.so":
        CUTTLEFISH / "com.android.hardware.keymint.rust_nonsecure/payload/lib64/libcrypto.so",
    "vendor/apex/com.android.hardware.gatekeeper.nonsecure.apex":
        CUTTLEFISH / "vendor-files/apex/com.android.hardware.gatekeeper.nonsecure.apex",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def stage_donors():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    files = []

    for relative_name, source in SOURCES.items():
        require(source.is_file(), f"Missing security donor: {source}")
        destination = OUTPUT / relative_name
        destination.parent.mkdir(parents=True, exist_ok=True)
        require(not destination.is_symlink(), f"Refusing to overwrite symlink: {destination}")
        shutil.copyfile(source, destination)

        content = source.read_bytes()
        record = {
            "path": relative_name,
            "source": str(source.relative_to(ROOT)),
            "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
        }
        if content.startswith(b"\x7fELF"):
            require(len(content) >= 20, f"Truncated ELF donor: {source}")
            require(content[4] == 2 and struct.unpack_from("<H", content, 18)[0] == 62,
                    f"Security donor is not x86-64 ELF: {source}")
            dynamic = subprocess.check_output(["readelf", "-d", str(source)], text=True)
            record["elf_machine"] = "x86_64"
            record["needed"] = re.findall(r"Shared library: \[(.*?)\]", dynamic)
        files.append(record)

    vintf_directory = CUTTLEFISH / "com.android.hardware.keymint.rust_nonsecure/payload/etc/vintf"
    for source in vintf_directory.glob("*.xml"):
        destination = OUTPUT / "review-only-vintf" / source.name
        destination.parent.mkdir(parents=True, exist_ok=True)
        require(not destination.is_symlink(), f"Refusing to overwrite symlink: {destination}")
        shutil.copyfile(source, destination)

    manifest = {
        "status": "staged only, not a runnable vendor layer",
        "donor_build": "16373615",
        "donor_target": "aosp_cf_x86_64_only_phone-userdebug",
        "files": files,
        "required_before_activation": [
            "Do not start stock protected or nonsecure Trusty VM, GSC startup/update or GSC daemon.",
            "Reconcile system_ext framework KeyMint/secureclock/sharedsecret declarations with donor device manifest.",
            "Select software Gatekeeper and remove stock Trusty Gatekeeper declaration/service.",
            "Deselect desktop StrongBox APEX; do not claim hardware-backed security.",
            "Resolve Weaver/Secretkeeper availability and framework compatibility matrix requirements.",
            "Validate x86 linker namespaces, private libcrypto loading and all dependency ABIs.",
            "Preserve SELinux labels/ownership; compile and validate enforcing policy for new service domains.",
            "Test fresh userdata key creation, credential enrollment, reboot/unlock and shared-secret protocol.",
        ],
    }
    (OUTPUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


def main():
    stage_donors()


if __name__ == "__main__":
    main()
