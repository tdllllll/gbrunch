#!/usr/bin/env python3
"""Package either the read-only userdata diagnostic kit or fresh-userdata kit."""
import argparse
import hashlib
import json
import pathlib
import shutil
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMMON_SOURCE = [
    "maintain_external_ssd_macos.py",
    "maintain_userdata_guest.py",
    "inspect_recovery.py",
    "disk_layout.py",
    "build_userdata_vm.py",
    "prepare_native_android_gpu.py",
    "test_userdata_macos_wrapper.py",
]
MODES = {
    "diagnose": {
        "stage": "build/gbrunch-userdata-diagnostic-kit",
        "archive": "build/gbrunch-userdata-diagnostic-kit.tar.gz",
        "source": ["test_userdata_overlay.py"],
        "evidence": ["userdata-overlay-test.json", "userdata-guard-tests.json"],
        "notes": "docs/userdata-diagnose-START-HERE-MAC.txt",
    },
    "reset": {
        "stage": "build/gbrunch-userdata-reset-kit",
        "archive": "build/gbrunch-userdata-reset-kit.tar.gz",
        "source": ["test_userdata_reset.py", "test_userdata_overlay.py"],
        "evidence": ["userdata-reset-test.json", "userdata-guard-tests.json"],
        "notes": "docs/userdata-reset-START-HERE-MAC.txt",
    },
}


def sha256_file(path):
    hasher = hashlib.sha256()
    with pathlib.Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(8 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def copy_sources(mode, stage):
    source_dir = stage / "source"
    source_dir.mkdir(parents=True, exist_ok=True)
    names = COMMON_SOURCE + mode["source"] + ["package_userdata.py"]
    for name in names:
        shutil.copy2(ROOT / "tools" / name, source_dir / name)


def package(mode_name):
    mode = MODES[mode_name]
    stage = ROOT / mode["stage"]
    base_kit = ROOT / "build/userdata-maintenance-kit"
    runtime = ROOT / "build/userdata-maintenance"

    if not base_kit.is_dir() or not runtime.is_dir():
        raise FileNotFoundError("Build the shared userdata maintenance runtime first.")

    shutil.copytree(base_kit, stage, dirs_exist_ok=True)
    for name in ("linux-kernel", "initrd.gz", "runtime-manifest.json"):
        shutil.copy2(runtime / name, stage / name)

    shutil.copy2(
        ROOT / "tools/maintain_external_ssd_macos.py",
        stage / "maintain_external_ssd_macos.py",
    )
    copy_sources(mode, stage)

    (stage / "asset-hashes.json").write_text(
        json.dumps(
            {
                name: sha256_file(stage / name)
                for name in ("linux-kernel", "initrd.gz")
            },
            indent=2,
        ) + "\n"
    )
    for name in mode["evidence"]:
        shutil.copy2(ROOT / "evidence" / name, stage / name)

    shutil.copy2(ROOT / mode["notes"], stage / "START-HERE-MAC.txt")

    archive = ROOT / mode["archive"]
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(stage, arcname=stage.name)

    result = {
        "action": mode_name,
        "archive": str(archive),
        "bytes": archive.stat().st_size,
        "sha256": sha256_file(archive),
        "google_recovery_bytes_included": False,
    }
    print(json.dumps(result, indent=2))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=MODES)
    args = parser.parse_args()
    package(args.action)


if __name__ == "__main__":
    main()
