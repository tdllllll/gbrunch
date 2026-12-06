#!/usr/bin/env python3
"""Fetch the pinned official Ruby recovery and inspect it without modifying it."""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCK_PATH = ROOT / "evidence/ruby-download.json"
RECOVERY_PREFIX = "https://dl.google.com/device/recovery/"
CHUNK_SIZE = 8 << 20


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256_file(path):
    hasher = hashlib.sha256()
    with pathlib.Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(CHUNK_SIZE), b""):
            hasher.update(block)
    return hasher.hexdigest()


def load_lock():
    lock = json.loads(LOCK_PATH.read_text())
    require(
        lock["url"].startswith(RECOVERY_PREFIX),
        "Recovery URL is not on Google's official recovery host.",
    )
    require(bool(lock.get("zip_sha256")), "Pinned ZIP SHA256 is missing.")
    require(bool(lock.get("extracted")), "Pinned extracted-image record is missing.")
    image = lock["extracted"][0]
    require(image.get("bytes", 0) > 0, "Pinned extracted-image size is invalid.")
    require(bool(image.get("sha256")), "Pinned extracted-image SHA256 is missing.")
    return lock, image


def extract_sparse_member(zip_path, member, destination, expected_bytes, expected_sha256):
    """Extract one ZIP member, preserving zero runs and verifying before rename."""
    destination = pathlib.Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".part")

    try:
        with zipfile.ZipFile(zip_path) as archive:
            info = archive.getinfo(member)
            require(info.file_size == expected_bytes, "ZIP member size differs from the lock file.")
            hasher = hashlib.sha256()
            written = 0

            with archive.open(info) as source, temporary.open("wb") as output:
                for block in iter(lambda: source.read(1 << 20), b""):
                    written += len(block)
                    require(written <= expected_bytes, "ZIP member exceeds its pinned size.")
                    hasher.update(block)
                    if block.strip(b"\0"):
                        output.write(block)
                    else:
                        output.seek(len(block), os.SEEK_CUR)
                output.truncate(written)
                output.flush()
                os.fsync(output.fileno())

        require(written == expected_bytes, "ZIP member was truncated during extraction.")
        require(
            hasher.hexdigest() == expected_sha256,
            "Extracted recovery SHA256 mismatch; destination was not replaced.",
        )
        os.replace(temporary, destination)
        return hasher.hexdigest()
    finally:
        temporary.unlink(missing_ok=True)


def download_recovery(lock, image, zip_path, raw_path):
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    raw_path.parent.mkdir(parents=True, exist_ok=True)

    if not zip_path.exists():
        partial_zip = zip_path.with_suffix(zip_path.suffix + ".part")
        subprocess.run(
            [
                "curl", "-fL", "--retry", "3", "-C", "-",
                "-o", str(partial_zip), lock["url"],
            ],
            check=True,
        )
        require(
            sha256_file(partial_zip) == lock["zip_sha256"],
            "Downloaded recovery ZIP SHA256 mismatch.",
        )
        os.replace(partial_zip, zip_path)

    require(
        sha256_file(zip_path) == lock["zip_sha256"],
        "Existing recovery ZIP SHA256 mismatch.",
    )

    if not raw_path.exists():
        extract_sparse_member(
            zip_path,
            image["member"],
            raw_path,
            image["bytes"],
            image["sha256"],
        )

    require(raw_path.stat().st_size == image["bytes"], "Raw recovery size mismatch.")
    require(sha256_file(raw_path) == image["sha256"], "Raw recovery SHA256 mismatch.")


def verify_raw_recovery(raw_path, image):
    raw_path = pathlib.Path(raw_path)
    require(
        raw_path.is_file() and not raw_path.is_symlink(),
        "Recovery input must be a regular, non-symlink file.",
    )
    require(raw_path.stat().st_size == image["bytes"], "Raw recovery size mismatch.")
    require(sha256_file(raw_path) == image["sha256"], "Raw recovery SHA256 mismatch.")
    return raw_path.resolve()


def resolve_recovery(raw_path=None, zip_path=None, cache_dir=None):
    """Return a verified raw recovery, downloading and extracting it when needed."""
    lock, image = load_lock()
    if raw_path is not None:
        return verify_raw_recovery(raw_path, image)

    cache = pathlib.Path(cache_dir) if cache_dir is not None else ROOT / "downloads"
    cache.mkdir(parents=True, exist_ok=True)
    archive = pathlib.Path(zip_path) if zip_path is not None else cache / "ruby-recovery.zip"
    raw = cache / "ruby-recovery.raw"
    download_recovery(lock, image, archive, raw)
    return raw


def inspect_recovery(raw_path):
    require(raw_path.is_file(), "Verified raw recovery is missing; run with --download first.")

    local = ROOT / "tools/local"
    environment = os.environ.copy()
    environment["PATH"] = (
        str(local / "usr/bin") + ":" + str(local / "usr/sbin") + ":" +
        environment["PATH"]
    )
    environment["LD_LIBRARY_PATH"] = str(local / "usr/lib/x86_64-linux-gnu")

    output = ROOT / "extracted/ruby"
    output.mkdir(parents=True, exist_ok=True)
    with (ROOT / "evidence/inspect.log").open("w") as log:
        subprocess.run(
            [
                "python3", str(ROOT / "tools/inspect_recovery.py"),
                str(raw_path), str(output),
                "--include-b", "--extract-logical",
                "system_dlkm_a", "vendor_dlkm_a",
            ],
            env=environment,
            stdout=log,
            check=True,
        )

    logical = json.loads((output / "super.json").read_text())
    selected = {"system_a", "system_ext_a", "vendor_a", "system_dlkm_a", "vendor_dlkm_a"}
    for partition in logical["slots"][0]["partitions"]:
        if partition["name"] not in selected:
            continue

        extents = partition["extents"]
        require(
            len(extents) == 1 and extents[0]["target_type"] == 0,
            f"Unsupported logical partition geometry: {partition['name']}",
        )

        destination = output / (partition["name"] + "-files")
        extraction = "--extract" if destination.exists() else "--extract=" + str(destination)
        flags = [] if destination.exists() else ["--no-preserve"]
        subprocess.run(
            [
                str(local / "usr/bin/fsck.erofs"),
                "--offset=" + str(extents[0]["absolute_offset"]),
                extraction,
                *flags,
                str(raw_path),
            ],
            env=environment,
            check=True,
        )

    with (output / "vmlinux").open("wb") as stream:
        subprocess.run(
            ["bash", str(ROOT / "tools/extract-vmlinux"), str(output / "boot_a/kernel")],
            env=environment,
            stdout=stream,
            check=True,
        )
    with (output / "kernel.config").open("wb") as stream:
        subprocess.run(
            ["bash", str(ROOT / "tools/extract-ikconfig"), str(output / "boot_a/kernel")],
            env=environment,
            stdout=stream,
            check=True,
        )

    for script in ("inventory_modules.py", "check_kmi.py", "verify_avb.py"):
        subprocess.run(["python3", str(ROOT / "tools" / script)], env=environment, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true", help="fetch missing pinned recovery")
    parser.add_argument("--inspect", action="store_true")
    args = parser.parse_args()

    lock, image = load_lock()
    zip_path = ROOT / "downloads/ruby-recovery.zip"
    raw_path = ROOT / "downloads/ruby-recovery.raw"

    if args.download:
        download_recovery(lock, image, zip_path, raw_path)
    if args.inspect:
        require(raw_path.exists(), "Raw recovery is missing; run with --download first.")
        require(raw_path.stat().st_size == image["bytes"], "Raw recovery size mismatch.")
        require(sha256_file(raw_path) == image["sha256"], "Raw recovery SHA256 mismatch.")
        inspect_recovery(raw_path)
    if args.download or args.inspect:
        print("Preparation complete; official image was read only.")


if __name__ == "__main__":
    main()
