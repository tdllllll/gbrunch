#!/usr/bin/env python3
"""Fixture tests for the standalone USB writer and interactive installer console."""

import ast
import hashlib
import json
import pathlib
import struct
import tempfile
import uuid
import zlib

import dualboot_installer as m
import disk_layout as disk
import installer_console as console_module
import prepare_standalone_guest as standalone_preparer
import prepare_standalone_usb_macos as macos_usb_preparer


def check(condition, message="fixture assertion failed"):
    if not condition:
        raise AssertionError(message)


def verify_installer_usb_source_bundle_closure():
    import build_installer_usb as usb_builder

    tools_root = pathlib.Path(__file__).resolve().parent
    bundled = set(usb_builder.SOURCE_TOOLS)
    for filename in usb_builder.SOURCE_TOOLS:
        if not filename.endswith(".py"):
            continue

        source_path = tools_root / filename
        tree = ast.parse(source_path.read_text(), filename=str(source_path))
        imported_modules = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_modules.update(
                    alias.name.split(".")[0]
                    for alias in node.names
                )
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module.split(".")[0])

        for module_name in imported_modules:
            dependency_path = tools_root / (module_name + ".py")
            if not dependency_path.is_file():
                continue
            dependency_name = dependency_path.name
            check(
                dependency_name in bundled,
                f"{filename} imports {dependency_name}, but the USB initrd omits it",
            )


verify_installer_usb_source_bundle_closure()


def verify_macos_standalone_usb_guards():
    valid = {
        "WholeDisk": True,
        "Internal": False,
        "VirtualOrPhysical": "Physical",
        "BusProtocol": "USB",
        "Writable": True,
        "DeviceBlockSize": 512,
        "DeviceNode": "/dev/disk4",
        "TotalSize": 32 * m.GiB,
        "MediaName": "USB fixture",
    }
    check(
        macos_usb_preparer.validate_usb_info(valid, "/dev/disk4") is valid
    )

    mutations = (
        ("WholeDisk", False),
        ("Internal", True),
        ("VirtualOrPhysical", "Virtual"),
        ("BusProtocol", "SATA"),
        ("Writable", False),
        ("DeviceBlockSize", 4096),
        ("DeviceNode", "/dev/disk5"),
        ("TotalSize", 64 * m.GiB),
        ("TotalSize", None),
    )
    for field, value in mutations:
        candidate = dict(valid)
        candidate[field] = value
        try:
            macos_usb_preparer.validate_usb_info(candidate, "/dev/disk4")
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted unsafe USB metadata: " + field)

    check(
        macos_usb_preparer.raw_disk_path("/dev/disk4") == "/dev/rdisk4"
    )
    for invalid in ("/dev/disk4s1", "/dev/rdisk4", "/dev/nvme0n1"):
        try:
            macos_usb_preparer.raw_disk_path(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted a non-whole-disk path: " + invalid)

    command = macos_usb_preparer.build_preparation_vm_command(
        "/dev/rdisk4",
        pathlib.Path("/tmp/work.fat"),
        pathlib.Path("/tmp/source.qcow2"),
    )
    joined = " ".join(str(value) for value in command)
    check("serial=GBRUNCH_PREP_USB" in joined)
    check("readonly=on,file=/tmp/source.qcow2" in joined)
    check("/dev/rdisk4" in joined)
    check("-net none" in joined)
    check("/dev/nvme" not in joined)
    check("/dev/disk0" not in joined)


def verify_standalone_source_and_installer_payload_guards():
    with tempfile.TemporaryDirectory(prefix="gbrunch-standalone-source-hash-") as td:
        root = pathlib.Path(td)
        source = root / "source.raw"
        with source.open("wb") as stream:
            stream.truncate(64 * m.MiB)

        original_compat_hash = standalone_preparer.COMPAT_HASH
        expected_hash = hashlib.sha256(bytes(64 * m.MiB)).hexdigest()
        standalone_preparer.COMPAT_HASH = expected_hash
        source_layout = {
            "parts": [
                {
                    "name": "GBRUNCH",
                    "offset": 0,
                    "bytes": 64 * m.MiB,
                }
            ]
        }
        try:
            check(
                standalone_preparer.verify_source_compatibility_image(
                    source_layout,
                    source,
                ) == expected_hash
            )
            standalone_preparer.COMPAT_HASH = "0" * 64
            try:
                standalone_preparer.verify_source_compatibility_image(
                    source_layout,
                    source,
                )
            except ValueError:
                pass
            else:
                raise AssertionError("Unverified V7 compatibility bytes were accepted")

            standalone_preparer.COMPAT_HASH = expected_hash
            try:
                standalone_preparer.verify_source_compatibility_image(
                    {"parts": []},
                    source,
                )
            except ValueError:
                pass
            else:
                raise AssertionError("Missing compatibility partition was accepted")
        finally:
            standalone_preparer.COMPAT_HASH = original_compat_hash

        original_specs = standalone_preparer.PARTITION_SPECS
        standalone_preparer.PARTITION_SPECS = (
            {
                "name": "GBINSTALL_E",
                "offset": 1 * m.MiB,
                "bytes": 256 * 1024,
                "type_guid": m.ESP,
            },
            {
                "name": "GBINSTALL",
                "offset": 2 * m.MiB,
                "bytes": 128 * 1024,
                "type_guid": m.BASIC,
            },
            original_specs[2],
        )
        try:
            image = root / "installer.img"
            with image.open("wb") as stream:
                stream.truncate(3 * m.MiB)
            target = root / "usb.raw"
            with target.open("wb") as stream:
                stream.truncate(4 * m.MiB)

            with target.open("r+b", buffering=0) as target_stream:
                expected_hashes = standalone_preparer.copy_installer_partitions(
                    image,
                    target_stream,
                )
                standalone_preparer.verify_installer_partition_readback(
                    target_stream,
                    expected_hashes,
                )

                target_stream.seek(1 * m.MiB + 32)
                target_stream.write(b"corruption")
                try:
                    standalone_preparer.verify_installer_partition_readback(
                        target_stream,
                        expected_hashes,
                    )
                except ValueError:
                    pass
                else:
                    raise AssertionError("Corrupted installer partition was accepted")

            short_image = root / "short-installer.img"
            short_image.write_bytes(bytes(1024))
            try:
                standalone_preparer.validate_installer_image(short_image)
            except ValueError:
                pass
            else:
                raise AssertionError("Truncated installer image was accepted")
        finally:
            standalone_preparer.PARTITION_SPECS = original_specs


def verify_standalone_usb_gpt_builder():
    usb_bytes = 32 * m.GiB
    gpt = standalone_preparer.build_target_gpt(usb_bytes)
    check(len(gpt["partitions"]) == 3)
    check(gpt["sectors"] == usb_bytes // 512)
    check(
        [partition["name"] for partition in gpt["partitions"]]
        == ["GBINSTALL_E", "GBINSTALL", "GBPAYLOAD"]
    )
    check(gpt["mbr"][510:512] == b"\x55\xaa")
    check(gpt["mbr"][450] == 0xEE)
    check(
        struct.unpack_from("<I", gpt["mbr"], 458)[0]
        == gpt["sectors"] - 1
    )

    primary = bytearray(gpt["primary_header"][:92])
    stored_primary_crc = struct.unpack_from("<I", primary, 16)[0]
    primary[16:20] = bytes(4)
    check(zlib.crc32(primary) == stored_primary_crc)
    check(
        zlib.crc32(gpt["table"])
        == struct.unpack_from("<I", gpt["primary_header"], 88)[0]
    )

    backup = bytearray(gpt["backup_header"][:92])
    stored_backup_crc = struct.unpack_from("<I", backup, 16)[0]
    backup[16:20] = bytes(4)
    check(zlib.crc32(backup) == stored_backup_crc)

    with tempfile.TemporaryDirectory(prefix="gbrunch-standalone-gpt-") as td:
        image = pathlib.Path(td) / "usb.raw"
        image.touch()
        with image.open("r+b") as stream:
            stream.truncate(usb_bytes)
            writes = (
                (0, gpt["mbr"]),
                (512, gpt["primary_header"]),
                (1024, gpt["table"]),
                (gpt["backup_table_lba"] * 512, gpt["table"]),
                ((gpt["sectors"] - 1) * 512, gpt["backup_header"]),
            )
            for offset, payload in writes:
                standalone_preparer.write_all_at(stream, offset, payload)
        layout = disk.read_layout(image)
        check(
            [partition["name"] for partition in layout["parts"]]
            == ["GBINSTALL_E", "GBINSTALL", "GBPAYLOAD"]
        )
        check(
            [partition["guid"] for partition in layout["parts"]]
            == [partition["guid"] for partition in gpt["partitions"]]
        )

    for invalid_size in (26 * m.GiB, usb_bytes + 1):
        try:
            standalone_preparer.build_target_gpt(invalid_size)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid USB geometry was accepted")


def verify_standalone_usb_write_transaction():
    with tempfile.TemporaryDirectory(prefix="gbrunch-standalone-usb-write-") as td:
        root = pathlib.Path(td)
        usb_image = root / "usb.raw"
        installer_image = root / "installer.img"

        small_specs = (
            {
                "name": "GBINSTALL_E",
                "offset": 1 * m.MiB,
                "bytes": 256 * 1024,
                "type_guid": m.ESP,
            },
            {
                "name": "GBINSTALL",
                "offset": 2 * m.MiB,
                "bytes": 128 * 1024,
                "type_guid": m.BASIC,
            },
            {
                "name": "GBPAYLOAD",
                "offset": 3 * m.MiB,
                "bytes": 512 * 1024,
                "type_guid": "0fc63daf-8483-4772-8e79-3d69d8477de4",
            },
        )
        original_specs = standalone_preparer.PARTITION_SPECS
        original_usb = standalone_preparer.USB_DEVICE
        original_vm_check = standalone_preparer.validate_preparation_vm
        original_ioctl = standalone_preparer.fcntl.ioctl

        standalone_preparer.PARTITION_SPECS = small_specs
        standalone_preparer.USB_DEVICE = usb_image
        standalone_preparer.validate_preparation_vm = lambda: None
        standalone_preparer.fcntl.ioctl = lambda *args, **kwargs: 0
        try:
            usb_bytes = 4 * m.MiB
            with usb_image.open("wb") as stream:
                stream.truncate(usb_bytes)
            with installer_image.open("wb") as stream:
                stream.truncate(3 * m.MiB)
                stream.seek(1 * m.MiB)
                stream.write(b"E" * (256 * 1024))
                stream.seek(2 * m.MiB)
                stream.write(b"I" * (128 * 1024))

            gpt = standalone_preparer.build_target_gpt(
                usb_bytes,
                small_specs,
            )
            standalone_preparer.write_installer_usb(gpt, installer_image)
            standalone_preparer.verify_usb_gpt(gpt)

            with usb_image.open("rb") as stream:
                stream.seek(1 * m.MiB)
                efi_bytes = stream.read(256 * 1024)
                stream.seek(2 * m.MiB)
                installer_bytes = stream.read(128 * 1024)
            check(efi_bytes == b"E" * (256 * 1024))
            check(installer_bytes == b"I" * (128 * 1024))

            wrong_guid = {
                **gpt,
                "partitions": [
                    dict(partition)
                    for partition in gpt["partitions"]
                ],
            }
            wrong_guid["partitions"][0]["guid"] = str(uuid.uuid4())
            try:
                standalone_preparer.verify_usb_gpt(wrong_guid)
            except ValueError as exc:
                check("guid" in str(exc).lower())
            else:
                raise AssertionError("USB GPT GUID mismatch was accepted")

            before = usb_image.read_bytes()
            short_image = root / "short-installer.img"
            short_image.write_bytes(bytes(1024))
            try:
                standalone_preparer.write_installer_usb(
                    gpt,
                    short_image,
                )
            except ValueError as exc:
                check("shorter than" in str(exc))
            else:
                raise AssertionError("Short installer image was accepted")
            check(
                usb_image.read_bytes() == before,
                "USB was touched before installer-image preflight",
            )
        finally:
            standalone_preparer.PARTITION_SPECS = original_specs
            standalone_preparer.USB_DEVICE = original_usb
            standalone_preparer.validate_preparation_vm = original_vm_check
            standalone_preparer.fcntl.ioctl = original_ioctl


def verify_installer_console_disk_filter():
    with tempfile.TemporaryDirectory(prefix="gbrunch-console-filter-") as td:
        root = pathlib.Path(td)
        whole_disk = root / "sda"
        whole_disk.mkdir()
        partition = root / "sda1"
        partition.mkdir()
        (partition / "partition").write_text("1")

        loop_disk = root / "loop0"
        loop_disk.mkdir()
        ram_disk = root / "ram0"
        ram_disk.mkdir()
        mapped_disk = root / "dm-0"
        mapped_disk.mkdir()

        check(console_module.is_candidate_disk_node(whole_disk, standalone=False))
        check(not console_module.is_candidate_disk_node(partition, standalone=True))
        check(not console_module.is_candidate_disk_node(loop_disk, standalone=False))
        check(console_module.is_candidate_disk_node(loop_disk, standalone=True))
        check(not console_module.is_candidate_disk_node(ram_disk, standalone=True))
        check(not console_module.is_candidate_disk_node(mapped_disk, standalone=True))



def run_all():
    verify_macos_standalone_usb_guards()
    verify_standalone_source_and_installer_payload_guards()
    verify_standalone_usb_gpt_builder()
    verify_standalone_usb_write_transaction()
    verify_installer_console_disk_filter()


if __name__ == "__main__":
    run_all()
    print("GBRUNCH_STANDALONE_PREPARATION_TESTS_PASS")
