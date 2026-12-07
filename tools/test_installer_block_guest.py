#!/usr/bin/env python3
"""Test-only automatic apply, restricted to a clearly marked QEMU NVMe fixture."""
import pathlib,json,hashlib,fcntl,struct,os,tempfile,uuid,zlib,sys,zipfile
import shutil
import dualboot_installer as m
import installer_console as console_module
import disk_layout as disk
import inspect_recovery
import prepare_recovery
import prepare_standalone_guest as standalone_preparer
import prepare_standalone_usb_macos as macos_usb_preparer
import assemble_native_android as native_builder
import build_hp_diagnostics as hp_builder
import build_installer_usb as installer_builder
import update_external_ssd_macos as external_updater
import build_compat_probe as compat_probe_builder
import prepare_native_android_gpu as gpu_overlay_builder

ROOT = pathlib.Path(__file__).resolve().parents[1]

def check(condition, message="fixture assertion failed"):
    if not condition:
        raise AssertionError(message)

def verify_cpio_path_guard():
    def entry(name, payload):
        encoded=name.encode()+b"\0"
        fields=[1,0o100644,0,0,1,0,len(payload),0,0,0,0,len(encoded),0]
        header=b"070701"+b"".join(f"{value:08x}".encode() for value in fields)
        record=header+encoded
        record+=bytes((-len(record))%4)
        record+=payload
        record+=bytes((-len(record))%4)
        return record
    with tempfile.TemporaryDirectory(prefix="gbrunch-cpio-guard-") as td:
        try:
            inspect_recovery.extract_cpio(entry("../escape",b"x"),pathlib.Path(td))
        except ValueError:
            pass
        else:
            raise AssertionError("Path-traversal CPIO entry was accepted")

verify_cpio_path_guard()


def verify_android_boot_inspector_formats():
    with tempfile.TemporaryDirectory(prefix="gbrunch-boot-inspector-") as td:
        root = pathlib.Path(td)

        boot_v3 = bytearray(4096)
        boot_v3[:8] = b"ANDROID!"
        struct.pack_into("<I", boot_v3, 20, 1580)
        struct.pack_into("<I", boot_v3, 40, 3)
        info_v3 = inspect_recovery.boot(bytes(boot_v3), "boot-v3", root)
        check(info_v3["header_version"] == 3)
        check(info_v3["kernel_bytes"] == 0)
        check(info_v3["ramdisk_bytes"] == 0)

        boot_v4 = bytearray(4096)
        boot_v4[:8] = b"ANDROID!"
        struct.pack_into("<I", boot_v4, 20, 1584)
        struct.pack_into("<I", boot_v4, 40, 4)
        struct.pack_into("<I", boot_v4, 1580, 16)
        info_v4 = inspect_recovery.boot(bytes(boot_v4), "boot-v4", root)
        check(info_v4["header_version"] == 4)
        check(info_v4["signature_bytes"] == 16)

        vendor_v4 = bytearray(4096)
        vendor_v4[:8] = b"VNDRBOOT"
        struct.pack_into("<II", vendor_v4, 8, 4, 4096)
        struct.pack_into("<I", vendor_v4, 2096, 2128)
        struct.pack_into("<IIII", vendor_v4, 2112, 0, 0, 0, 0)
        info_vendor = inspect_recovery.boot(
            bytes(vendor_v4),
            "vendor-boot-v4",
            root,
        )
        check(info_vendor["header_version"] == 4)
        check(info_vendor["page_size"] == 4096)
        check(info_vendor["fragments"] == [])
        check((root / "vendor-boot-v4" / "bootconfig").is_file())

        malformed = bytearray(4096)
        malformed[:8] = b"ANDROID!"
        struct.pack_into("<I", malformed, 8, 1)
        struct.pack_into("<I", malformed, 40, 3)
        try:
            inspect_recovery.boot(bytes(malformed), "truncated-boot", root)
        except ValueError:
            pass
        else:
            raise AssertionError("Truncated Android kernel was accepted")

        try:
            inspect_recovery.boot(bytes(4096), "../escape", root)
        except ValueError:
            pass
        else:
            raise AssertionError("Unsafe boot output name was accepted")

        invalid_vendor = bytearray(vendor_v4)
        struct.pack_into("<I", invalid_vendor, 12, 3000)
        try:
            inspect_recovery.boot(bytes(invalid_vendor), "invalid-vendor", root)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid vendor boot page size was accepted")


verify_android_boot_inspector_formats()


def verify_sparse_recovery_extract():
    with tempfile.TemporaryDirectory(prefix="gbrunch-sparse-extract-") as td:
        root=pathlib.Path(td)
        archive=root/"recovery.zip"
        destination=root/"recovery.raw"
        payload=b"A"*4096+b"\0"*(2<<20)+b"B"*4096
        with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED) as zipped:
            zipped.writestr("image.bin",payload)
        expected=hashlib.sha256(payload).hexdigest()
        result=prepare_recovery.extract_sparse_member(
            archive,"image.bin",destination,len(payload),expected
        )
        check(result==expected)
        check(destination.stat().st_size==len(payload))
        check(hashlib.sha256(destination.read_bytes()).hexdigest()==expected)

verify_sparse_recovery_extract()
def verify_shared_disk_helpers():
 for entries in (128,248):
  table=bytearray(entries*128)
  table_sectors=len(table)//512
  header=bytearray(512)
  header[:8]=b'EFI PART'
  struct.pack_into('<I',header,12,92)
  struct.pack_into('<QQQQ',header,24,1,8192,2+table_sectors,8192-table_sectors-1)
  struct.pack_into('<QIII',header,72,2,entries,128,zlib.crc32(table))
  layout={'table':table,'header':header,'backup':8192,'parts':[]}
  part={'index':1,'type_guid':'c12a7328-f81f-11d2-ba4b-00a0c93ec93b',
        'guid':str(uuid.uuid4()),'offset':1<<20,'bytes':1<<20,
        'attributes':0,'name':'GBRUNCH_TEST'}
  _,_,backup=m.gpt_payload(layout,[part])
  expected=8192-(entries*128//512)
  check(struct.unpack_from('<Q',backup,72)[0]==expected)

  invalid=dict(part,index=entries+1)
  try:
   m.gpt_payload(layout,[invalid])
  except ValueError:
   pass
  else:
   raise AssertionError("Out-of-range GPT entry index was accepted")

  unaligned=dict(part,offset=(1<<20)+1)
  try:
   m.gpt_payload(layout,[unaligned])
  except ValueError:
   pass
  else:
   raise AssertionError("Unaligned GPT partition offset was accepted")

 with tempfile.TemporaryDirectory(prefix='gbrunch-copy-test-') as td:
  root=pathlib.Path(td);source=root/'source.bin';target=root/'target.bin'
  data=(b'partition-copy-check-'*500000)+b'end'
  source.write_bytes(b'X'*19+data)
  with target.open('wb') as f:f.truncate(16<<20)
  partition={'name':'TEST','source_offset':19,'source_bytes':len(data),
             'offset':4096,'bytes':((len(data)+(1<<20)-1)//(1<<20))*(1<<20)}
  src=os.open(source,os.O_RDONLY);dst=os.open(target,os.O_RDWR)
  try:
   writer=m.Writer(dst,{'new_partitions':[partition]})
   digest=m.copy_partition(src,dst,writer,source,target,partition)
   check(digest==hashlib.sha256(data).hexdigest())
   with target.open('rb') as f:f.seek(partition['offset']);check(f.read(len(data))==data)
  finally:os.close(src);os.close(dst)

verify_shared_disk_helpers()


def verify_installer_plan_allocation():
    source_parts = [
        dict(
            index=1,
            name="userdata",
            offset=2 * m.MiB,
            bytes=4 * m.MiB,
            type_guid="0fc63daf-8483-4772-8e79-3d69d8477de4",
            attributes=0,
        ),
        dict(
            index=2,
            name="EFI-SYSTEM",
            offset=6 * m.MiB,
            bytes=3 * m.MiB,
            type_guid="c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
            attributes=0,
        ),
    ]
    existing = [
        dict(
            index=1,
            name="WINDOWS-ESP",
            guid=str(uuid.uuid4()),
            type_guid="c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
            offset=8 * m.MiB,
            bytes=8 * m.MiB,
            attributes=0,
        )
    ]
    target_header = bytearray(512)
    last_lba = (256 * m.MiB // 512) - 34
    struct.pack_into("<QQ", target_header, 40, 34, last_lba)
    source_layout = {"parts": source_parts}
    target_layout = {"parts": existing, "header": target_header}

    gaps = m._unallocated_extents(target_layout)
    check(
        gaps
        == [
            (1 * m.MiB, 8 * m.MiB),
            (16 * m.MiB, (last_lba + 1) * 512),
        ]
    )

    new, allocation_start, allocation_end, required = (
        m._allocate_new_partitions(
            source_layout,
            target_layout,
            userdata_gib=0,
            fixture=True,
        )
    )
    check(allocation_start == 16 * m.MiB)
    check(required == 67 * m.MiB)
    check(allocation_end == allocation_start + required)
    check([part["index"] for part in new] == [2, 3])
    check([part["name"] for part in new] == ["userdata", "GBRUNCH_EFI"])
    check([part["bytes"] for part in new] == [64 * m.MiB, 3 * m.MiB])

    plan = {
        "fixture": True,
        "userdata_gib": 0,
        "existing_partitions": existing,
        "new_partitions": new,
    }
    m.validate_plan_layout(plan, source_layout, target_layout)

    overlapping = dict(plan)
    overlapping["new_partitions"] = [dict(part) for part in new]
    overlapping["new_partitions"][1]["offset"] = new[0]["offset"]
    try:
        m.validate_plan_layout(overlapping, source_layout, target_layout)
    except ValueError:
        pass
    else:
        raise AssertionError("Overlapping planned extents were accepted")


verify_installer_plan_allocation()


def verify_native_asset_builder_stages():
    import prepare_native_assets as asset_builder

    with tempfile.TemporaryDirectory(prefix="gbrunch-native-assets-") as td:
        root = pathlib.Path(td)
        for relative, payload in (
            ("build/local-tool-vm/linux-kernel", b"kernel"),
            ("build/local-tool-vm/initrd.gz", b"initrd"),
            ("build/compat-probe/compat.ext4", b"compat"),
            ("build/external-lab-assets/esp-template.fat", b"esp"),
            ("build/vendor-view/fstab.android-desktop", b"fstab"),
            ("tools/googlebook_boot_menu.py", b"menu"),
            ("tools/assemble_native_android.py", b"assembler"),
            ("tools/assemble_external_lab.py", b"lab"),
            ("tools/inspect_recovery.py", b"inspector"),
            ("build/xe-probe/firmware/xe.bin", b"firmware"),
        ):
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)

        (root / "build/xe-probe/manifest.json").write_text(
            json.dumps(
                {
                    "modules": [
                        {
                            "source": "xe.ko",
                            "name": "xe",
                            "file": "xe.ko",
                            "sha256": "1" * 64,
                        }
                    ],
                    "firmware": [{"name": "xe.bin"}],
                }
            )
        )
        (root / "evidence/module-inventory.json").parent.mkdir(
            parents=True,
            exist_ok=True,
        )
        (root / "evidence/module-inventory.json").write_text(
            json.dumps(
                [
                    {
                        "file": "xe.ko",
                        "modinfo": [
                            "depends=drm,core",
                            "alias=pci:v00008086d*",
                        ],
                    }
                ]
            )
        )
        (root / "extracted/ruby/gpt.json").parent.mkdir(
            parents=True,
            exist_ok=True,
        )
        boot_guid = "11111111-2222-4333-8444-555555555555"
        (root / "extracted/ruby/gpt.json").write_text(
            json.dumps([{"name": "boot_a", "guid": boot_guid}])
        )
        native_manifest = {
            "cmdline": (
                "console=ttyS0 androidboot.boot_part_uuid="
                + boot_guid
                + " androidboot.vbmeta.size=256 "
                "androidboot.vbmeta.digest="
                + "a" * 64
                + " drm.debug=0x1e"
            )
        }
        (root / "build/native-android-gpu/uefi-manifest.json").parent.mkdir(
            parents=True,
            exist_ok=True,
        )
        (root / "build/native-android-gpu/uefi-manifest.json").write_text(
            json.dumps(native_manifest)
        )
        (root / "build/native-android-gpu/grub.cfg").write_text(
            "menuentry 'test' { linux /kernel " + native_manifest["cmdline"] + " }\n"
        )

        for invalid_name in (None, 7, "", "../outside.bin", "/tmp/outside.bin", r"nested\\..\\outside.bin"):
            try:
                asset_builder.stage_firmware(
                    root,
                    root / "unsafe-output",
                    [{"name": invalid_name}],
                )
            except (TypeError, ValueError) as exc:
                check("Unsafe firmware path" in str(exc))
            else:
                raise AssertionError(
                    "Unsafe firmware path was accepted: " + repr(invalid_name)
                )
        check(not (root / "outside.bin").exists())

        output = asset_builder.build_native_assets(root, root / "native-assets")
        manifest = json.loads((output / "native-assets.json").read_text())
        check(manifest["physical_boot_enabled"] is False)
        check("androidboot.boot_part_uuid=BOOT_GUID" in manifest["cmdline"])
        check("androidboot.vbmeta.size=VBMETA_SIZE" in manifest["cmdline"])
        check("androidboot.vbmeta.digest=VBMETA_DIGEST" in manifest["cmdline"])
        check(manifest["modules"][0]["depends"] == ["drm", "core"])
        check(manifest["modules"][0]["aliases"] == ["pci:v00008086d*"])
        check((output / "firmware/xe.bin").read_bytes() == b"firmware")
        check("CMDLINE" in (output / "native-grub.cfg").read_text())

        stale = output / "stale.bin"
        stale.write_bytes(b"stale")
        asset_builder.build_native_assets(root, output)
        check(not stale.exists())

        try:
            asset_builder.build_native_assets(
                root,
                output,
                enable_tested_hp=True,
            )
        except ValueError as exc:
            check("HP boot evidence" in str(exc))
        else:
            raise AssertionError("HP boot was enabled without matching evidence")
        check(
            stale.exists(),
            "Failed HP evidence preflight should not clear the existing asset tree",
        )


verify_native_asset_builder_stages()


def verify_external_lab_asset_manifest_and_archive():
    import tarfile
    import prepare_external_lab_assets as asset_packager

    with tempfile.TemporaryDirectory(prefix="gbrunch-external-assets-") as td:
        root = pathlib.Path(td)
        (root / "BOOTX64.EFI").write_bytes(b"owned EFI")
        (root / "compat.ext4").write_bytes(b"owned compatibility")
        (root / "README.txt").write_text("local-only assets\n")
        manifest = asset_packager.build_asset_manifest(root)
        check(
            manifest["official_recovery_zip_sha256"]
            == asset_packager.RECOVERY_ZIP_SHA256
        )
        check(
            manifest["files"]["compat.ext4"]
            == hashlib.sha256(b"owned compatibility").hexdigest()
        )
        check("manifest.json" not in manifest["files"])

        written = asset_packager.write_asset_manifest(root)
        check(written == manifest)
        archive_path = root.parent / (root.name + "-bundle.tar.gz")
        archive = asset_packager.create_archive(root, archive_path)
        with tarfile.open(archive, "r:gz") as tar:
            names = set(tar.getnames())
        check(
            "gbrunch-external-lab-kit/manifest.json" in names
            and "gbrunch-external-lab-kit/compat.ext4" in names
        )
        archive.unlink()

        stale_output = root / "stale-output"
        stale_output.mkdir()
        (stale_output / "old.bin").write_bytes(b"stale")
        reset = asset_packager.reset_output_directory(stale_output)
        check(reset.is_dir() and not (reset / "old.bin").exists())


verify_external_lab_asset_manifest_and_archive()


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


verify_macos_standalone_usb_guards()


def verify_standalone_asset_builder():
    import gzip
    import build_standalone_assets as asset_builder

    with tempfile.TemporaryDirectory(prefix="gbrunch-standalone-assets-") as td:
        root = pathlib.Path(td)
        native = root / "build/native-assets"
        native.mkdir(parents=True)
        (native / "native-assets.json").write_text(
            json.dumps(
                {
                    "cmdline": "console=ttyS0 drm.debug=0x1e",
                    "files": {},
                }
            )
        )
        (native / "asset.bin").write_bytes(b"native asset")
        compat = root / "build/compat-wifi-v7/compat.ext4"
        compat.parent.mkdir(parents=True)
        compat.write_bytes(b"compat filesystem")
        base_initrd = root / "build/gbrunch-compat-v7-kit/initrd.gz"
        base_initrd.parent.mkdir(parents=True)
        base_initrd.write_bytes(gzip.compress(b"base-initrd", mtime=0))
        modules = root / "build/local-tool-vm/modules.json"
        modules.parent.mkdir(parents=True)
        modules.write_text('{"modules": []}')

        tools_dir = root / "tools"
        tools_dir.mkdir()
        (tools_dir / "native_vendor_in_vm.py").write_text("print('builder')\n")
        (tools_dir / "graphics_client_domains.json").write_text("{}\n")
        (tools_dir / "googlebook_boot_menu.py").write_text("def render(): pass\n")
        (tools_dir / "build_standalone_assets.py").write_text("# builder source\n")

        output = asset_builder.build_standalone_assets(root, root / "out")
        check((output / "asset.bin").read_bytes() == b"native asset")
        check((output / "compat.ext4").read_bytes() == b"compat filesystem")
        check((output / "googlebook_boot_menu.py").is_file())
        check((output / "rebuild-source" / "build_standalone_assets.py").is_file())

        initrd = gzip.decompress((output / "tool-initrd.gz").read_bytes())
        for name in (
            b"init\0",
            b"payload/native_vendor_in_vm.py\0",
            b"payload/graphics_client_domains.json\0",
            b"payload/modules.json\0",
            b"TRAILER!!!\0",
        ):
            check(name in initrd, "Standalone initrd omitted " + repr(name))

        provenance = json.loads(
            (output / "standalone-runtime-provenance.json").read_text()
        )
        check(len(provenance["base_v7_initrd_sha256"]) == 64)
        manifest = json.loads((output / "native-assets.json").read_text())
        check(manifest["cmdline"] == "console=ttyS0 drm.debug=0")
        check("asset.bin" in manifest["files"])
        check(
            manifest["files"]["asset.bin"]
            == hashlib.sha256(b"native asset").hexdigest()
        )

        stale = output / "stale-from-previous-run.bin"
        stale.write_bytes(b"stale")
        asset_builder.build_standalone_assets(root, output)
        check(not stale.exists(), "Standalone output retained a stale file")


verify_standalone_asset_builder()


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


verify_standalone_source_and_installer_payload_guards()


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


verify_standalone_usb_gpt_builder()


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


verify_standalone_usb_write_transaction()


def verify_installer_plan_policy_helpers():
    source_parts = []
    for name in sorted(m.EXPECTED):
        source_parts.append(
            {
                "name": name,
                "guid": m.SOURCE_GUIDS.get(name, str(uuid.uuid4())),
                "offset": 0,
                "bytes": 1,
                "attributes": 0,
                "type_guid": "0fc63daf-8483-4772-8e79-3d69d8477de4",
            }
        )
    compatibility = next(
        partition for partition in source_parts
        if partition["name"] == "GBRUNCH"
    )
    compatibility["bytes"] = 64 * m.MiB
    source_layout = {"parts": source_parts}

    original_sha_range = m.sha_range
    m.sha_range = lambda path, offset, size: m.COMPAT_HASH
    try:
        indexed = m._inspect_source_profile("unused-source", source_layout)
        check(set(indexed) == m.EXPECTED)

        for mutate, message in (
            (
                lambda parts: parts.pop(),
                "incomplete source profile",
            ),
            (
                lambda parts: next(
                    part for part in parts if part["name"] == "GBRUNCH"
                ).update(guid=str(uuid.uuid4())),
                "invalid compatibility GUID",
            ),
            (
                lambda parts: next(
                    part for part in parts if part["name"] == "GBRUNCH"
                ).update(bytes=32 * m.MiB),
                "invalid compatibility partition size",
            ),
        ):
            modified = [dict(part) for part in source_parts]
            mutate(modified)
            try:
                m._inspect_source_profile("unused-source", {"parts": modified})
            except ValueError:
                pass
            else:
                raise AssertionError("Accepted " + message)

        m.sha_range = lambda path, offset, size: "not-the-pinned-hash"
        try:
            m._inspect_source_profile("unused-source", source_layout)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted an unverified V7 compatibility image")
    finally:
        m.sha_range = original_sha_range

    with tempfile.TemporaryDirectory(prefix="gbrunch-window-target-") as td:
        target_path = pathlib.Path(td) / "target.raw"
        target_path.write_bytes(bytes(2 * m.MiB))
        windows_guid = str(uuid.uuid4())
        target_parts = [
            {
                "name": "WINDOWS-ESP",
                "type_guid": m.ESP,
                "guid": str(uuid.uuid4()),
                "offset": 0,
                "bytes": m.MiB,
            },
            {
                "name": "Windows",
                "type_guid": m.BASIC,
                "guid": windows_guid,
                "offset": m.MiB,
                "bytes": m.MiB,
            },
        ]
        with target_path.open("r+b") as stream:
            stream.seek(m.MiB + 3)
            stream.write(b"NTFS    ")
        check(
            m._inspect_windows_target(target_path, {"parts": target_parts})
            == [windows_guid]
        )

        with target_path.open("r+b") as stream:
            stream.seek(m.MiB + 3)
            stream.write(b"-FVE-FS-")
        try:
            m._inspect_windows_target(target_path, {"parts": target_parts})
        except ValueError as exc:
            check("BitLocker" in str(exc))
        else:
            raise AssertionError("Accepted a BitLocker-protected Windows volume")

        with target_path.open("r+b") as stream:
            stream.seek(m.MiB + 3)
            stream.write(b"FAT     ")
        try:
            m._inspect_windows_target(target_path, {"parts": target_parts})
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted a destination without NTFS Windows")

        occupied = [dict(part) for part in target_parts]
        occupied.append(
            {
                "name": "GBRUNCH",
                "type_guid": m.BASIC,
                "guid": str(uuid.uuid4()),
                "offset": 0,
                "bytes": 512,
            }
        )
        try:
            m._inspect_windows_target(target_path, {"parts": occupied})
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted an existing GBRUNCH target partition")

    for size in (16, 32, 48, 64):
        m._validate_userdata_size(size, fixture=False)
    try:
        m._validate_userdata_size(0, fixture=False)
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted live userdata size zero")
    m._validate_userdata_size(0, fixture=True)


verify_installer_plan_policy_helpers()


def verify_installer_apply_rechecks_os_profile():
    with tempfile.TemporaryDirectory(prefix="gbrunch-apply-preflight-") as td:
        root = pathlib.Path(td)
        source_path = root / "source.raw"
        target_path = root / "target.raw"
        source_path.write_bytes(bytes(2 * m.MiB))
        target_path.write_bytes(bytes(2 * m.MiB))

        source_parts = []
        for name in sorted(m.EXPECTED):
            source_parts.append(
                {
                    "name": name,
                    "guid": m.SOURCE_GUIDS.get(name, str(uuid.uuid4())),
                    "offset": 0,
                    "bytes": 1,
                    "attributes": 0,
                    "type_guid": m.BASIC,
                }
            )
        compatibility = next(
            part for part in source_parts if part["name"] == "GBRUNCH"
        )
        compatibility["bytes"] = 64 * m.MiB

        windows_guid = str(uuid.uuid4())
        target_parts = [
            {
                "name": "Windows-ESP",
                "type_guid": m.ESP,
                "guid": str(uuid.uuid4()),
                "offset": 0,
                "bytes": m.MiB,
            },
            {
                "name": "Windows",
                "type_guid": m.BASIC,
                "guid": windows_guid,
                "offset": m.MiB,
                "bytes": m.MiB,
            },
        ]
        with target_path.open("r+b") as stream:
            stream.seek(m.MiB + 3)
            stream.write(b"NTFS    ")

        source_layout = {"hash": "source-gpt", "parts": source_parts}
        target_layout = {"hash": "target-gpt", "parts": target_parts}
        source_identity = {
            "path": str(source_path),
            "bytes": source_path.stat().st_size,
            "inode": source_path.stat().st_ino,
            "device": source_path.stat().st_dev,
            "serial": "FILE-FIXTURE",
        }
        target_identity = {
            "path": str(target_path),
            "bytes": target_path.stat().st_size,
            "inode": target_path.stat().st_ino,
            "device": target_path.stat().st_dev,
            "serial": "FILE-FIXTURE",
        }
        plan = {
            "source": source_identity,
            "target": target_identity,
            "source_gpt_sha256": source_layout["hash"],
            "target_gpt_sha256": target_layout["hash"],
            "windows_guids": [windows_guid],
        }

        original_identity = m.identity
        original_read_layout = m.read_layout
        original_sha_range = m.sha_range
        original_validate_plan_layout = m.validate_plan_layout
        m.identity = lambda path, fixture: (
            source_identity if str(path) == str(source_path) else target_identity
        )
        m.read_layout = lambda path: (
            source_layout if str(path) == str(source_path) else target_layout
        )
        m.sha_range = lambda path, offset, size: m.COMPAT_HASH
        m.validate_plan_layout = lambda *args: None
        try:
            result = m._inspect_apply_disks(
                plan,
                str(source_path),
                str(target_path),
                fixture=True,
            )
            check(result == (source_layout, target_layout))

            compatibility["guid"] = str(uuid.uuid4())
            try:
                m._inspect_apply_disks(
                    plan,
                    str(source_path),
                    str(target_path),
                    fixture=True,
                )
            except ValueError as exc:
                check("compatibility GUID" in str(exc))
            else:
                raise AssertionError("Apply accepted an unexpected source profile")
            compatibility["guid"] = m.SOURCE_GUIDS["GBRUNCH"]

            with target_path.open("r+b") as stream:
                stream.seek(m.MiB + 3)
                stream.write(b"-FVE-FS-")
            try:
                m._inspect_apply_disks(
                    plan,
                    str(source_path),
                    str(target_path),
                    fixture=True,
                )
            except ValueError as exc:
                check("BitLocker" in str(exc))
            else:
                raise AssertionError("Apply accepted a newly BitLocker-protected target")

            with target_path.open("r+b") as stream:
                stream.seek(m.MiB + 3)
                stream.write(b"NTFS    ")
            plan["windows_guids"] = [str(uuid.uuid4())]
            try:
                m._inspect_apply_disks(
                    plan,
                    str(source_path),
                    str(target_path),
                    fixture=True,
                )
            except ValueError as exc:
                check("Windows partition identity" in str(exc))
            else:
                raise AssertionError("Apply accepted a changed Windows partition identity")
        finally:
            m.identity = original_identity
            m.read_layout = original_read_layout
            m.sha_range = original_sha_range
            m.validate_plan_layout = original_validate_plan_layout


verify_installer_apply_rechecks_os_profile()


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


verify_installer_console_disk_filter()


def verify_installer_apply_helpers():
    with tempfile.TemporaryDirectory(prefix="gbrunch-apply-helper-") as td:
        root = pathlib.Path(td)
        plan = {
            "source": {"path": str(root / "source.raw")},
            "target": {"path": str(root / "target.raw")},
            "fixture": True,
        }
        plan["plan_sha256"] = m.digest(plan)

        log = root / "confirmed-install"
        source, target = m._validate_apply_request(
            plan,
            log,
            "INSTALL " + plan["plan_sha256"][:12],
            fixture=True,
        )
        check(source == plan["source"]["path"])
        check(target == plan["target"]["path"])
        check(log.is_dir())
        check(json.loads((log / "plan.json").read_text()) == plan)

        rejected_log = root / "rejected-install"
        try:
            m._validate_apply_request(
                plan,
                rejected_log,
                "INSTALL wrong-confirmation",
                fixture=True,
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Mismatched installation confirmation was accepted")
        check(not rejected_log.exists())

        asset_directory = root / "custom-installer-assets"
        preparation_log = root / "preparation"
        preparation_log.mkdir()
        observed = {}
        original_prepare = m.prepare_payloads

        def fake_prepare(plan_arg, log_arg, assets_arg, layout_arg):
            observed["plan"] = plan_arg
            observed["log"] = log_arg
            observed["assets"] = assets_arg
            observed["layout"] = layout_arg
            return {"EFI-SYSTEM": root / "prepared-efi.fat"}

        m.prepare_payloads = fake_prepare
        source_layout = {"parts": []}
        try:
            payloads, state = m._prepare_apply_payloads(
                plan,
                preparation_log,
                asset_directory,
                source_layout,
            )
        finally:
            m.prepare_payloads = original_prepare

        check(observed["plan"] is plan)
        check(observed["log"] == preparation_log)
        check(observed["assets"] == asset_directory)
        check(observed["layout"] is source_layout)
        check(payloads["EFI-SYSTEM"] == root / "prepared-efi.fat")
        check(state["phase"] == "preparing boot files")
        check(json.loads((preparation_log / "status.json").read_text()) == state)

    with tempfile.TemporaryDirectory(prefix="gbrunch-payload-cleanup-") as td:
        root = pathlib.Path(td)
        source_path = root / "source.raw"
        source_path.write_bytes(b"source" * 128)
        workspace = root / "prepared-workspace"
        workspace.mkdir()
        observed = {}
        original_mkdtemp = m.tempfile.mkdtemp
        original_check_output = m.subprocess.check_output

        def make_workspace(**kwargs):
            return str(workspace)

        def fail_payload_command(*args, **kwargs):
            raise RuntimeError("injected EFI preparation failure")

        m.tempfile.mkdtemp = make_workspace
        m.subprocess.check_output = fail_payload_command
        try:
            try:
                m.prepare_payloads(
                    {
                        "source": {"path": str(source_path)},
                        "fixture": True,
                        "new_partitions": [
                            {
                                "source_name": "EFI-SYSTEM",
                                "source_offset": 0,
                                "source_bytes": 512,
                                "bytes": 512,
                            },
                            {
                                "source_name": "boot_a",
                                "guid": "11111111-2222-4333-8444-555555555555",
                            },
                            {
                                "source_name": "GBLOG",
                                "bytes": 1024 * 1024,
                            },
                        ],
                    },
                    root,
                    root,
                    {
                        "parts": [
                            {
                                "name": "boot_a",
                                "guid": "11111111-2222-4333-8444-555555555555",
                            }
                        ],
                    },
                )
            except RuntimeError as exc:
                check("injected EFI preparation failure" in str(exc))
            else:
                raise AssertionError("EFI preparation failure was not propagated")
        finally:
            m.tempfile.mkdtemp = original_mkdtemp
            m.subprocess.check_output = original_check_output
        check(not workspace.exists(), "Failed EFI preparation leaked its workspace")

    with tempfile.TemporaryDirectory(prefix="gbrunch-payload-cleanup-success-") as td:
        workspace = pathlib.Path(td) / "images"
        workspace.mkdir()
        efi_image = workspace / "efi.fat"
        log_image = workspace / "log.fat"
        efi_image.write_bytes(b"efi")
        log_image.write_bytes(b"log")
        m._cleanup_payloads({"EFI-SYSTEM": efi_image, "GBLOG": log_image})
        check(not workspace.exists(), "Prepared payload workspace was not removed")

    boot_output = (
        "BootCurrent: 0001\n"
        "Boot0001* Windows Boot Manager\n"
        "Boot000A  GBRUNCH\n"
        "BootOrder: 0001,000A\n"
    )
    check(m._boot_order(boot_output) == "0001,000A")
    check(m._boot_entry_ids(boot_output) == {"0001", "000A"})


verify_installer_apply_helpers()


def verify_native_builder_mbr_update():
    original = bytearray(512)
    original[450] = 0xEE
    original[510:512] = b"\x55\xaa"
    original_snapshot = bytes(original)

    last_lba = 0x12345678
    updated = native_builder._protective_mbr_with_disk_size(
        original,
        last_lba,
    )
    check(bytes(original) == original_snapshot)
    check(updated[458:462] == last_lba.to_bytes(4, "little"))
    check(updated[:458] == original[:458])
    check(updated[462:] == original[462:])

    saturated = native_builder._protective_mbr_with_disk_size(
        original,
        0x1_0000_0000,
    )
    check(
        saturated[458:462] == (0xFFFFFFFF).to_bytes(4, "little")
    )

    invalid = bytearray(original)
    invalid[450] = 0
    try:
        native_builder._protective_mbr_with_disk_size(invalid, last_lba)
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid protective MBR was accepted")


verify_native_builder_mbr_update()


def verify_hp_diagnostic_module_closure():
    import lzma

    with tempfile.TemporaryDirectory(prefix="gbrunch-module-closure-") as td:
        root = pathlib.Path(td)
        module_index = {}
        for name in ("dep", "core", "usb"):
            path = root / (name + ".ko.xz")
            path.write_bytes(lzma.compress(name.encode()))
            module_index[name] = path

        original_reader = hp_builder.read_module_info

        def fixture_modinfo(module_bytes):
            module_name = module_bytes.decode()
            dependencies = {"dep": "", "core": "dep", "usb": "core"}
            return ["depends=" + dependencies[module_name]]

        hp_builder.read_module_info = fixture_modinfo
        try:
            selected, load_order = hp_builder.select_module_closure(
                ["core"],
                module_index,
            )
            check(load_order == ["dep", "core"])
            selected, load_order = hp_builder.select_module_closure(
                ["usb"],
                module_index,
                selected,
                load_order,
            )
        finally:
            hp_builder.read_module_info = original_reader

        check(load_order == ["dep", "core", "usb"])
        check(set(selected) == {"dep", "core", "usb"})
        check(selected["dep"][0] == "dep.ko")


verify_hp_diagnostic_module_closure()


def verify_installer_usb_gpt_image():
    with tempfile.TemporaryDirectory(prefix="gbrunch-installer-gpt-") as td:
        root = pathlib.Path(td)
        efi_payload = root / "efi.fat"
        log_payload = root / "logs.fat"
        efi_bytes = b"E" * (1 << 20)
        log_bytes = b"L" * (1 << 20)
        efi_payload.write_bytes(efi_bytes)
        log_payload.write_bytes(log_bytes)

        partitions = [
            {
                "name": "GBINSTALL_E",
                "guid": "4fe080cf-cb3e-4bd2-96f8-944140950d72",
                "type": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
                "offset": 1 << 20,
                "bytes": 1 << 20,
                "file": str(efi_payload),
            },
            {
                "name": "GBINSTALL",
                "guid": "3718f757-a9fb-4556-a10d-a7907eafda47",
                "type": "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7",
                "offset": 3 << 20,
                "bytes": 1 << 20,
                "file": str(log_payload),
            },
        ]
        image = root / "installer.raw"
        installer_builder.gpt_image(image, partitions, 8 << 20)
        layout = disk.read_layout(image)

        check(
            [part["name"] for part in layout["parts"]]
            == ["GBINSTALL_E", "GBINSTALL"]
        )
        check(layout["parts"][0]["offset"] == 1 << 20)
        check(layout["parts"][1]["offset"] == 3 << 20)
        check(image.stat().st_size == 8 << 20)
        with image.open("rb") as stream:
            stream.seek(1 << 20)
            check(stream.read(len(efi_bytes)) == efi_bytes)
            stream.seek(3 << 20)
            check(stream.read(len(log_bytes)) == log_bytes)


verify_installer_usb_gpt_image()


def verify_external_ssd_target_validation():
    mib = external_updater.MiB
    partitions = [
        {
            "name": "GBRUNCH",
            "guid": external_updater.BASE_GUIDS["GBRUNCH"],
            "offset": 1 * mib,
            "bytes": 64 * mib,
        },
        {
            "name": "GBVENDOR",
            "guid": external_updater.BASE_GUIDS["GBVENDOR"],
            "offset": 65 * mib,
            "bytes": 16 * mib,
        },
        {
            "name": "GBLOG",
            "guid": external_updater.LOG_GUID,
            "offset": 81 * mib,
            "bytes": 256 * mib,
        },
    ]
    result = {
        "partitions": partitions,
        "source_ssd_readonly": True,
        "graphics_av_checks_passed": True,
    }

    version_7 = external_updater.validate_targets(
        result,
        64 * mib,
        8 * mib,
        7,
    )
    check(list(version_7) == ["GBRUNCH", "GBVENDOR", "GBLOG"])

    version_5 = external_updater.validate_targets(
        result,
        64 * mib,
        8 * mib,
        5,
    )
    check(list(version_5) == ["GBRUNCH", "GBVENDOR"])

    overlapping = dict(result)
    overlapping["partitions"] = [dict(part) for part in partitions]
    overlapping["partitions"][1]["offset"] = 64 * mib
    try:
        external_updater.validate_targets(
            overlapping,
            64 * mib,
            8 * mib,
            7,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Overlapping update partitions were accepted")

    bad_log_geometry = dict(result)
    bad_log_geometry["partitions"] = [dict(part) for part in partitions]
    bad_log_geometry["partitions"][2]["bytes"] = 128 * mib
    try:
        external_updater.validate_targets(
            bad_log_geometry,
            64 * mib,
            8 * mib,
            7,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Unexpected GBLOG geometry was accepted")


verify_external_ssd_target_validation()


def verify_compat_probe_gpt_extension():
    with tempfile.TemporaryDirectory(prefix="gbrunch-compat-extension-") as td:
        root = pathlib.Path(td)
        base = root / "recovery.raw"
        filesystem = root / "compat.ext4"
        make_gpt_fixture(base, 128)
        filesystem.write_bytes(b"C" * (1 << 20))

        extension = compat_probe_builder.create_gpt_extension(base, filesystem)
        check(extension["partition"]["name"] == "GBRUNCH")
        check(extension["partition"]["offset"] == base.stat().st_size)
        check(extension["partition"]["bytes"] == filesystem.stat().st_size)

        updated_image = root / "recovery-view.raw"
        shutil.copyfile(base, updated_image)
        with updated_image.open("r+b") as image:
            image.truncate(extension["disk_bytes"])
            image.seek(0)
            image.write(extension["mbr"])
            image.seek(512)
            image.write(extension["primary_header"])
            image.seek(extension["table_lba"] * 512)
            image.write(extension["table"])
            image.seek(
                (extension["last_lba"] - extension["table_sectors"]) * 512
            )
            image.write(extension["table"])
            image.seek(extension["last_lba"] * 512)
            image.write(extension["backup_header"])
            image.seek(extension["partition"]["offset"])
            image.write(filesystem.read_bytes())

        updated_layout = disk.read_layout(updated_image)
        check([part["name"] for part in updated_layout["parts"]] == ["GBRUNCH"])
        check(updated_layout["parts"][0]["guid"] == extension["partition"]["guid"])
        check(updated_layout["parts"][0]["bytes"] == filesystem.stat().st_size)
        check(disk.read_layout(base)["parts"] == [])
        with updated_image.open("rb") as image:
            image.seek(extension["partition"]["offset"])
            check(image.read(filesystem.stat().st_size) == filesystem.read_bytes())


check(inspect_recovery.gpt is disk.gpt, "Recovery inspector does not use the shared GPT parser")
check(m.read_layout is disk.read_layout, "Installer does not re-export the shared GPT snapshot reader")
check(m.gpt_payload is disk.gpt_payload, "Installer GPT writer facade differs from the shared writer")
check(m.next_free_gpt_index is disk.next_free_gpt_index, "Installer GPT allocator facade differs from the shared allocator")

def verify_disk_layer_dependency_direction():
    import ast

    def imported_modules(relative):
        tree=ast.parse((ROOT/relative).read_text(),filename=relative)
        result=set()
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):
                result.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node,ast.ImportFrom) and node.module:
                result.add(node.module.split(".")[0])
        return result

    disk_imports=imported_modules("tools/disk_layout.py")
    inspector_imports=imported_modules("tools/inspect_recovery.py")
    installer_imports=imported_modules("tools/dualboot_installer.py")

    def imported_from(relative, module_name):
        tree=ast.parse((ROOT/relative).read_text(),filename=relative)
        names=set()
        for node in ast.walk(tree):
            if isinstance(node,ast.ImportFrom) and node.module == module_name:
                names.update(alias.name for alias in node.names)
        return names

    assembler_disk_names=imported_from("tools/assemble_native_android.py","disk_layout")
    assembler_inspector_names=imported_from("tools/assemble_native_android.py","inspect_recovery")
    check("u32" in assembler_disk_names,
          "Native Android assembler must import integer readers from the GPT utility layer")
    check("u32" not in assembler_inspector_names,
          "Recovery inspector must not act as a pass-through for GPT utility names")

    check(not (disk_imports & {
        "dualboot_installer","inspect_recovery","toolbox_source",
        "assemble_native_android","assemble_external_lab","build_vendor_view",
    }),"Low-level GPT layer depends on a workflow module")
    check("dualboot_installer" not in inspector_imports,
          "Recovery inspector must not import the installer")
    check("inspect_recovery" not in installer_imports,
          "Installer must not import the recovery inspector")

verify_disk_layer_dependency_direction()
check(m.next_free_gpt_index(bytearray(128*128),128)==1)
check(m.next_free_gpt_index(bytearray(128*128),128,reserved=(1,2))==3)
try:
 m.next_free_gpt_index(bytearray(128*128),128,reserved=range(1,129))
except ValueError:
 pass
else:
 raise AssertionError("Full GPT table did not fail closed")
with tempfile.TemporaryDirectory(prefix="gbrunch-sha-file-test-") as td:
 test_file=pathlib.Path(td)/"payload.bin"
 test_file.write_bytes(b"shared-file-hash-test"*4096)
 check(m.sha_file(test_file)==hashlib.sha256(test_file.read_bytes()).hexdigest())

def make_gpt_fixture(path,entry_count,hybrid=False,extra_sectors=0):
    entry_size=128
    entries=bytearray(entry_count*entry_size)
    table_sectors=len(entries)//512
    sectors=8192
    backup_lba=sectors-1
    backup_table_lba=backup_lba-table_sectors
    first_usable=2+table_sectors
    last_usable=backup_table_lba-1
    disk_guid=uuid.uuid4().bytes_le

    mbr=bytearray(512)
    mbr[446+4]=0xee
    struct.pack_into("<II",mbr,446+8,1,min(sectors-1,0xffffffff))
    if hybrid:
        mbr[462+4]=0x07
        struct.pack_into("<II",mbr,462+8,first_usable+1,8)
    mbr[510:512]=b"\x55\xaa"

    def header(current,backup,entries_lba):
        data=bytearray(512)
        data[:8]=b"EFI PART"
        struct.pack_into("<I",data,8,0x00010000)
        struct.pack_into("<I",data,12,92)
        struct.pack_into("<QQQQ",data,24,current,backup,first_usable,last_usable)
        data[56:72]=disk_guid
        struct.pack_into("<QIII",data,72,entries_lba,entry_count,entry_size,zlib.crc32(entries))
        struct.pack_into("<I",data,16,0)
        struct.pack_into("<I",data,16,zlib.crc32(data[:92]))
        return data

    primary=header(1,backup_lba,2)
    backup=header(backup_lba,1,backup_table_lba)
    with path.open("wb") as image:
        image.truncate((sectors+extra_sectors)*512)
        image.seek(0);image.write(mbr)
        image.seek(512);image.write(primary)
        image.seek(1024);image.write(entries)
        image.seek(backup_table_lba*512);image.write(entries)
        image.seek(backup_lba*512);image.write(backup)


def verify_shared_gpt_layout():
    for count in (128,248):
        with tempfile.TemporaryDirectory(prefix="gbrunch-gpt-fixture-") as td:
            image=pathlib.Path(td)/"disk.raw"
            make_gpt_fixture(image,count)
            parsed=m.read_layout(image,allowed_entry_counts=(128,248))
            check(parsed["table_sectors"]==count*128//512)
            check(parsed["backup"]==8191)
            check(parsed["tail"][:len(parsed["table"])]==parsed["table"])

            make_gpt_fixture(image,count,hybrid=True)
            try:
                m.read_layout(image,allowed_entry_counts=(128,248))
            except ValueError:
                pass
            else:
                raise AssertionError("Hybrid MBR passed the strict internal-disk policy")
            relaxed=m.read_layout(
                image,allowed_entry_counts=(128,248),allow_hybrid_mbr=True
            )
            check(relaxed["table_sectors"]==count*128//512)

            if count==128:
                make_gpt_fixture(image,count,extra_sectors=8192)
                try:
                    m.read_layout(image,allowed_entry_counts=(128,248))
                except ValueError:
                    pass
                else:
                    raise AssertionError("ISO GPT backup at image end was accepted as whole-disk GPT")
                iso_layout=m.read_layout(
                    image,allowed_entry_counts=(128,248),require_backup_at_end=False
                )
                check(iso_layout["backup"]==8191)
                expanded=m.gpt_payload(
                    iso_layout,
                    [dict(index=1,type_guid="0fc63daf-8483-4772-8e79-3d69d8477de4",
                          guid=str(uuid.uuid4()),offset=1<<20,bytes=1<<20,
                          attributes=0,name="GBWORK")],
                    disk_bytes=(8192+8192)*512,
                )
                _,primary,backup=expanded
                new_last=8192+8192-1
                check(struct.unpack_from("<Q",primary,32)[0]==new_last)
                check(struct.unpack_from("<Q",backup,72)[0]==new_last-iso_layout["table_sectors"])
                make_gpt_fixture(image,count)

verify_shared_gpt_layout()
verify_compat_probe_gpt_extension()


def verify_gpu_overlay_metadata_builders():
    with tempfile.TemporaryDirectory(prefix="gbrunch-gpu-overlay-") as td:
        root = pathlib.Path(td)
        stage = root / "stage"
        (stage / "modules").mkdir(parents=True)
        (stage / "firmware" / "i915").mkdir(parents=True)

        dependency_data = b"core module"
        gpu_data = b"gpu module"
        firmware_data = b"gpu firmware"
        (stage / "modules" / "core.ko").write_bytes(dependency_data)
        (stage / "modules" / "xe.ko").write_bytes(gpu_data)
        (stage / "firmware" / "i915" / "xe.bin").write_bytes(firmware_data)

        modules = [
            {
                "name": "core",
                "file": "core.ko",
                "source": "core.ko",
                "sha256": hashlib.sha256(dependency_data).hexdigest(),
            },
            {
                "name": "xe",
                "file": "xe.ko",
                "source": "xe.ko",
                "sha256": hashlib.sha256(gpu_data).hexdigest(),
            },
        ]
        inventory = [
            {"file": "core.ko", "modinfo": ["depends=", "alias=pci:core"]},
            {"file": "xe.ko", "modinfo": ["depends=core", "alias=pci:xe"]},
        ]
        module_entries, dependencies, aliases = (
            gpu_overlay_builder.collect_module_entries(
                modules,
                inventory,
                stage,
            )
        )
        check(module_entries["lib/modules/xe.ko"][1] == gpu_data)
        check(
            dependencies
            == [
                "/lib/modules/core.ko:",
                "/lib/modules/xe.ko: /lib/modules/core.ko",
            ]
        )
        check(
            aliases
            == [
                "alias pci:core core",
                "alias pci:xe xe",
            ]
        )

        firmware_manifest = [
            {
                "name": "i915/xe.bin",
                "sha256": hashlib.sha256(firmware_data).hexdigest(),
            }
        ]
        firmware_entries = gpu_overlay_builder.collect_firmware_entries(
            firmware_manifest,
            stage,
        )
        check(
            firmware_entries["lib/firmware/i915/xe.bin"][1]
            == firmware_data
        )

        metadata_entries = gpu_overlay_builder.build_module_metadata_entries(
            modules,
            dependencies,
            aliases,
            b"fstab-content",
        )
        check(
            metadata_entries["lib/modules/modules.load"][1]
            == b"core.ko\nxe.ko\n"
        )
        check(
            metadata_entries["lib/modules/modules.dep"][1]
            == b"/lib/modules/core.ko:\n/lib/modules/xe.ko: /lib/modules/core.ko\n"
        )
        check(
            metadata_entries[
                "first_stage_ramdisk/fstab.android-desktop"
            ][1]
            == b"fstab-content"
        )

        overlay = gpu_overlay_builder.assemble_overlay(
            {
                **module_entries,
                **firmware_entries,
                **metadata_entries,
            }
        )
        check(overlay.startswith(b"070701"))
        check(b"TRAILER!!!" in overlay)

        bad_manifest = [dict(firmware_manifest[0])]
        bad_manifest[0]["sha256"] = "0" * 64
        try:
            gpu_overlay_builder.collect_firmware_entries(bad_manifest, stage)
        except ValueError:
            pass
        else:
            raise AssertionError("Firmware hash mismatch was accepted")


verify_gpu_overlay_metadata_builders()

def verify_vendor_builder_uses_shared_gpt_writer():
    import importlib.util
    builder_path=ROOT/"tools/build_vendor_view.py"
    spec=importlib.util.spec_from_file_location("gbrunch_vendor_builder",builder_path)
    builder=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    with tempfile.TemporaryDirectory(prefix="gbrunch-vendor-gpt-") as td:
        image=pathlib.Path(td)/"parent.raw"
        make_gpt_fixture(image,128)
        old=m.read_layout(image)
        vendor_start,backup_lba,mbr,header,table,backup,table_lba=builder.build_vendor_gpt(
            bytearray(old["mbr"]),bytearray(old["header"]),bytearray(old["table"]),
            2,128,128,2<<20,image.stat().st_size
        )
        new_entry=table[:128]
        first,last=struct.unpack_from("<QQ",new_entry,32)
        table_sectors=len(table)//512
        check(first==vendor_start)
        check(last>=first)
        check(struct.unpack_from("<Q",header,48)[0]==last)
        check(backup_lba==last+table_sectors+1)
        check(struct.unpack_from("<Q",backup,72)[0]==backup_lba-table_sectors)
        header_copy=bytearray(header[:struct.unpack_from("<I",header,12)[0]])
        stored_header_crc=struct.unpack_from("<I",header,16)[0]
        header_copy[16:20]=bytes(4)
        check(zlib.crc32(header_copy)==stored_header_crc)
        check(zlib.crc32(table)==struct.unpack_from("<I",header,88)[0])
        check(struct.unpack_from("<I",mbr,458)[0]==backup_lba)

verify_vendor_builder_uses_shared_gpt_writer()

def verify_external_lab_partition_append():
    import assemble_external_lab

    with tempfile.TemporaryDirectory(prefix="gbrunch-external-gpt-") as td:
        image=pathlib.Path(td)/"source.raw"
        make_gpt_fixture(image,128)
        layout=m.read_layout(image)
        offset=4<<20
        size=1<<20
        result=assemble_external_lab.append_gpt_partition(
            layout,"GBRUNCH","0fc63daf-8483-4772-8e79-3d69d8477de4",
            "4ab7c001-7400-4bab-b412-43cbd52b9fb1",offset,size
        )
        check(result["first_lba"]==offset//512)
        check(result["last_lba"]==(offset+size)//512-1)
        check(result["backup_lba"]==result["last_lba"]+len(result["table"])//512+1)
        check(result["backup_table_lba"]==result["backup_lba"]-len(result["table"])//512)
        check(struct.unpack_from("<I",result["mbr"],458)[0]==result["backup_lba"])
        check(zlib.crc32(result["table"])==struct.unpack_from("<I",result["header"],88)[0])
        backup_copy=bytearray(result["backup_header"][:92])
        crc=struct.unpack_from("<I",backup_copy,16)[0]
        backup_copy[16:20]=bytes(4)
        check(zlib.crc32(backup_copy)==crc)

verify_external_lab_partition_append()


def verify_external_lab_kernel_command_line():
    import assemble_external_lab

    vbmeta = bytearray(512)
    partitions = {"boot_a": {"guid": "11111111-2222-4333-8444-555555555555"}}
    command_line = assemble_external_lab.build_kernel_command_line(
        partitions,
        bytes(vbmeta),
    )
    check("androidboot.vbmeta.size=256" in command_line)
    check(
        "androidboot.boot_part_uuid=" + partitions["boot_a"]["guid"]
        in command_line
    )
    check(
        "androidboot.vbmeta.digest="
        + hashlib.sha256(vbmeta[:256]).hexdigest()
        in command_line
    )

    invalid_vbmeta = bytearray(256)
    struct.pack_into(">Q", invalid_vbmeta, 12, 1024)
    try:
        assemble_external_lab.build_kernel_command_line(
            partitions,
            bytes(invalid_vbmeta),
        )
    except ValueError:
        pass
    else:
        raise AssertionError("vbmeta declared size beyond its partition was accepted")


verify_external_lab_kernel_command_line()


def verify_build_scripts_are_import_safe():
    import importlib.util
    import tempfile
    scripts = [
        ROOT / "tools/disk_layout.py",
        ROOT / "tools/build_vendor_view.py",
        ROOT / "tools/prepare_cuttlefish.py",
        ROOT / "tools/stage_security.py",
        ROOT / "tools/prepare_recovery.py",
        ROOT / "tools/prepare_standalone_guest.py",
        ROOT / "tools/build_standalone_assets.py",
        ROOT / "tools/prepare_standalone_usb_macos.py",
        ROOT / "tools/prepare_external_lab_assets.py",
        ROOT / "tools/prepare_native_assets.py",
        ROOT / "tools/assemble_external_lab.py",
        ROOT / "tools/assemble_native_android.py",
        ROOT / "tools/build_hp_diagnostics.py",
        ROOT / "tools/build_installer_usb.py",
        ROOT / "tools/build_compat_probe.py",
        ROOT / "tools/update_external_ssd_macos.py",
        ROOT / "tools/prepare_native_android_gpu.py",
        ROOT / "tools/toolbox_source.py",
        ROOT / "tools/update_external_ssd_macos.py",
        ROOT / "tools/maintain_userdata_guest.py",
        ROOT / "tools/build_wifi_v7.py",
        ROOT / "tools/package_compat_update.py",
        ROOT / "tools/package_userdata.py",
        ROOT / "tools/package_installer.py",
        ROOT / "tools/bootstrap.py",
    ]
    for path in scripts:
        spec = importlib.util.spec_from_file_location("gbrunch_import_probe", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        entrypoint = {"toolbox_source.py": "local_source", "disk_layout.py": "gpt", "prepare_native_android_gpu.py": "build"}.get(path.name, "main")
        check(callable(getattr(module, entrypoint, None)),
              f"{path.name} has no {entrypoint}()")
 
verify_build_scripts_are_import_safe()

def verify_write_critical_files_do_not_use_assert():
    import ast

    critical = [
        "tools/disk_layout.py",
        "tools/inspect_recovery.py",
        "tools/prepare_recovery.py",
        "tools/dualboot_installer.py",
        "tools/update_external_ssd_macos.py",
        "tools/maintain_userdata_guest.py",
        "tools/assemble_native_android.py",
        "tools/assemble_external_lab.py",
        "tools/prepare_native_assets.py",
        "tools/prepare_cuttlefish.py",
        "tools/stage_security.py",
        "tools/maintain_external_ssd_macos.py",
        "tools/installer_console.py",
        "tools/toolbox_source.py",
        "toolkit/live/root/opt/gbrunch/storage.py",
        "toolkit/live/root/opt/gbrunch/trial.py",
    ]
    offenders = []
    for relative in critical:
        source = (ROOT / relative).read_text()
        tree = ast.parse(source, filename=relative)
        offenders.extend(
            f"{relative}:{node.lineno}"
            for node in ast.walk(tree)
            if isinstance(node, ast.Assert)
        )
    check(
        not offenders,
        "Optimizer-sensitive assert statements in write-critical code: "
        + ", ".join(offenders),
    )

verify_write_critical_files_do_not_use_assert()

def verify_userdata_gpt_payload():
    import maintain_userdata_guest

    entry_size=128
    table=bytearray(128*entry_size)
    parts=[]
    definitions=[
        ("userdata",maintain_userdata_guest.USER_GUID,14598275072,4336885760),
        ("GBRUNCH",maintain_userdata_guest.EXTRA_GUIDS["GBRUNCH"],20<<30,64<<20),
        ("GBVENDOR",maintain_userdata_guest.EXTRA_GUIDS["GBVENDOR"],21<<30,8<<30),
        ("GBLOG",maintain_userdata_guest.EXTRA_GUIDS["GBLOG"],29<<30,256<<20),
    ]
    for index,(name,guid,offset,size) in enumerate(definitions,1):
        entry=bytearray(entry_size)
        entry[:16]=uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le
        entry[16:32]=uuid.UUID(guid).bytes_le
        struct.pack_into("<QQQ",entry,32,offset//512,(offset+size)//512-1,0)
        encoded=name.encode("utf-16le")
        entry[56:56+len(encoded)]=encoded
        table[(index-1)*entry_size:index*entry_size]=entry
        parts.append(dict(index=index,name=name,guid=guid,offset=offset,bytes=size))

    last_lba=(128<<30)//512-1
    header=bytearray(512)
    header[:8]=b"EFI PART"
    struct.pack_into("<I",header,8,0x00010000)
    struct.pack_into("<I",header,12,92)
    struct.pack_into("<QQQQ",header,24,1,last_lba,34,last_lba-33)
    header[56:72]=uuid.uuid4().bytes_le
    struct.pack_into("<QIII",header,72,2,128,128,zlib.crc32(table))
    struct.pack_into("<I",header,16,0)
    struct.pack_into("<I",header,16,zlib.crc32(header[:92]))
    mbr=bytearray(512)
    mbr[450]=0xEE
    mbr[510:512]=b"\x55\xaa"

    start=40<<30
    size=64<<30
    new_table,new_header,backup,new_mbr,sectors=maintain_userdata_guest.build_userdata_gpt(
        parts,parts[0],mbr,header,table,last_lba,start,size
    )
    check(new_table[128:]==table[128:],"Non-userdata GPT entries changed.")
    check(struct.unpack_from("<QQ",new_table,32)==(start//512,(start+size)//512-1))
    check(struct.unpack_from("<Q",new_header,48)[0]==last_lba-sectors-1)
    check(struct.unpack_from("<I",new_mbr,458)[0]==last_lba)

    header_copy=bytearray(new_header[:92])
    header_crc=struct.unpack_from("<I",header_copy,16)[0]
    header_copy[16:20]=bytes(4)
    check(zlib.crc32(header_copy)==header_crc,"New primary GPT header CRC mismatch.")
    check(zlib.crc32(new_table)==struct.unpack_from("<I",new_header,88)[0],
          "New primary GPT table CRC mismatch.")

    backup_copy=bytearray(backup[:92])
    backup_crc=struct.unpack_from("<I",backup_copy,16)[0]
    backup_copy[16:20]=bytes(4)
    check(zlib.crc32(backup_copy)==backup_crc,"New backup GPT header CRC mismatch.")
    check(struct.unpack_from("<Q",backup,72)[0]==last_lba-sectors,
          "New backup GPT table LBA mismatch.")

verify_userdata_gpt_payload()

def verify_sparse_super_reader():
    import prepare_cuttlefish

    def chunk(kind, data, blocks):
        return struct.pack("<HHII",kind,0,blocks,12+len(data))+data

    raw=b"abcd"
    fill=b"WXYZ"
    image_bytes=(
        struct.pack("<IHHHHIIII",0xED26FF3A,1,0,28,12,4,3,3,0)
        +chunk(0xCAC1,raw,1)
        +chunk(0xCAC2,fill,1)
        +chunk(0xCAC3,b"",1)
    )
    with tempfile.TemporaryDirectory(prefix="gbrunch-sparse-super-") as td:
        image=pathlib.Path(td)/"super.sparse"
        image.write_bytes(image_bytes)
        chunks=prepare_cuttlefish.read_sparse_super(image)
        with image.open("rb") as stream:
            sparse=prepare_cuttlefish.SparseSuper(stream,chunks)
            check(sparse.read(12)==b"abcdWXYZ"+bytes(4))
            sparse.seek(4)
            check(sparse.read(4)==b"WXYZ")

        malformed=bytearray(image_bytes)
        struct.pack_into("<I",malformed,28+8,12)
        image.write_bytes(malformed)
        try:
            prepare_cuttlefish.read_sparse_super(image)
        except ValueError:
            pass
        else:
            raise AssertionError("Malformed RAW sparse chunk was accepted")

verify_sparse_super_reader()

if '--helpers-only' in sys.argv:
 print('GBRUNCH_CORE_HELPERS_PASS')
 raise SystemExit(0)
assert pathlib.Path('/sys/class/dmi/id/sys_vendor').read_text().strip()=='QEMU'
target='/dev/nvme0n1';meta=m.identity(target);assert meta['serial']=='GBRUNCH_TEST_BLOCK' and meta['bytes']==64*m.GiB
sources=[]
for p in pathlib.Path('/sys/class/block').glob('sd*'):
 if (p/'partition').exists():continue
 try:
  path='/dev/'+p.name;by={x['name']:x for x in m.read_layout(path)['parts']}
  if all(by.get(n,{}).get('guid')==g for n,g in m.SOURCE_GUIDS.items()):sources.append(path)
 except (OSError,ValueError,AssertionError):pass
assert len(sources)==1;source=sources[0]
before=m.read_layout(target);hashes={p['guid']:m.sha_range(target,p['offset'],p['bytes']) for p in before['parts']};source_hash=m.sha_range(source,0,m.capacity(source))
plan=m.make_plan(source,target,32);state=m.apply_plan(plan,pathlib.Path('/work/block-install'),pathlib.Path('/installer'),'INSTALL '+plan['plan_sha256'][:12])
assert state['uefi_entry_created'] and state['source_gpt_unchanged']
for p in before['parts']:assert m.sha_range(target,p['offset'],p['bytes'])==hashes[p['guid']]
assert m.sha_range(source,0,m.capacity(source))==source_hash
with open(source,'rb') as f:assert struct.unpack('I',fcntl.ioctl(f,0x125e,bytes(4)))[0]==1
layout=m.read_layout(target);user=next(p for p in layout['parts'] if p['name']=='userdata');assert user['bytes']==32*m.GiB
result=dict(passed=True,real_usb_block_source=True,real_nvme_block_destination=True,source_kernel_hash_guard_passed=True,source_unchanged=True,source_kernel_readonly_verified=True,windows_partition_bytes_unchanged=True,fresh_32gib_userdata_formatted_and_fsck_passed=True,production_uefi_registration_passed=True,scope='QEMU block devices: dummy Windows/system partitions; original kernel hash checked locally; no Android boot')
pathlib.Path('/work/block-result.json').write_text(json.dumps(result,indent=2)+'\n');print('INSTALLER_BLOCK_DEVICE_PASS',json.dumps(result),flush=True)
