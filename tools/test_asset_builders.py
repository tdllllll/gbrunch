#!/usr/bin/env python3
"""Fixture tests for local native, standalone and external-lab asset builders."""

import gzip
import hashlib
import json
import pathlib
import tarfile
import tempfile

import dualboot_installer as m
import prepare_native_android_gpu as gpu_overlay_builder


def check(condition, message="fixture assertion failed"):
    if not condition:
        raise AssertionError(message)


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

        preserved = output / "preserve-on-preflight-failure.bin"
        preserved.write_bytes(b"keep")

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
            preserved.exists(),
            "Failed HP evidence preflight should not clear the existing asset tree",
        )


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



def run_all():
    verify_native_asset_builder_stages()
    verify_external_lab_asset_manifest_and_archive()
    verify_standalone_asset_builder()
    verify_gpu_overlay_metadata_builders()
    verify_external_lab_kernel_command_line()


if __name__ == "__main__":
    run_all()
    print("GBRUNCH_ASSET_BUILDER_TESTS_PASS")
