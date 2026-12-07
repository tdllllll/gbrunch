#!/usr/bin/env python3
"""VM-only independent compatibility partition on a QCOW2 recovery view.

Original partition extents and bytes stay in the read-only backing image.
Not an external-drive installer; disables data encryption for diagnosis only.
"""
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess

from disk_layout import (
    gpt_payload,
    next_free_gpt_index,
    read_layout,
    require,
)


ROOT = pathlib.Path(__file__).resolve().parents[1]
MiB = 1 << 20
COMPAT_TYPE_GUID = "0fc63daf-8483-4772-8e79-3d69d8477de4"
COMPAT_PARTITION_GUID = "4ab7c001-7400-4bab-b412-43cbd52b9fb1"


EXCLUDED_INIT_FILES = {
    "gscutil.rc",
    "gscd.rc",
    "gscutil-executor.rc",
    "check_tpm_clear.rc",
    "desktop-trusty_security_vm_launcher.rc",
    "android.hardware.security.keymint-service.desktop_trusty_system_vm.rc",
    "android.hardware.gatekeeper-service.trusty.rc",
    "android.hardware.security.secretkeeper.trusty.desktop.rc",
    "android.hardware.weaver-service.android-desktop.rc",
    "fwupd.rc",
    "android.hardware.boot-service.android-desktop.rc",
    "init.fatcat.rc",
    "init.ruby.rc",
    "init.insmod.rc",
    "init.get_variant.rc",
    "init.set_power_symlinks.rc",
    "init.set_pnp_config.rc",
    "init.common.rc",
    "recovery-refresh.rc",
    "flashrom.rc",
    "update_engine.rc",
    "update_verifier.rc",
    "desktop_kernel_max_rollforward_boot.rc",
    "futility-executor.rc",
    "fwtool.rc",
    "vboot.rc",
    "vpd.rc",
    "init.regdom.rc",
}


def run(*args, **kwargs):
    return subprocess.run(
        [str(argument) for argument in args],
        check=True,
        **kwargs,
    )


def resolve_build_directory():
    build_dir = pathlib.Path(
        os.environ.get(
            "GBRUNCH_COMPAT_BUILD_DIR",
            str(ROOT / "build/compat-probe"),
        )
    ).resolve()
    allowed_root = (ROOT / "build").resolve()
    require(
        str(build_dir).startswith(str(allowed_root) + os.sep),
        "Compatibility output must stay in the Work build directory",
    )
    return build_dir


def build_environment(local_tools):
    environment = os.environ.copy()
    environment["LD_LIBRARY_PATH"] = str(
        local_tools / "usr/lib/x86_64-linux-gnu"
    )
    return environment


def copy_donor_binaries(stage, donor_images):
    for donor, label in donor_images:
        for directory in ("bin", "lib64"):
            source = donor / directory
            if source.exists():
                shutil.copytree(
                    source,
                    stage / label / directory,
                    dirs_exist_ok=True,
                )


def collect_init_imports(root):
    """Record every source init fragment and include only policy-approved ones."""
    imports = ["import /system/etc/init/hw/init.rc"]
    records = []
    source_folders = (
        ("system_a-files/system/etc/init", "/system/etc/init"),
        ("system_ext_a-files/etc/init", "/system_ext/etc/init"),
        ("vendor_a-files/etc/init", "/vendor/etc/init"),
    )
    for relative_folder, destination_prefix in source_folders:
        folder = root / "extracted/ruby" / relative_folder
        for path in sorted(folder.glob("*.rc")):
            records.append(
                {
                    "path": destination_prefix + "/" + path.name,
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "excluded": path.name in EXCLUDED_INIT_FILES,
                }
            )
            if path.name not in EXCLUDED_INIT_FILES:
                imports.append(
                    "import " + destination_prefix + "/" + path.name
                )

    imports.extend(
        (
            "import /product/etc/init",
            "import /odm/etc/init",
        )
    )
    return imports, records


def read_security_patch_level(root):
    build_properties = (
        root / "extracted/ruby/vendor_a-files/build.prop"
    ).read_text().splitlines()
    return next(
        line.split("=", 1)[1]
        for line in build_properties
        if line.startswith("ro.vendor.boot_security_patch=")
    )


def write_compat_init(stage, root, imports, patch_level):
    """Write the experimental init policy and service definitions."""
    init_config = (
        "\n".join(imports)
        + '''

on early-init
    write /sys/module/firmware_class/parameters/path /oem/firmware
    write /sys/module/drm/parameters/debug 0
    chmod 0644 /sys/module/firmware_class/parameters/path
    chmod 0644 /sys/module/drm/parameters/debug
    setprop vendor.hwc.drm.force_color_mode 7
    setprop vendor.hwc.drm.persistent_hdr false
    setprop vendor.hwc.drm.enable_color_pipeline false
    setprop vendor.hwc.use_log_gamma_lut false
    setprop qemu.sf.lcd_density 160
    setprop ro.vendor.boot_security_patch GBRUNCH_PATCH_LEVEL
    write /dev/kmsg "GBRUNCH: independent compatibility init loaded"
    mount none /oem/fstab.android-desktop /vendor/etc/fstab.android-desktop bind
    mount none /oem/framework-manifest.xml /system_ext/etc/vintf/manifest.xml bind
    mount none /oem/security-manifest.xml /vendor/etc/vintf/manifest/android.hardware.gatekeeper-service.trusty.xml bind
    mount none /oem/weaver-manifest.xml /vendor/etc/vintf/manifest/android.hardware.weaver-service.android-desktop.xml bind

service gbrunch.keymint /oem/keymint/bin/hw/android.hardware.security.keymint-service.nonsecure
    class early_hal
    user nobody
    setenv LD_LIBRARY_PATH /oem/keymint/lib64
    seclabel u:r:hal_keymint_default:s0
    interface aidl android.hardware.security.keymint.IKeyMintDevice/default

service gbrunch.gatekeeper /oem/gatekeeper/bin/hw/android.hardware.gatekeeper-service.nonsecure
    class early_hal
    user system
    group system
    setenv LD_LIBRARY_PATH /oem/gatekeeper/lib64
    seclabel u:r:hal_gatekeeper_default:s0
    interface aidl android.hardware.gatekeeper.IGatekeeper/default

service gbrunch.boot /oem/boot/bin/hw/android.hardware.boot-service.default
    class early_hal
    user root
    group root
    seclabel u:r:hal_bootctl_default_exec:s0
    interface aidl android.hardware.boot.IBootControl/default

on fs
    mount vfat /dev/block/by-name/GBLOG /oem/logs nosuid nodev noexec rw uid=2000,gid=2000,fmask=0077,dmask=0077,context=u:object_r:shell_data_file:s0
    start gbrunch.boot
    mount_all /oem/fstab.android-desktop --early

on late-fs
    mount_all /oem/fstab.android-desktop --late

service gbrunch.diagnostics /system/bin/sh -c "sleep 5; echo GBRUNCH_DIAGNOSTICS; id; service list; echo GBRUNCH_GRAPHICS_NODES; ls -l /dev/dri; echo GBRUNCH_GRAPHICS_LOG; logcat -b all -d -v threadtime -s minigbm cros_gralloc gralloc SurfaceFlinger drm_hwcomposer hwc3 EGL libEGL DEBUG linker"
    user shell
    group shell system log readproc
    seclabel u:r:shell:s0
    console ttyS0
    disabled
    oneshot

service gbrunch.persistlogs /system/bin/sh /oem/gbrunch-logger.sh
    capabilities SYSLOG
    user shell
    group shell system log readproc
    seclabel u:r:shell:s0
    disabled
    oneshot

on post-fs-data
    insmod /system/lib/modules/rfkill.ko
    insmod /system/lib/modules/pps_core.ko
    insmod /system/lib/modules/ptp.ko
    insmod /system/lib/modules/libarc4.ko
    insmod /vendor/lib/modules/cfg80211.ko
    insmod /vendor/lib/modules/iwlwifi.ko
    insmod /vendor/lib/modules/iwl7000_mac80211.ko
    insmod /vendor/lib/modules/iwlmvm.ko

on init
    chown root shell /dev/ttyS0
    chmod 0660 /dev/ttyS0

on boot
    start gbrunch.diagnostics
    start gbrunch.persistlogs
'''
    )
    init_config = init_config.replace(
        "GBRUNCH_PATCH_LEVEL",
        patch_level,
    )
    (stage / "init.gbrunch.rc").write_text(init_config)
    shutil.copyfile(
        root / "tools/android_persistlogs.sh",
        stage / "gbrunch-logger.sh",
    )


def prepare_fstab_and_manifests(stage, root):
    source_fstab = (
        root
        / "extracted/ruby/vendor_boot_a/fragment-0-platform-files/"
        / "first_stage_ramdisk/fstab.android-desktop"
    )
    lines = []
    for line in source_fstab.read_text().splitlines():
        if "voldmanaged=" in line:
            continue
        if line.startswith("/dev/block/by-name/userdata "):
            fields = line.split()
            fields[4] = ",".join(
                option
                for option in fields[4].split(",")
                if not option.startswith(
                    ("fileencryption=", "keydirectory=")
                )
            )
            line = " ".join(fields)
        lines.append(line)

    lines.append(
        "/dev/block/by-name/GBRUNCH /oem ext4 ro wait,first_stage_mount"
    )
    (stage / "fstab.android-desktop").write_text(
        "\n".join(lines) + "\n"
    )

    framework_manifest = '''<manifest version="9.0" type="framework">
<hal format="hidl" max-level="8"><name>android.hidl.manager</name><transport>hwbinder</transport><fqname>@1.2::IServiceManager/default</fqname></hal>
<hal format="hidl" max-level="8"><name>android.hidl.token</name><transport>hwbinder</transport><fqname>@1.0::ITokenManager/default</fqname></hal>
</manifest>\n'''
    (stage / "framework-manifest.xml").write_text(framework_manifest)

    # Do not advertise an unavailable Weaver service: LockSettings otherwise
    # waits indefinitely on the main system_server thread and the watchdog
    # restarts it. The original vendor fragment stays intact under this bind.
    (stage / "weaver-manifest.xml").write_text(
        '<manifest version="9.0" type="device"/>\n'
    )

    security_manifest = '''<manifest version="9.0" type="device">
<hal format="aidl"><name>android.hardware.security.keymint</name><version>5</version><fqname>IKeyMintDevice/default</fqname></hal>
<hal format="aidl"><name>android.hardware.security.keymint</name><version>3</version><fqname>IRemotelyProvisionedComponent/default</fqname></hal>
<hal format="aidl"><name>android.hardware.security.secureclock</name><version>1</version><fqname>ISecureClock/default</fqname></hal>
<hal format="aidl"><name>android.hardware.security.sharedsecret</name><version>1</version><fqname>ISharedSecret/default</fqname><fqname>ISharedSecret/gatekeeper</fqname></hal>
<hal format="aidl"><name>android.hardware.gatekeeper</name><version>1</version><fqname>IGatekeeper/default</fqname></hal>
</manifest>\n'''
    (stage / "security-manifest.xml").write_text(security_manifest)


def create_compat_filesystem(stage, build_dir, root, local_tools, environment):
    """Populate the 64MiB ext4 image and apply the required SELinux/inode labels."""
    filesystem = build_dir / "compat.ext4"
    with filesystem.open("wb") as image:
        image.truncate(64 * MiB)

    run(
        local_tools / "usr/sbin/mke2fs",
        "-q",
        "-F",
        "-t",
        "ext4",
        "-b",
        "4096",
        "-L",
        "GBRUNCH",
        "-d",
        stage,
        filesystem,
        env=environment,
    )

    metadata_commands = []
    for path in (stage, *sorted(stage.rglob("*"))):
        relative_path = (
            "/" + str(path.relative_to(stage))
            if path != stage
            else "/"
        )
        label = "vendor_file"
        if path.name in (
            "fstab.android-desktop",
            "security-manifest.xml",
            "weaver-manifest.xml",
        ):
            label = "vendor_configs_file"
        if path.name == "framework-manifest.xml":
            label = "system_file"
        if "/firmware" in relative_path:
            label = "vendor_firmware_file"
        if path.name == "gbrunch-logger.sh":
            label = "shell_data_file"
        if path.name == "android.hardware.security.keymint-service.nonsecure":
            label = "hal_keymint_default_exec"
        if path.name == "android.hardware.gatekeeper-service.nonsecure":
            label = "hal_gatekeeper_default_exec"
        if path.name == "android.hardware.boot-service.default":
            label = "hal_bootctl_default_exec"

        metadata_commands.append(
            f"ea_set {relative_path} security.selinux u:object_r:{label}:s0"
        )
        metadata_commands.append(
            f"set_inode_field {relative_path} uid 0"
        )
        metadata_commands.append(
            f"set_inode_field {relative_path} gid 0"
        )
        mode = (
            "040755"
            if path.is_dir()
            else "0100755"
            if "/bin/" in relative_path
            else "0100644"
        )
        metadata_commands.append(
            f"set_inode_field {relative_path} mode {mode}"
        )

    command_file = build_dir / "fs-metadata.commands"
    command_file.write_text("\n".join(metadata_commands) + "\n")
    run(
        local_tools / "usr/sbin/debugfs",
        "-w",
        "-f",
        command_file,
        filesystem,
        env=environment,
        stdout=subprocess.DEVNULL,
    )
    return filesystem


def create_gpt_extension(base_image, filesystem):
    """Append GBRUNCH using the shared GPT parser, slot allocator and writer."""
    layout = read_layout(base_image)
    table_lba, entry_count, entry_size = struct.unpack_from(
        "<QII",
        layout["header"],
        72,
    )
    table_sectors = (len(layout["table"]) + 511) // 512

    start_lba = (
        (base_image.stat().st_size + MiB - 1) // MiB
    ) * (MiB // 512)
    filesystem_bytes = filesystem.stat().st_size
    require(
        filesystem_bytes > 0 and filesystem_bytes % 512 == 0,
        "Compatibility filesystem must be non-empty and sector-aligned",
    )
    end_lba = start_lba + filesystem_bytes // 512 - 1
    last_lba = end_lba + table_sectors + 1
    disk_bytes = (last_lba + 1) * 512

    slot = next_free_gpt_index(
        layout["table"],
        entry_count,
        entry_size,
    )
    new_partition = {
        "index": slot,
        "name": "GBRUNCH",
        "type_guid": COMPAT_TYPE_GUID,
        "guid": COMPAT_PARTITION_GUID,
        "offset": start_lba * 512,
        "bytes": filesystem_bytes,
        "attributes": 0,
    }
    table, primary_header, backup_header = gpt_payload(
        layout,
        [new_partition],
        disk_bytes=disk_bytes,
    )

    protective_mbr = bytearray(layout["mbr"])
    require(
        protective_mbr[510:512] == b"\x55\xaa"
        and protective_mbr[450] == 0xEE,
        "Invalid protective MBR before GPT expansion",
    )
    struct.pack_into(
        "<I",
        protective_mbr,
        458,
        min(last_lba, 0xFFFFFFFF),
    )

    return {
        "layout": layout,
        "table_lba": table_lba,
        "table_sectors": table_sectors,
        "last_lba": last_lba,
        "disk_bytes": disk_bytes,
        "mbr": protective_mbr,
        "table": table,
        "primary_header": primary_header,
        "backup_header": backup_header,
        "partition": new_partition,
    }


def create_qcow2_recovery_view(build_dir, qemu_tools, base_image, filesystem, update):
    """Create a copy-on-write recovery view with only the new compatibility partition."""
    view = build_dir / "recovery-view.qcow2"
    if view.exists():
        view.unlink()

    run(
        qemu_tools / "qemu-img",
        "create",
        "-f",
        "qcow2",
        "-F",
        "raw",
        "-b",
        base_image,
        view,
        str(update["disk_bytes"]),
    )

    patches = (
        ("mbr", 0, update["mbr"]),
        ("header", 512, update["primary_header"]),
        ("table", update["table_lba"] * 512, update["table"]),
        (
            "backup-table",
            (update["last_lba"] - update["table_sectors"]) * 512,
            update["table"],
        ),
        (
            "backup-header",
            update["last_lba"] * 512,
            update["backup_header"],
        ),
    )
    qemu_io = qemu_tools / "qemu-io"
    for name, offset, data in patches:
        patch_path = build_dir / (name + ".bin")
        patch_path.write_bytes(data)
        run(
            qemu_io,
            "-f",
            "qcow2",
            "-c",
            f"write -s {patch_path} {offset} {len(data)}",
            view,
            stdout=subprocess.DEVNULL,
        )

    run(
        qemu_io,
        "-f",
        "qcow2",
        "-c",
        (
            f"write -s {filesystem} "
            f"{update['partition']['offset']} {filesystem.stat().st_size}"
        ),
        view,
        stdout=subprocess.DEVNULL,
    )
    return view


def write_manifest(build_dir, base_image, filesystem, view, imports, layout):
    manifest = {
        "status": (
            "VM-only experimental compatibility partition; not HP-ready"
        ),
        "base": "unchanged read-only official recovery",
        "compat_partition_start": (
            (view.stat().st_size - filesystem.stat().st_size)
            if False
            else None
        ),
        "compat_partition_bytes": filesystem.stat().st_size,
        "compat_sha256": hashlib.sha256(filesystem.read_bytes()).hexdigest(),
        "disk_view": str(view),
        "imports": imports,
        "data_encryption": "disabled only for this diagnostic probe",
        "software_security": (
            "processes selected; full VINTF/policy/credential integration "
            "remains unproven"
        ),
        "original_partition_count": len(layout["parts"]),
    }
    manifest["compat_partition_start"] = (
        json.loads((build_dir / "gpt-extension.json").read_text())["offset"]
    )
    (build_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n"
    )
    print(
        json.dumps(
            {key: value for key, value in manifest.items() if key != "imports"},
            indent=2,
        )
    )


def main():
    build_dir = resolve_build_directory()
    build_dir.mkdir(parents=True, exist_ok=True)
    stage = build_dir / "files"
    stage.mkdir(exist_ok=True)
    (stage / "logs").mkdir(exist_ok=True)

    local_tools = ROOT / "tools/local"
    qemu_tools = ROOT / "build/qemu11"
    base_image = ROOT / "downloads/ruby-recovery.raw"
    radio_firmware = ROOT / "downloads/hp-radio-firmware"
    environment = build_environment(local_tools)

    donor_images = (
        (
            ROOT
            / "extracted/cuttlefish-x86/com.android.hardware.keymint.rust_nonsecure/payload",
            "keymint",
        ),
        (
            ROOT
            / "extracted/cuttlefish-x86/com.android.hardware.gatekeeper.nonsecure/payload",
            "gatekeeper",
        ),
        (
            ROOT
            / "extracted/cuttlefish-x86/com.android.hardware.boot/payload",
            "boot",
        ),
    )

    firmware_names = (
        "iwlwifi-ma-b0-gf-a0-89.ucode",
        "intel/ibt-0180-0041.sfi",
        "intel/ibt-0180-0041.ddc",
    )
    for name in firmware_names:
        destination = stage / "firmware" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(radio_firmware / name, destination)

    copy_donor_binaries(stage, donor_images)
    imports, import_records = collect_init_imports(ROOT)
    patch_level = read_security_patch_level(ROOT)
    write_compat_init(stage, ROOT, imports, patch_level)
    prepare_fstab_and_manifests(stage, ROOT)
    shutil.copyfile(ROOT / "tools/android_persistlogs.sh", stage / "gbrunch-logger.sh")

    filesystem = create_compat_filesystem(
        stage,
        build_dir,
        ROOT,
        local_tools,
        environment,
    )
    extension = create_gpt_extension(base_image, filesystem)
    (build_dir / "gpt-extension.json").write_text(
        json.dumps(
            {
                "offset": extension["partition"]["offset"],
                "bytes": extension["partition"]["bytes"],
                "index": extension["partition"]["index"],
                "guid": extension["partition"]["guid"],
                "type_guid": extension["partition"]["type_guid"],
            },
            indent=2,
        )
        + "\n"
    )

    view = create_qcow2_recovery_view(
        build_dir,
        qemu_tools,
        base_image,
        filesystem,
        extension,
    )
    write_manifest(
        build_dir,
        base_image,
        filesystem,
        view,
        import_records,
        extension["layout"],
    )


if __name__ == "__main__":
    main()
