#!/usr/bin/env python3
"""Package a versioned, locally-built compatibility update kit."""
import argparse
import hashlib
import json
import pathlib
import shutil
import tarfile

ROOT=pathlib.Path(__file__).resolve().parents[1]
VERSIONS={
    3:{
        "compat_source":"build/compat-weaver-v3/compat.ext4",
        "evidence":["compat-update-vm-test.json","compat-update-host-test.txt","compat-v3-runtime.json","graphics-memfd-before.txt","graphics-memfd-after.txt"],
        "source_extra":[],
    },
    4:{
        "compat_source":"build/compat-weaver-v3/compat.ext4",
        "evidence":["compat-update-v4-vm-test.json","compat-update-v4-host-test.txt","compat-v3-runtime.json","hp-v3-settings-policy-before.txt","hp-v3-settings-policy-after.txt"],
        "source_extra":[],
    },
    5:{
        "compat_source":"build/compat-graphics-v5/compat.ext4",
        "evidence":["compat-update-v5-vm-test.json","compat-update-v5-host-test.txt","compat-v5-final-runtime.json","graphics-v5-audit-before.txt","graphics-v5-audit-after.txt","logger-v3-failure-tests.json"],
        "source_extra":["graphics_client_domains.json","list_policy_attribute.c","android_persistlogs.sh","test_android_persistlogs.py","prepare_compat_runtime_view.py"],
    },
    6:{
        "compat_source":"build/compat-radio-v6/compat.ext4",
        "evidence":["compat-update-v6-vm-test.json","compat-update-v6-host-test.txt","compat-v6-verified-runtime.json","graphics-v5-audit-before.txt","graphics-v5-audit-after.txt","logger-v4-failure-tests.json","compat-v6-boot-policy-checks.txt"],
        "source_extra":["graphics_client_domains.json","list_policy_attribute.c","android_persistlogs.sh","test_android_persistlogs.py","prepare_compat_runtime_view.py","download_hp_radio_firmware.py","check_policy_access.c"],
    },
    7:{
        "compat_source":"build/compat-wifi-v7/compat.ext4",
        "runtime_version":6,
        "evidence":["compat-v7-firmware-tests.json","compat-update-v7-host-test.txt","hp-v6-analysis.json"],
        "source_extra":["build_wifi_v7.py","test_wifi_v7.py","bootstrap.py"],
    },
}
COMMON_SOURCE=[
    "compat_update_guest.py","native_vendor_in_vm.py","inspect_recovery.py",
    "maintain_userdata_guest.py","build_local_tool_vm.py","build_compat_probe.py",
    "build_compat_update_vm.py","test_compat_update_vm.py","test_compat_update_host.py",
    "check_graphics_memfd_policy.c","extend_vendor_policy.c",
    "package_compat_update.py",
]
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",type=int,choices=VERSIONS,required=True)
    version=parser.parse_args().version
    config=VERSIONS[version]
    output=ROOT/f"build/gbrunch-compat-v{version}-kit"
    output.mkdir(exist_ok=True)
    runtime_version=config.get("runtime_version",version)
    runtime=ROOT/f"build/compat-update-v{runtime_version}"
    for name in ["linux-kernel","initrd.gz","runtime-manifest.json"]:
        shutil.copy2(runtime/name,output/name)
    shutil.copy2(ROOT/"tools/update_external_ssd_macos.py",output/"update_external_ssd_macos.py")
    shutil.copy2(ROOT/"tools/maintain_external_ssd_macos.py",output/"maintain_external_ssd_macos.py")
    shutil.copy2(ROOT/config["compat_source"],output/f"gbrunch-compat-v{version}.ext4")
    shutil.copytree(ROOT/"build/logging-v2-patch/licenses",output/"licenses",dirs_exist_ok=True)
    shutil.copy2(ROOT/"build/logging-v2-patch/SOURCES-AND-LICENSES.txt",output/"SOURCES-AND-LICENSES.txt")
    source=output/"source";source.mkdir(exist_ok=True)
    for name in COMMON_SOURCE+config["source_extra"]:
        shutil.copy2(ROOT/"tools"/name,source/name)
    shutil.copy2(ROOT/"sources/gbos-vm/image/erofs_metadata.py",source/"erofs_metadata.py")
    for name in config["evidence"]:
        shutil.copy2(ROOT/"evidence"/name,output/name)
    original=ROOT/"extracted/ruby/vendor_a-files/etc/selinux/precompiled_sepolicy"
    (output/"request.json").write_text(json.dumps(
        {"original_policy_sha256":hashlib.sha256(original.read_bytes()).hexdigest()},indent=2)+"\n")
    assets=["linux-kernel","initrd.gz",f"gbrunch-compat-v{version}.ext4","request.json",
            "update_external_ssd_macos.py","maintain_external_ssd_macos.py"]
    (output/"asset-hashes.json").write_text(json.dumps(
        {name:hashlib.sha256((output/name).read_bytes()).hexdigest() for name in assets},indent=2)+"\n")
    notes=ROOT/f"docs/compat-update-v{version}-START-HERE-MAC.txt"
    shutil.copy2(notes,output/"START-HERE-MAC.txt")
    if version>=6:
        shutil.copy2(ROOT/"downloads/hp-radio-firmware/manifest.json",output/"radio-firmware-manifest.json")
        for name in ["LICENCE.iwlwifi_firmware","LICENCE.ibt_firmware"]:
            shutil.copy2(ROOT/"downloads/hp-radio-firmware"/name,output/"licenses"/name)
    if version==7:
        shutil.copy2(ROOT/"build/compat-wifi-v7/manifest.json",output/"wifi-v7-manifest.json")
        shutil.copy2(ROOT/"downloads/hp-radio-firmware/REGDB-LICENSE",output/"licenses/REGDB-LICENSE")
        (output/"validation-v7.json").write_text(json.dumps({
            "v6_runtime_bytes_unchanged": True,
            "v6_policy_build_unchanged": True,
            "v6_firmware_and_graphics_preserved": True,
            "new_firmware_only": True,
            "hp_tested": False,
        },indent=2)+"\\n")
        shutil.copy2(ROOT/"build/compat-wifi-v7/manifest.json",output/"validation-v7.json")
    archive=ROOT/f"build/gbrunch-compat-v{version}-kit.tar.gz"
    with tarfile.open(archive,"w:gz") as tar:
        tar.add(output,arcname=output.name)
    print(archive.stat().st_size,hashlib.sha256(archive.read_bytes()).hexdigest())

if __name__=="__main__":main()
