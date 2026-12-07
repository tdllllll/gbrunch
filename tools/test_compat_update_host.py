#!/usr/bin/env python3
"""Exercise versioned updater writes, readback, rollback and partition guards."""
import hashlib,importlib.util,json,pathlib,plistlib,subprocess,tempfile,unittest
from unittest.mock import patch

ROOT=pathlib.Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location("updater",ROOT/"tools/update_external_ssd_macos.py")
UPDATER=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(UPDATER)
REAL_RUN=subprocess.run
META=dict(Internal=False,WholeDisk=True,DeviceNode="/dev/disk21",DeviceIdentifier="disk21",
          VirtualOrPhysical="Physical",SystemImage=False,DeviceBlockSize=512,
          TotalSize=128<<30,DeviceTreePath="fixture-usb-port")

class UpdaterTests(unittest.TestCase):
    def exercise(self,version,fail=None):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td);kit=root/"kit";kit.mkdir();disk=root/"disk.raw"
            log_offset=65<<30
            with disk.open("wb") as f:
                f.truncate(128<<30);f.write(b"GPT fixture".ljust(17408,b"\0"))
                for offset in [1<<20,65<<20,67<<20,70<<20,log_offset]:
                    f.seek(offset);f.write(b"original-data")
            protected={}
            with disk.open("rb") as f:
                for offset in [0,67<<20,70<<20]:
                    f.seek(offset);protected[offset]=f.read(17408)
            compat=kit/f"gbrunch-compat-v{version}.ext4"
            with compat.open("wb") as f:f.truncate(64<<20);f.write(b"new-compat")
            vendor=b"new-vendor".ljust(1<<20,b"\0")
            parts=[
                dict(name="GBRUNCH",guid=UPDATER.BASE_GUIDS["GBRUNCH"],offset=1<<20,bytes=64<<20),
                dict(name="GBVENDOR",guid=UPDATER.BASE_GUIDS["GBVENDOR"],offset=65<<20,bytes=1<<20),
                dict(name="system",offset=67<<20,bytes=1<<20),
                dict(name="userdata",offset=70<<20,bytes=64<<30),
            ]
            if version>=6:
                parts.insert(2,dict(name="GBLOG",guid=UPDATER.LOG_GUID,offset=log_offset,bytes=256<<20))
            result=dict(partitions=parts,primary_gpt_sha256=hashlib.sha256(protected[0]).hexdigest(),
                        source_ssd_readonly=True,graphics_av_checks_passed=True,
                        vendor_bytes=len(vendor),vendor_sha256=hashlib.sha256(vendor).hexdigest())
            (kit/"asset-hashes.json").write_text(json.dumps({compat.name:UPDATER.sha256_file(compat)}))
            (kit/"request.json").write_text("{}")
            writes=[];injected=False
            def execute(cmd,**kwargs):
                nonlocal injected
                cmd=[str(x) for x in cmd]
                if cmd[0]=="diskutil":return subprocess.CompletedProcess(cmd,0)
                if cmd[0]=="mformat":
                    image=pathlib.Path(cmd[2])
                    if image.name=="fresh-GBLOG.fat":
                        with image.open("r+b") as f:f.write(b"fresh FAT fixture")
                    return subprocess.CompletedProcess(cmd,0)
                if cmd[0]=="qemu":
                    self.assertTrue(any("file=/dev/rdisk21,readonly=on" in x for x in cmd))
                    return subprocess.CompletedProcess(cmd,0)
                if cmd[0]=="mcopy":
                    name=next((x[3:] for x in cmd if x.startswith("::/") and x!="::/"),None)
                    if name:
                        payload={
                            "status.txt":b"0\n","build-log.txt":b"fixture VM build",
                            "update-result.json":json.dumps(result).encode(),
                            "policy-changes.txt":b"3 rules","policy-before.txt":b"denied",
                            "policy-after.txt":b"allowed","graphics-client-audit.txt":b"82 access checks",
                            "vendor.erofs":vendor,
                        }[name]
                        pathlib.Path(cmd[-1]).write_bytes(payload)
                    return subprocess.CompletedProcess(cmd,0)
                if cmd[0]=="dd":
                    if "of=/dev/rdisk21" in cmd:
                        writes.append(cmd.copy())
                        should_fail=(fail=="compat" and "if="+str(compat) in cmd) or (
                            fail=="log" and "if="+str(root/"work/fresh-GBLOG.fat") in cmd)
                        if should_fail and not injected:
                            injected=True;raise subprocess.CalledProcessError(1,cmd)
                    cmd=[x.replace("/dev/rdisk21",str(disk)).replace("bs=1m","bs=1M") for x in cmd]
                    if not any(x.startswith("conv=") for x in cmd):cmd.append("conv=sparse")
                return REAL_RUN(cmd,**kwargs)

            argv=["update","--disk","/dev/disk21","--qemu","qemu","--mcopy","mcopy",
                  "--mformat","mformat","--work",str(root/"work"),"--version",str(version)]
            with patch.object(UPDATER,"__file__",str(kit/"update.py")), \
                 patch.object(UPDATER.sys,"platform","darwin"), \
                 patch.object(UPDATER.sys,"argv",argv), \
                 patch.object(UPDATER.os,"geteuid",return_value=0), \
                 patch.object(UPDATER.subprocess,"check_output",return_value=plistlib.dumps(META)), \
                 patch.object(UPDATER.subprocess,"run",side_effect=execute):
                if fail:
                    with self.assertRaises(SystemExit):UPDATER.main()
                else:UPDATER.main()

            with disk.open("rb") as f:
                for offset,value in protected.items():
                    f.seek(offset);self.assertEqual(f.read(len(value)),value)
                f.seek(1<<20)
                self.assertEqual(f.read(13),b"original-data" if fail else b"new-compat\0\0\0")
                f.seek(65<<20)
                self.assertEqual(f.read(13),b"original-data" if fail else vendor[:13])
                if version>=6:
                    f.seek(log_offset)
                    self.assertEqual(f.read(13),b"original-data" if fail else b"fresh FAT fix")
            if version>=6:
                self.assertEqual((root/"work/before-GBLOG.bin").read_bytes()[:13],b"original-data")
            allowed={"seek=1","seek=65"}
            if version>=6:allowed.add("seek=66560")
            self.assertTrue(all(any(x in cmd for x in allowed) for cmd in writes))
            status=json.loads((root/"work/host-status.json").read_text())
            self.assertEqual(status["phase"],"backups restored after failure" if fail else "complete")

    def test_v3_legacy_layout_success_and_rollback(self):
        self.exercise(3);self.exercise(3,"compat")

    def test_v5_legacy_layout(self):
        self.exercise(5)

    def test_v6_and_v7_log_layout(self):
        self.exercise(6);self.exercise(7)

    def test_v7_compatibility_write_failure_restores_every_target(self):
        self.exercise(7,"compat")

    def test_v7_log_write_failure_restores_every_target(self):
        self.exercise(7,"log")

    def test_partition_guards_for_both_layouts(self):
        for version in (5,6,7):
            parts=[
                dict(name="GBRUNCH",guid=UPDATER.BASE_GUIDS["GBRUNCH"],offset=1<<20,bytes=64<<20),
                dict(name="GBVENDOR",guid="wrong",offset=65<<20,bytes=1<<20),
            ]
            if version>=6:parts.append(dict(name="GBLOG",guid=UPDATER.LOG_GUID,offset=65<<30,bytes=256<<20))
            result=dict(partitions=parts,source_ssd_readonly=True,graphics_av_checks_passed=True)
            with self.assertRaises(AssertionError):
                UPDATER.validate_targets(result,64<<20,1<<20,version)

if __name__=="__main__":unittest.main()
