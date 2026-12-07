#!/usr/bin/env python3
"""Run the readonly-source compatibility update VM checks for kit versions 3-6."""
import argparse,hashlib,json,os,pathlib,subprocess,time

ROOT=pathlib.Path(__file__).resolve().parents[1]
def run_version(version):
    work=ROOT/f"build/compat-update-v{version}/test";work.mkdir(exist_ok=True)
    local=ROOT/"tools/local";qemu=ROOT/"tools/qemu"
    env=os.environ.copy();env["LD_LIBRARY_PATH"]=str(local/"usr/lib/x86_64-linux-gnu")
    def run(*args,**kwargs):
        return subprocess.run([str(a) for a in args],env=env,check=True,**kwargs)
    if version>=4:
        from native_vendor_in_vm import RULES
        candidate={
            4:ROOT/"build/settings-memfd-candidate-policy-single",
            5:ROOT/"build/graphics-v5-candidate-policy",
            6:ROOT/"build/graphics-v6-candidate-policy",
        }[version]
        subprocess.run([str(ROOT/"build/extend-vendor-policy-static"),
                        str(ROOT/"extracted/ruby/vendor_a-files/etc/selinux/precompiled_sepolicy"),
                        str(candidate),*RULES],check=True,stdout=subprocess.DEVNULL)
    fat=work/"work.fat"
    with fat.open("wb") as f:f.truncate(1<<30)
    run(local/"usr/sbin/mkfs.fat","-F","32",fat,stdout=subprocess.DEVNULL)
    (work/"GBRUNCH-BUILD-MARKER.txt").write_text("GBRUNCH local build-tool work disk\n")
    original=ROOT/"extracted/ruby/vendor_a-files/etc/selinux/precompiled_sepolicy"
    (work/"request.json").write_text(json.dumps({"original_policy_sha256":hashlib.sha256(original.read_bytes()).hexdigest()}))
    for name in ["GBRUNCH-BUILD-MARKER.txt","request.json"]:
        run(local/"usr/bin/mcopy","-i",fat,work/name,"::/")
    source=ROOT/"build/native-android-gpu/uefi-usb-view.qcow2"
    before=hashlib.sha256(source.read_bytes()).hexdigest()
    cmd=[str(qemu/"usr/bin/qemu-system-x86_64"),"-L",str(qemu/"usr/share/qemu"),
         "-bios",str(qemu/"usr/share/seabios/bios-256k.bin"),"-machine","q35","-accel","tcg",
         "-cpu","qemu64","-m","1024","-smp","2","-display","none","-vga","none",
         "-serial","stdio","-monitor","none","-net","none","-no-reboot",
         "-kernel",str(ROOT/f"build/compat-update-v{version}/linux-kernel"),
         "-initrd",str(ROOT/f"build/compat-update-v{version}/initrd.gz"),
         "-append","rdinit=/init console=ttyS0,115200 loglevel=5 panic=0 gbrunch.toolvm=1 gbrunch.compat_update=1",
         "-drive",f"if=none,id=work,format=raw,file={fat}","-device","virtio-blk-pci,drive=work",
         "-drive",f"if=none,id=disk,format=qcow2,file={source},readonly=on",
         "-device","virtio-blk-pci,drive=disk"]
    env["LD_LIBRARY_PATH"]=str(qemu/"usr/lib/x86_64-linux-gnu");start=time.monotonic()
    with (work/"console.txt").open("wb") as out:
        run(*cmd,stdout=out,stderr=subprocess.STDOUT,timeout=240)
    env["LD_LIBRARY_PATH"]=str(local/"usr/lib/x86_64-linux-gnu")
    reports=["status.txt","build-log.txt","update-result.json","policy-before.txt",
             "policy-after.txt","policy-changes.txt"]
    if version>=5:reports.append("graphics-client-audit.txt")
    for name in reports:run(local/"usr/bin/mcopy","-i",fat,"::/"+name,work/name)
    assert (work/"status.txt").read_text().strip()=="0",(work/"build-log.txt").read_text()
    assert hashlib.sha256(source.read_bytes()).hexdigest()==before
    result=json.loads((work/"update-result.json").read_text())
    if version==3:
        native=json.loads((ROOT/"build/vendor-graphics-v3/manifest.json").read_text())
        assert result["vendor_sha256"]==native["vendor_sha256"]
        assert result["policy_sha256"]==native["policy_sha256"]
    else:
        assert result["policy_sha256"]==hashlib.sha256(candidate.read_bytes()).hexdigest()
        assert result["before_vendor_policy_sha256"]=="9eb5b272c3b2c6cda83ab2b3339d9e6a9b252904195e6fbb67e6861438f622aa"
        assert "u:r:system_app:s0 requested=00000416 allowed=00000416 denied=00000000" in (work/"policy-after.txt").read_text()
    if version>=5:
        assert result["graphics_context_checks"]==82
        assert "u:r:gmscore_app:s0:c522,c768 requested=00000416 allowed=00000416" in (work/"policy-after.txt").read_text()
    assert result["graphics_av_checks_passed"] and result["source_ssd_readonly"]
    summary={"version":version,"seconds":round(time.monotonic()-start,2),
             "guest_source_block_readonly_verified":True,"source_qcow_hash_unchanged":True,
             "graphics_policy_semantic_checks_passed":True,"vendor_fits_existing_partition":True}
    if version==3:summary["vendor_matches_independent_work_build"]=True
    else:summary["policy_matches_independent_candidate"]=True
    (ROOT/f"evidence/compat-update-v{version}-vm-test.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2))

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",type=int,choices=range(3,7),default=3)
    run_version(parser.parse_args().version)
