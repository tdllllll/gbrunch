#!/usr/bin/env python3
"""Local, QEMU-only UEFI research image. Never accepts physical disk outputs.

Requires qemu-img, qemu-io, mcopy and lz4 in PATH and the adjacent asset kit.
Google partitions retain their exact extents and bytes, except the EFI partition
in the new image view. The original downloaded recovery is never written.
"""
import argparse, gzip, hashlib, json, pathlib, shutil, struct, subprocess
import tempfile
from disk_layout import gpt_payload, next_free_gpt_index, read_layout, require
from dualboot_installer import sha_file
from inspect_recovery import boot
from prepare_recovery import resolve_recovery


def run(*args): subprocess.run([str(x) for x in args],check=True)

def cpio_file(name,data,inode):
    n=name.encode()+b'\0'
    fields=[inode,0o100644,0,0,1,0,len(data),0,0,0,0,len(n),0]
    b=b'070701'+b''.join(f'{v:08x}'.encode() for v in fields)+n
    b+=bytes(-len(b)%4);b+=data+bytes(-len(data)%4)
    n=b'TRAILER!!!\0';fields=[inode+1,0,0,0,1,0,0,0,0,0,0,len(n),0]
    t=b'070701'+b''.join(f'{v:08x}'.encode() for v in fields)+n
    return b+t+bytes(-len(t)%4)

def append_gpt_partition(layout,name,type_guid,guid,offset,byte_count):
    require(offset % 512 == 0 and byte_count > 0 and byte_count % 512 == 0,
            "New partition offset and size must be 512-byte aligned.")
    parts=layout["parts"]
    require(
        offset >= max((part["offset"]+part["bytes"] for part in parts), default=0),
        "New partition must be appended after existing partitions.",
    )
    table=layout["table"]
    entry_size=128
    entry_count=len(table)//entry_size
    slot=next_free_gpt_index(table,entry_count,entry_size)
    table_sectors=len(table)//512
    first_lba=offset//512
    last_lba=(offset+byte_count)//512-1
    backup_lba=last_lba+table_sectors+1
    partition=dict(index=slot,name=name,type_guid=type_guid,guid=guid,
                   offset=offset,bytes=byte_count,attributes=0)
    new_table,new_header,backup_header=gpt_payload(
        layout,[partition],disk_bytes=(backup_lba+1)*512
    )

    mbr=bytearray(layout["mbr"])
    require(mbr[510:512]==b"\x55\xaa" and mbr[450]==0xEE,
            "Invalid protective MBR before partition append.")
    struct.pack_into("<I",mbr,458,min(backup_lba,0xFFFFFFFF))
    return {
        "index":slot,
        "first_lba":first_lba,
        "last_lba":last_lba,
        "backup_lba":backup_lba,
        "backup_table_lba":backup_lba-table_sectors,
        "primary_table_lba":struct.unpack_from("<Q",layout["header"],72)[0],
        "mbr":bytes(mbr),
        "header":new_header,
        "table":new_table,
        "backup_header":backup_header,
    }


def main():
    p=argparse.ArgumentParser(description=__doc__)
    src=p.add_mutually_exclusive_group(required=True)
    src.add_argument('--download',action='store_true');src.add_argument('--recovery-zip',type=pathlib.Path)
    src.add_argument('--recovery-raw',type=pathlib.Path)
    p.add_argument('--output',type=pathlib.Path,required=True)
    p.add_argument('--cache',type=pathlib.Path,default=pathlib.Path('google-recovery-cache'))
    p.add_argument('--assets',type=pathlib.Path,default=pathlib.Path(__file__).resolve().parent)
    p.add_argument('--format',choices=['raw','qcow2'],default='raw')
    a=p.parse_args();out=a.output.absolute();assets=a.assets.resolve()
    if out.exists() or out.is_symlink() or str(out).startswith('/dev/'):
        p.error('Output must be a new regular file, never a device or existing path.')
    if not out.parent.is_dir():p.error('Output directory must already exist.')
    for t in ['qemu-img','qemu-io','mcopy','lz4']:
        if not shutil.which(t):p.error('Missing program: '+t)
    manifest=json.loads((assets/'manifest.json').read_text())
    for name,h in manifest['files'].items():
        if sha_file(assets/name)!=h:raise ValueError('Asset hash mismatch: '+name)
    a.cache.mkdir(parents=True,exist_ok=True)
    base=resolve_recovery(a.recovery_raw,a.recovery_zip,a.cache)
    layout=read_layout(base)
    parts=layout['parts'];byname={x['name']:x for x in parts}
    header=layout['header'];tlba,count,esz=struct.unpack_from('<QII',header,72)
    blobs={}
    with base.open('rb') as f:
        for name in ['boot_a','init_boot_a','vendor_boot_a','vbmeta_a']:
            part=byname[name];f.seek(part['offset']);blobs[name]=f.read(part['bytes'])
            require(len(blobs[name])==part['bytes'],'Short recovery partition read: '+name)
    with tempfile.TemporaryDirectory(prefix='gbrunch-lab-') as td:
        w=pathlib.Path(td)
        for name in ['boot_a','init_boot_a','vendor_boot_a']:boot(blobs[name],name,w)
        initrd=(w/'vendor_boot_a/fragment-0-platform.cpio').read_bytes()
        initrd+=(w/'vendor_boot_a/fragment-2-dlkm.cpio').read_bytes()
        initrd+=(w/'init_boot_a/ramdisk.cpio').read_bytes()
        initrd+=cpio_file('lib/modules/modules.load',b'# GBRUNCH: board-specific early loads suppressed\n',900000)
        initrd+=cpio_file('first_stage_ramdisk/fstab.android-desktop',(assets/'fstab.android-desktop').read_bytes(),900002)
        (w/'initrd.gz').write_bytes(gzip.compress(initrd,mtime=0))
        vb=blobs['vbmeta_a'];size=256+int.from_bytes(vb[12:20],'big')+int.from_bytes(vb[20:28],'big')
        cmd=' '.join(['rdinit=/init','root=/dev/ram0','console=ttyS0,115200',
            'earlycon=uart8250,io,0x3f8,115200','8250.nr_uarts=4','panic=0','loglevel=8',
            'ignore_loglevel','printk.time=1','printk.devkmsg=on','log_buf_len=8M','initcall_debug',
            'androidboot.init_log_level=debug','androidboot.hardware=android-desktop',
            'androidboot.hardware.platform=android-desktop','androidboot.slot_suffix=_a',
            'androidboot.force_normal_boot=1','androidboot.boot_part_uuid='+byname['boot_a']['guid'],
            'androidboot.vbmeta.size='+str(size),'androidboot.vbmeta.hash_alg=sha256',
            'androidboot.vbmeta.digest='+hashlib.sha256(vb[:size]).hexdigest(),
            'androidboot.vbmeta.device_state=unlocked','androidboot.verifiedbootstate=orange',
            'androidboot.veritymode=enforcing','androidboot.hypervisor.protected_vm.supported=0',
            'androidboot.vendor.apex.com.android.hardware.keymint.strongbox.desktop=none',
            'androidboot.init_rc=/oem/init.gbrunch.rc'])
        cfg='''set timeout=5
set default=0
serial --unit=0 --speed=115200
terminal_output console serial
menuentry 'GBRUNCH Android research boot (QEMU only)' {
 insmod smbios
 smbios --type=1 --get-string=4 --set=system_vendor
 if [ "$system_vendor" = "QEMU" ]; then
  linux /EFI/GBRUNCH/kernel CMDLINE
  initrd /EFI/GBRUNCH/initrd.gz
 else
  echo 'Use the separate HP diagnostic image on physical hardware.'
  echo 'Android graphics, security and firmware audit remain incomplete.'
  sleep 15
 fi
}
menuentry 'UEFI firmware settings' { fwsetup }
'''.replace('CMDLINE',cmd)
        (w/'grub.cfg').write_text(cfg)
        fat=w/'esp.fat';shutil.copyfile(assets/'esp-template.fat',fat)
        for file,dest in [(w/'boot_a/kernel','kernel'),(w/'initrd.gz','initrd.gz'),(w/'grub.cfg','grub.cfg')]:
            run('mcopy','-o','-i',fat,file,'::/EFI/GBRUNCH/'+dest)
        # Keep the original EFI partition extent and replace only its view bytes.
        esp=byname['EFI-SYSTEM'] if 'EFI-SYSTEM' in byname else next(x for x in parts if x['type_guid']=='c12a7328-f81f-11d2-ba4b-00a0c93ec93b')
        if fat.stat().st_size>esp['bytes']:raise ValueError('EFI template exceeds original EFI partition')
        compat=assets/'compat.ext4'
        start=((base.stat().st_size+1048575)//1048576)*1048576
        compat_bytes=((compat.stat().st_size+511)//512)*512
        gpt_update=append_gpt_partition(
            layout,'GBRUNCH','0fc63daf-8483-4772-8e79-3d69d8477de4',
            '4ab7c001-7400-4bab-b412-43cbd52b9fb1',start,compat_bytes
        )
        last=gpt_update['backup_lba']
        view=w/'view.qcow2'
        run('qemu-img','create','-f','qcow2','-F','raw','-b',base,view,(last+1)*512)
        patches=[
            ('mbr',0,gpt_update['mbr']),
            ('header',512,gpt_update['header']),
            ('table',gpt_update['primary_table_lba']*512,gpt_update['table']),
            ('backup-table',gpt_update['backup_table_lba']*512,gpt_update['table']),
            ('backup-header',last*512,gpt_update['backup_header']),
        ]
        for name,offset,b in patches:
            patch=w/(name+'.bin');patch.write_bytes(b)
            run('qemu-io','-f','qcow2','-c',f'write -s {patch} {offset} {len(b)}',view)
        for file,offset in [(compat,start),(fat,esp['offset'])]:
            # qemu-io command filenames use an owned space-free temporary copy.
            patch=w/(file.name+'.patch');shutil.copyfile(file,patch)
            run('qemu-io','-f','qcow2','-c',f'write -s {patch} {offset} {patch.stat().st_size}',view)
        if a.format=='raw':run('qemu-img','convert','-f','qcow2','-O','raw',view,out)
        else:shutil.copyfile(view,out)
        out.with_name(out.name+'.manifest.json').write_text(json.dumps({
            'scope':'QEMU-only experimental UEFI image; no working desktop',
            'original_recovery':str(base),'original_raw_sha256':sha_file(base),
            'preservation':'All original GPT extents/GUIDs retained; original system/vendor/super bytes untouched. EFI replaced in output view only.',
            'output_format':a.format,'output_sha256':sha_file(out),'cmdline':cmd,
            'boot_gate':'GRUB SMBIOS manufacturer must equal QEMU; physical HP uses separate diagnostics',
            'userdata_encryption':'Disabled in VM diagnostic fstab only',
            'remaining':'Graphics, software-security VINTF/SELinux, bare-metal firmware audit and HP drivers'
        },indent=2)+'\n')
    print('Prepared research image:',out,flush=True)

if __name__=='__main__':main()
