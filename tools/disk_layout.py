#!/usr/bin/env python3
"""GPT layout primitives shared by installers, builders and recovery tools.

This module owns GPT parsing, geometry validation and metadata generation.
It does not choose a target device or perform writes; callers own those policies.
"""
import fcntl
import hashlib
import os
import stat
import struct
import uuid
import zlib

SECTOR_SIZE = 512
GPT_ENTRY_SIZE = 128


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_exact(stream, length, description):
    data = stream.read(length)
    require(
        len(data) == length,
        f"Truncated {description}: expected {length} bytes",
    )
    return data


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def capacity(path):
 s=os.stat(path)
 if stat.S_ISREG(s.st_mode):return s.st_size
 with open(path,'rb',buffering=0) as f:return struct.unpack('Q',fcntl.ioctl(f,0x80081272,bytes(8)))[0]


def gpt(stream):
    """Read and cross-check primary and backup GPT headers and entry arrays."""
    stream.seek(0, 2)
    image_size = stream.tell()
    require(image_size >= 1024, "Image is too small to contain GPT headers")

    stream.seek(512)
    header = read_exact(stream, 512, "primary GPT header")
    require(header[:8] == b"EFI PART", "Invalid primary GPT signature")
    header_size = u32(header, 12)
    require(92 <= header_size <= 512, "Invalid primary GPT header size")

    header_for_crc = bytearray(header[:header_size])
    header_crc = u32(header, 16)
    header_for_crc[16:20] = bytes(4)
    require(zlib.crc32(header_for_crc) == header_crc, "Primary GPT header CRC mismatch")

    table_lba, entry_count, entry_size = struct.unpack_from("<QII", header, 72)
    require(entry_count > 0, "Primary GPT has no partition entries")
    require(entry_size >= 128 and entry_size % 8 == 0, "Invalid GPT entry size")
    table_bytes = entry_count * entry_size
    require(table_lba * 512 + table_bytes <= image_size, "Primary GPT entry array exceeds image")

    stream.seek(table_lba * 512)
    entries = read_exact(stream, table_bytes, "primary GPT entry array")
    require(zlib.crc32(entries) == u32(header, 88), "Primary GPT entry-array CRC mismatch")

    backup_lba = struct.unpack_from("<Q", header, 32)[0]
    require(backup_lba * 512 + 512 <= image_size, "Backup GPT header exceeds image")
    stream.seek(backup_lba * 512)
    backup_header = read_exact(stream, 512, "backup GPT header")
    require(backup_header[:8] == b"EFI PART", "Invalid backup GPT signature")

    backup_size = u32(backup_header, 12)
    require(92 <= backup_size <= 512, "Invalid backup GPT header size")
    backup_for_crc = bytearray(backup_header[:backup_size])
    backup_crc = u32(backup_header, 16)
    backup_for_crc[16:20] = bytes(4)
    require(zlib.crc32(backup_for_crc) == backup_crc, "Backup GPT header CRC mismatch")

    backup_table_lba, backup_count, backup_entry_size = struct.unpack_from(
        "<QII", backup_header, 72
    )
    require(
        (backup_count, backup_entry_size) == (entry_count, entry_size),
        "Primary and backup GPT geometries differ",
    )
    backup_table_bytes = backup_count * backup_entry_size
    require(
        backup_table_lba * 512 + backup_table_bytes <= image_size,
        "Backup GPT entry array exceeds image",
    )
    stream.seek(backup_table_lba * 512)
    backup_entries = read_exact(stream, backup_table_bytes, "backup GPT entry array")
    require(zlib.crc32(backup_entries) == u32(backup_header, 88), "Backup GPT entry-array CRC mismatch")
    require(backup_entries == entries, "Primary and backup GPT entry arrays differ")

    partitions = []
    for index in range(entry_count):
        entry = entries[index * entry_size : (index + 1) * entry_size]
        if not any(entry[:16]):
            continue

        first_lba, last_lba, attributes = struct.unpack_from("<QQQ", entry, 32)
        require(first_lba <= last_lba, f"Invalid LBA range in GPT entry {index + 1}")
        name = entry[56:128].decode("utf-16le").rstrip("\0")
        partitions.append(
            dict(
                index=index + 1,
                name=name,
                offset=first_lba * 512,
                bytes=(last_lba - first_lba + 1) * 512,
                first_lba=first_lba,
                last_lba=last_lba,
                attributes=attributes,
                type_guid=str(uuid.UUID(bytes_le=entry[:16])),
                guid=str(uuid.UUID(bytes_le=entry[16:32])),
            )
        )
    return partitions


def read_layout(path,allowed_entry_counts=(128,),allow_hybrid_mbr=False,require_backup_at_end=True):
 """Read a checked GPT snapshot; callers retain their own media/profile policy."""
 with open(path,'rb',buffering=0) as f:
  parts=gpt(f)
  f.seek(0);mbr=f.read(512);header=f.read(512)
  require(len(mbr)==512 and len(header)==512,'Truncated protective MBR or primary GPT header')
  table_lba,count,entry_size=struct.unpack_from('<QII',header,72)
  require(table_lba==2 and count in allowed_entry_counts and entry_size==128,'Unsupported GPT geometry')
  table_bytes=count*entry_size
  require(table_bytes>0 and table_bytes%512==0,'GPT entry array must occupy whole sectors')
  table_sectors=table_bytes//512
  backup=struct.unpack_from('<Q',header,32)[0]
  stream_size=capacity(path)
  require(backup*512+512<=stream_size,'Backup GPT header exceeds disk')
  if require_backup_at_end:
   require((backup+1)*512==stream_size,'GPT must already match disk size')
  f.seek(backup*512);backup_header=f.read(512)
  require(len(backup_header)==512 and backup_header[:8]==b'EFI PART','Invalid backup GPT header')
  backup_table_lba,backup_count,backup_entry_size=struct.unpack_from('<QII',backup_header,72)
  require((backup_count,backup_entry_size)==(count,entry_size),'Primary/backup GPT geometry differs')
  require(backup_table_lba+table_sectors==backup,'Backup GPT entry array is not adjacent to its header')
  f.seek(table_lba*512);table=f.read(table_bytes)
  require(len(table)==table_bytes,'Truncated primary GPT entry array')
  f.seek(backup_table_lba*512);tail=f.read(table_bytes+512)
  require(len(tail)==table_bytes+512 and tail[:table_bytes]==table,'Primary/backup GPT entry arrays differ')
 require(mbr[510:]==b'\x55\xaa','Invalid protective MBR signature')
 protective=any(mbr[446+i*16+4]==0xee for i in range(4))
 require(protective,'Protective GPT MBR entry is missing')
 if not allow_hybrid_mbr:
  require(mbr[450]==0xee and all(mbr[446+i*16+4]==0 for i in [1,2,3]),'Hybrid MBR refused')
 spans=sorted((p['offset'],p['offset']+p['bytes']) for p in parts)
 require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),'Overlapping GPT partitions')
 first,last=struct.unpack_from('<QQ',header,40)
 require(all(first*512<=a<b<=(last+1)*512 for a,b in spans),'Partition outside usable GPT range')
 return dict(parts=parts,mbr=mbr,header=header,table=table,tail=tail,backup=backup,
             table_sectors=table_sectors,hash=hashlib.sha256(mbr+header+table+tail).hexdigest())


def next_free_gpt_index(table,entry_count,entry_size=128,reserved=()):
 require(entry_size==128 and len(table)==entry_count*entry_size,'Unsupported GPT entry geometry')
 reserved=set(reserved)
 for index in range(entry_count):
  number=index+1
  if number not in reserved and not any(table[index*entry_size:index*entry_size+16]):
   return number
 raise ValueError('GPT has no free partition entry')

def gpt_payload(layout,new,disk_bytes=None):
 table=bytearray(layout['table'])
 require(len(table)%512==0,'GPT entry table is not sector aligned')
 table_sectors=len(table)//512
 require(table_sectors>0,'GPT entry table is empty')
 for p in new:
  off=(p['index']-1)*128;require(not any(table[off:off+128]),'Planned GPT slot is occupied')
  ent=bytearray(128);ent[:16]=uuid.UUID(p['type_guid']).bytes_le;ent[16:32]=uuid.UUID(p['guid']).bytes_le;struct.pack_into('<QQQ',ent,32,p['offset']//512,(p['offset']+p['bytes'])//512-1,p['attributes']);n=p['name'].encode('utf-16le');require(len(n)<=72,'Partition name too long');ent[56:56+len(n)]=n;table[off:off+128]=ent
 backup_lba=layout['backup']
 header=bytearray(layout['header'])
 if disk_bytes is not None:
  require(disk_bytes%512==0,'Disk size must be sector aligned')
  backup_lba=disk_bytes//512-1
  require(backup_lba>table_sectors+2,'Disk is too small for the expanded GPT')
  struct.pack_into('<Q',header,32,backup_lba)
  struct.pack_into('<Q',header,48,backup_lba-table_sectors-1)
 struct.pack_into('<I',header,88,zlib.crc32(table));struct.pack_into('<I',header,16,0);struct.pack_into('<I',header,16,zlib.crc32(header[:92]))
 backup=bytearray(header);struct.pack_into('<QQ',backup,24,backup_lba,1);struct.pack_into('<Q',backup,72,backup_lba-table_sectors);struct.pack_into('<I',backup,16,0);struct.pack_into('<I',backup,16,zlib.crc32(backup[:92]))
 return bytes(table),bytes(header),bytes(backup)
