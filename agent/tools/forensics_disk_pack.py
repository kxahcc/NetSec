from __future__ import annotations

import struct
import uuid
import zlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import bounded_int, descriptor, workspace_path
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired


GPT_ENTRY_LIMIT = 128
GPT_ENTRY_SIZE_LIMIT = 1024
GPT_TABLE_BYTES_LIMIT = 128 * 1024
_MBR_TYPES = {
    0x05: "extended_chs",
    0x07: "ntfs_exfat",
    0x0B: "fat32_chs",
    0x0C: "fat32_lba",
    0x0E: "fat16_lba",
    0x0F: "extended_lba",
    0x82: "linux_swap",
    0x83: "linux",
    0x8E: "linux_lvm",
    0xAF: "hfs_hfsplus",
    0xEE: "gpt_protective",
    0xEF: "efi_system",
    0xFD: "linux_raid",
}
_GPT_TYPES = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "efi_system",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "linux_filesystem",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "linux_swap",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "linux_lvm",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "microsoft_basic_data",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "microsoft_reserved",
    "21686148-6449-6e6f-744e-656564454649": "bios_boot",
    "48465300-0000-11aa-aa11-00306543ecac": "apple_hfs",
}


def _read_at(handle, offset: int, size: int, image_size: int) -> bytes:
    if offset < 0 or size <= 0 or offset + size > image_size:
        return b""
    handle.seek(offset)
    return handle.read(size)


def _guid(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw)) if len(raw) == 16 else ""


def _c_string(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()


def _detect_filesystem(
    handle,
    start_offset: int,
    partition_size: int,
    image_size: int,
) -> dict[str, Any] | None:
    if partition_size < 512 or start_offset + 512 > image_size:
        return None
    boot = _read_at(handle, start_offset, 512, image_size)
    if len(boot) < 512:
        return None
    if boot[3:11] == b"NTFS    " and boot[510:512] == b"\x55\xaa":
        bytes_per_sector, sectors_per_cluster = struct.unpack_from("<HB", boot, 11)
        if 512 <= bytes_per_sector <= 4096 and sectors_per_cluster > 0:
            total_sectors, mft_lcn = struct.unpack_from("<QQ", boot, 40)
            serial = struct.unpack_from("<Q", boot, 72)[0]
            return {
                "type": "ntfs",
                "bytes_per_sector": bytes_per_sector,
                "sectors_per_cluster": sectors_per_cluster,
                "total_sectors": total_sectors,
                "mft_lcn": mft_lcn,
                "volume_serial": f"0x{serial:016x}",
            }
    if boot[:4] == b"XFSB":
        block_size = struct.unpack_from("<I", boot, 4)[0]
        data_blocks = struct.unpack_from("<Q", boot, 8)[0]
        ag_blocks, ag_count = struct.unpack_from("<II", boot, 84)
        version, sector_size, inode_size = struct.unpack_from("<HHH", boot, 100)
        return {
            "type": "xfs",
            "block_size": block_size,
            "data_blocks": data_blocks,
            "ag_blocks": ag_blocks,
            "allocation_group_count": ag_count,
            "sector_size": sector_size,
            "inode_size": inode_size,
            "version": version,
            "uuid": _guid(boot[32:48]),
        }
    ext_data = (
        _read_at(handle, start_offset + 1024, 2048, image_size)
        if partition_size >= 3072
        else b""
    )
    if len(ext_data) >= 120 and struct.unpack_from("<H", ext_data, 56)[0] == 0xEF53:
        block_log = struct.unpack_from("<I", ext_data, 24)[0]
        block_size = 1024 << block_log if block_log <= 6 else 0
        inode_count, block_count = struct.unpack_from("<II", ext_data, 0)
        free_blocks = struct.unpack_from("<I", ext_data, 12)[0]
        free_inodes = struct.unpack_from("<I", ext_data, 16)[0]
        compat, incompat, ro_compat = struct.unpack_from("<III", ext_data, 92)
        fs_type = "ext4" if incompat & 0x40 or incompat & 0x80 or ro_compat & 0x400 else "ext3" if compat & 0x4 else "ext2"
        return {
            "type": fs_type,
            "block_size": block_size,
            "block_count": block_count,
            "inode_count": inode_count,
            "free_blocks": free_blocks,
            "free_inodes": free_inodes,
            "volume_label": _c_string(ext_data[120:136]),
            "uuid": _guid(ext_data[104:120]),
            "feature_compat": f"0x{compat:08x}",
            "feature_incompat": f"0x{incompat:08x}",
            "feature_ro_compat": f"0x{ro_compat:08x}",
            "parse_error": "" if block_size else "invalid block size logarithm",
        }
    if boot[0] in {0xEB, 0xE9} and boot[510:512] == b"\x55\xaa":
        bytes_per_sector, sectors_per_cluster, reserved, fat_count, root_entries = struct.unpack_from("<HBHBH", boot, 11)
        total_16 = struct.unpack_from("<H", boot, 19)[0]
        fat_size_16 = struct.unpack_from("<H", boot, 22)[0]
        total_32 = struct.unpack_from("<I", boot, 32)[0]
        fat_size_32 = struct.unpack_from("<I", boot, 36)[0]
        volume_label = boot[71:82].decode("ascii", "replace").strip("\x00 ")
        fs_label = boot[82:90].decode("ascii", "replace").strip("\x00 ")
        total_sectors = total_16 or total_32
        fat_size = fat_size_16 or fat_size_32
        if (
            512 <= bytes_per_sector <= 4096
            and sectors_per_cluster
            and total_sectors
            and fat_size
            and ("fat" in fs_label.casefold() or volume_label)
        ):
            data_sectors = total_sectors - reserved - fat_count * fat_size - (root_entries * 32) // bytes_per_sector
            cluster_count = max(0, data_sectors // sectors_per_cluster)
            fs_type = "fat32" if fat_size_16 == 0 and fat_size_32 else "fat12" if cluster_count < 4085 else "fat16"
            return {
                "type": fs_type,
                "bytes_per_sector": bytes_per_sector,
                "sectors_per_cluster": sectors_per_cluster,
                "total_sectors": total_sectors,
                "fat_count": fat_count,
                "cluster_count": cluster_count,
                "volume_label": volume_label,
                "fs_label": fs_label,
            }
    btrfs_raw = (
        _read_at(handle, start_offset + 0x10000, 0x300, image_size)
        if partition_size >= 0x10000 + 0x22B
        else b""
    )
    if len(btrfs_raw) >= 0x22B and btrfs_raw[64:72] == b"_BHRfS_M":
        total_bytes, bytes_used = struct.unpack_from("<QQ", btrfs_raw, 0x70)
        sector_size, node_size = struct.unpack_from("<II", btrfs_raw, 0x90)
        return {
            "type": "btrfs",
            "total_bytes": total_bytes,
            "bytes_used": bytes_used,
            "sector_size": sector_size,
            "node_size": node_size,
            "uuid": _guid(btrfs_raw[0x20:0x30]),
            "volume_label": _c_string(btrfs_raw[0x12B:0x22B]),
        }
    return None


def _parse_mbr(sector: bytes, image_size: int) -> dict[str, Any] | None:
    if len(sector) < 512 or sector[510:512] != b"\x55\xaa":
        return None
    entries: list[dict[str, Any]] = []
    protective = False
    for index in range(4):
        offset = 446 + index * 16
        status, _chs, partition_type, _chs2, start_lba, sectors = struct.unpack_from(
            "<B3sB3sII", sector, offset
        )
        if sectors == 0 and partition_type == 0:
            continue
        start_offset = start_lba * 512
        size_bytes = sectors * 512
        within_image = start_offset + size_bytes <= image_size
        protective = protective or partition_type == 0xEE
        entries.append(
            {
                "index": index,
                "scheme": "mbr",
                "type_code": f"0x{partition_type:02x}",
                "type": _MBR_TYPES.get(partition_type, f"mbr_0x{partition_type:02x}"),
                "bootable": status == 0x80,
                "start_lba": start_lba,
                "end_lba": start_lba + sectors - 1 if sectors else start_lba,
                "start_offset": start_offset,
                "size_bytes": size_bytes,
                "within_image": within_image,
                "filesystem": None,
            }
        )
    return {
        "disk_signature": f"0x{struct.unpack_from('<I', sector, 440)[0]:08x}",
        "protective_mbr": protective,
        "partition_count": len(entries),
        "partitions": entries,
    }


def _parse_gpt(handle, image_size: int, sector_size: int) -> dict[str, Any] | None:
    header = _read_at(handle, sector_size, sector_size, image_size)
    if len(header) < 92 or header[:8] != b"EFI PART":
        return None
    (
        _signature,
        revision,
        header_size,
        declared_crc,
        _reserved,
        current_lba,
        backup_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid_raw,
        entries_lba,
        entry_count,
        entry_size,
        entries_crc,
    ) = struct.unpack_from("<8sIIIIQQQQ16sQIII", header, 0)
    issues: list[str] = []
    if header_size < 92 or header_size > sector_size or header_size > len(header):
        issues.append("GPT header size is invalid")
        header_crc_valid = False
    else:
        crc_buffer = bytearray(header[:header_size])
        crc_buffer[16:20] = b"\x00\x00\x00\x00"
        header_crc_valid = (zlib.crc32(crc_buffer) & 0xFFFFFFFF) == declared_crc
        if not header_crc_valid:
            issues.append("GPT header CRC mismatch")
    partitions: list[dict[str, Any]] = []
    entry_table_valid = False
    table_truncated = False
    if entry_count > GPT_ENTRY_LIMIT or entry_size < 128 or entry_size > GPT_ENTRY_SIZE_LIMIT:
        issues.append("GPT entry table exceeds bounded limits")
        table_truncated = True
    else:
        table_size = entry_count * entry_size
        if table_size > GPT_TABLE_BYTES_LIMIT:
            issues.append("GPT entry table exceeds byte limit")
            table_truncated = True
        else:
            table = _read_at(handle, entries_lba * sector_size, table_size, image_size)
            if len(table) != table_size:
                issues.append("GPT entry table is outside the image")
            else:
                entry_table_valid = (zlib.crc32(table) & 0xFFFFFFFF) == entries_crc
                if not entry_table_valid:
                    issues.append("GPT entry table CRC mismatch")
                for index in range(entry_count):
                    if index % 32 == 0:
                        raise_if_deadline_expired()
                    raw = table[index * entry_size : index * entry_size + 128]
                    if raw[:16] == b"\x00" * 16:
                        continue
                    type_guid = _guid(raw[:16])
                    unique_guid = _guid(raw[16:32])
                    first_lba, last_lba, attributes = struct.unpack_from("<QQQ", raw, 32)
                    name = raw[56:128].decode("utf-16le", "replace").split("\x00", 1)[0]
                    start_offset = first_lba * sector_size
                    sectors = last_lba - first_lba + 1 if last_lba >= first_lba else 0
                    size_bytes = sectors * sector_size
                    within_image = last_lba >= first_lba and start_offset + size_bytes <= image_size
                    partitions.append(
                        {
                            "index": index,
                            "scheme": "gpt",
                            "type_guid": type_guid,
                            "type": _GPT_TYPES.get(type_guid, "gpt_unknown"),
                            "unique_guid": unique_guid,
                            "first_lba": first_lba,
                            "last_lba": last_lba,
                            "start_offset": start_offset,
                            "size_bytes": size_bytes,
                            "attributes": f"0x{attributes:016x}",
                            "name": name[:128],
                            "within_image": within_image,
                            "filesystem": None,
                        }
                    )
    return {
        "revision": f"0x{revision:08x}",
        "header_size": header_size,
        "header_crc_valid": bool(header_crc_valid),
        "entry_crc_valid": bool(entry_table_valid),
        "current_lba": current_lba,
        "backup_lba": backup_lba,
        "backup_lba_within_image": backup_lba * sector_size < image_size,
        "first_usable_lba": first_usable_lba,
        "last_usable_lba": last_usable_lba,
        "disk_guid": _guid(disk_guid_raw),
        "entry_table_lba": entries_lba,
        "entry_count_declared": entry_count,
        "entry_size": entry_size,
        "entry_count_nonempty": len(partitions),
        "valid": bool(header_crc_valid and entry_table_valid and not issues),
        "issues": issues,
        "truncated": table_truncated,
        "partitions": partitions,
    }


def inspect_disk_layout(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    path = workspace_path(workspace, arguments.get("path"), required=True)
    assert path is not None
    if not path.is_file():
        raise CapabilityArgumentError("disk image path must be a workspace file")
    sector_size = bounded_int(
        arguments, "sector_size", default=512, minimum=512, maximum=4096
    )
    if sector_size not in {512, 4096}:
        raise CapabilityArgumentError("sector_size must be 512 or 4096")
    image_size = path.stat().st_size
    source = f"workspace:{path.relative_to(workspace.resolve()).as_posix()}"
    issues: list[str] = []
    truncated = False
    with path.open("rb") as handle:
        first_sector = _read_at(handle, 0, 512, image_size)
        mbr = _parse_mbr(first_sector, image_size) if len(first_sector) == 512 else None
        gpt = _parse_gpt(handle, image_size, sector_size)
        if gpt is not None:
            container = "gpt"
            recognized = True
            partitions = list(gpt["partitions"])
            issues.extend(gpt["issues"])
            truncated = truncated or bool(gpt["truncated"])
        elif mbr is not None and mbr["partitions"]:
            container = "mbr"
            recognized = True
            partitions = list(mbr["partitions"])
            if mbr["protective_mbr"]:
                issues.append("protective MBR present but GPT header is missing")
        else:
            filesystem = _detect_filesystem(handle, 0, image_size, image_size)
            if filesystem is not None:
                container = "raw"
                recognized = True
                partitions = [
                    {
                        "index": 0,
                        "scheme": "raw",
                        "type": filesystem["type"],
                        "start_lba": 0,
                        "start_offset": 0,
                        "size_bytes": image_size,
                        "within_image": True,
                        "filesystem": filesystem,
                    }
                ]
            else:
                container = "unknown"
                recognized = False
                partitions = []
                if image_size < 512:
                    issues.append("image is smaller than one sector")
        if len(partitions) > 128:
            partitions = partitions[:128]
            truncated = True
        for index, partition in enumerate(partitions):
            if index % 8 == 0:
                raise_if_deadline_expired()
            if not partition["within_image"]:
                message = f"partition {partition['index']} extends beyond the image"
                if message not in issues:
                    issues.append(message)
                partition["filesystem"] = None
                continue
            if partition.get("filesystem") is None:
                partition["filesystem"] = _detect_filesystem(
                    handle,
                    int(partition["start_offset"]),
                    int(partition["size_bytes"]),
                    image_size,
                )
    valid = bool(recognized and not issues)
    mbr_summary = (
        {
            "disk_signature": mbr["disk_signature"],
            "protective_mbr": mbr["protective_mbr"],
            "partition_count": mbr["partition_count"],
        }
        if mbr is not None
        else None
    )
    gpt_payload = (
        {key: value for key, value in gpt.items() if key != "partitions"}
        if gpt is not None
        else None
    )
    return {
        "kind": "forensics_disk_layout",
        "status": "ok",
        "summary": (
            f"{container} disk image with {len(partitions)} partition(s)"
            if recognized
            else "disk image has no recognized partition table or filesystem"
        ),
        "payload": {
            "source": source,
            "image_size": image_size,
            "sector_size": sector_size,
            "container": container,
            "recognized": recognized,
            "valid": valid,
            "mbr": mbr_summary,
            "gpt": gpt_payload,
            "partitions": partitions,
            "issues": issues,
            "limits": {
                "gpt_entries": GPT_ENTRY_LIMIT,
                "gpt_entry_size": GPT_ENTRY_SIZE_LIMIT,
                "gpt_table_bytes": GPT_TABLE_BYTES_LIMIT,
            },
            "truncated": truncated,
        },
    }


def build_forensics_disk_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_disk_layout(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="forensics-disk",
            domains=("forensics", "disk", "filesystem", "partition"),
            description="Read-only partition-table and filesystem-superblock inspection for disk images.",
            capabilities=(
                descriptor(
                    "forensics.disk.layout.inspect",
                    ("forensics", "disk", "filesystem", "partition"),
                    "Inspect MBR/GPT partition tables and bounded ext2/3/4, NTFS, FAT12/16/32, XFS and Btrfs metadata without mounting or modifying the image.",
                    input_schema={
                        "path": {"type": "string", "required": True},
                        "sector_size": {
                            "type": "integer",
                            "required": False,
                            "enum": [512, 4096],
                        },
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "forensics.disk.layout.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            },
        },
    )
