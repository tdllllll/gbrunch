#!/usr/bin/env python3
"""GBRUNCH installer CLI and compatibility exports.

Device policy and plans are implemented in installer_plan.py. Payload staging,
bounded writes, GPT transactions and UEFI registration are implemented in
installer_apply.py. GPT binary formats are implemented in disk_layout.py.
"""

import argparse
import json
import pathlib
import subprocess
import tempfile

from disk_layout import (
    capacity,
    gpt,
    gpt_payload,
    next_free_gpt_index,
    read_layout,
    require,
)
from installer_plan import (
    BASIC,
    COMPAT_HASH,
    ESP,
    EXPECTED,
    GiB,
    MiB,
    SOURCE_GUIDS,
    _allocate_new_partitions,
    _inspect_source_profile,
    _inspect_windows_target,
    _unallocated_extents,
    _validate_planned_partition,
    _validate_userdata_size,
    digest,
    identity,
    make_plan,
    sha_file,
    sha_range,
    standalone_loop_identity,
    unmounted,
    validate_plan_layout,
)
from installer_apply import (
    Writer,
    _boot_entry_ids,
    _boot_order,
    _cleanup_payloads,
    _commit_planned_gpt,
    _copy_non_userdata_partitions,
    _format_userdata_partition,
    _inspect_apply_disks,
    _prepare_apply_payloads,
    _prepare_target_efi_image,
    _prepare_target_log_image,
    _register_uefi_entry,
    _restore_original_gpt,
    _save_original_gpt_snapshot,
    _validate_apply_request,
    _write_and_commit_plan,
    apply_plan,
    command,
    copy_partition,
    prepare_payloads,
    save,
    write_all,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--userdata-gib", type=int, default=32)
    parser.add_argument("--plan", type=pathlib.Path, required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--confirm")
    parser.add_argument("--logs", type=pathlib.Path)
    parser.add_argument(
        "--assets",
        type=pathlib.Path,
        default=pathlib.Path("/installer"),
    )
    parser.add_argument("--fixture", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.apply:
        require(
            args.logs is not None and args.confirm is not None,
            "Apply requires logs and exact confirmation",
        )
        plan = json.loads(args.plan.read_text())
        requested_source = str(pathlib.Path(args.source).resolve())
        requested_target = str(pathlib.Path(args.target).resolve())
        require(
            requested_source == plan["source"]["path"]
            and requested_target == plan["target"]["path"],
            "Requested disks differ from saved plan",
        )
        result = apply_plan(
            plan,
            args.logs,
            args.assets,
            args.confirm,
            args.fixture,
        )
        print(json.dumps(result, indent=2))
        return

    require(not args.plan.exists(), "Refusing to overwrite a plan")
    plan = make_plan(
        args.source,
        args.target,
        args.userdata_gib,
        args.fixture,
    )
    args.plan.write_text(json.dumps(plan, indent=2) + "\n")
    print(json.dumps(plan, indent=2))
    print(
        "To apply this exact plan, confirmation is INSTALL "
        + plan["plan_sha256"][:12]
    )


if __name__ == "__main__":
    main()
