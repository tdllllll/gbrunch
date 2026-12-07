#!/usr/bin/env python3
"""Interactive installer UI; users choose and confirm every destination explicitly."""

import datetime
import json
import pathlib
import traceback

from dualboot_installer import (
    SOURCE_GUIDS,
    apply_plan,
    identity,
    make_plan,
)
from disk_layout import read_layout


LOG_ROOT = pathlib.Path("/logs")
SYSFS_BLOCK_ROOT = pathlib.Path("/sys/class/block")
DEVICE_ROOT = pathlib.Path("/dev")
INSTALLER_ASSETS = pathlib.Path("/installer")


def create_session_directory(log_root=LOG_ROOT):
    """Create a unique directory for discovery, planning and installation logs."""
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y%m%d-%H%M%S"
    )
    session = log_root / ("install-" + timestamp)
    session.mkdir()
    return session


def is_candidate_disk_node(node, standalone):
    """Filter sysfs entries before attempting whole-disk identity inspection."""
    name = node.name
    if (node / "partition").exists():
        return False
    if name.startswith(("ram", "dm-", "md")):
        return False
    if name.startswith("loop") and not standalone:
        return False
    return True


def discover_disks(standalone, sysfs_root=SYSFS_BLOCK_ROOT, device_root=DEVICE_ROOT):
    """Inspect candidate disks and identify USB devices with the expected source GUIDs."""
    disks = []
    sources = []
    inspection_errors = {}

    for node in sorted(sysfs_root.iterdir()):
        if not is_candidate_disk_node(node, standalone):
            continue

        device_path = device_root / node.name
        try:
            metadata = identity(device_path)
            partitions = read_layout(device_path)["parts"]
            disks.append(metadata)

            partitions_by_name = {
                partition["name"]: partition
                for partition in partitions
            }
            has_source_guids = all(
                partitions_by_name.get(name, {}).get("guid") == expected_guid
                for name, expected_guid in SOURCE_GUIDS.items()
            )
            if metadata["usb"] and has_source_guids:
                sources.append(metadata)
        except Exception as exc:
            inspection_errors[str(device_path)] = repr(exc)

    return disks, sources, inspection_errors


def save_discovery_errors(session, errors):
    """Persist rejected-device details without hiding them from the operator."""
    path = session / "disk-inspection-errors.json"
    path.write_text(json.dumps(errors, indent=2) + "\n")


def display_disks(disks):
    """Show every successfully inspected whole disk before destination selection."""
    for disk in disks:
        media_type = "USB" if disk["usb"] else "internal"
        size_gb = disk["bytes"] / 1e9
        print(
            f"{disk['path']} | {size_gb:.1f} GB | "
            f"{media_type} | serial {disk['serial']!r}"
        )


def choose_source(sources, standalone):
    """Require exactly one verified Googlebook source; never guess between disks."""
    if len(sources) != 1:
        if standalone:
            message = (
                "Exactly one verified Googlebook source is required. "
                "For standalone installation, connect only this installer USB."
            )
        else:
            message = (
                "Connect exactly one working V7 Googlebook SSD, "
                "then reboot this installer."
            )
        raise ValueError(message)

    source = sources[0]["path"]
    print("\nGooglebook source: " + source)
    return source


def choose_target(disks, input_fn=input):
    """Accept only an internal disk already shown in the discovery list."""
    internal_paths = {
        disk["path"]
        for disk in disks
        if not disk["usb"]
    }
    target = input_fn(
        "Enter the INTERNAL destination disk shown above, or press Enter to cancel: "
    ).strip()

    if not target:
        return None
    if target not in internal_paths:
        raise ValueError("Choose an internal disk from the displayed list.")
    return target


def display_plan(plan):
    """Print the exact reviewed allocation and derive its confirmation token."""
    print(f"Destination: {plan['target']['path']} | serial {plan['target']['serial']!r}\n")
    print(
        f"Allocate {plan['required_bytes'] / 1e9:.2f} GB in unallocated space.\n"
        f"Create {len(plan['new_partitions'])} Googlebook partitions, "
        "including fresh 32 GiB Android data.\n"
        "Existing Windows partitions and Windows EFI files remain intact.\n"
        "A new Googlebook EFI entry is appended after the existing boot entries.\n"
    )
    print("Partition plan:")
    for partition in plan["new_partitions"]:
        size_mib = partition["bytes"] / (1 << 20)
        print(f"  {partition['name']:27s} {size_mib:9.1f} MiB")

    return "INSTALL " + plan["plan_sha256"][:12]


def confirm_plan(token, input_fn=input):
    """Require the exact displayed plan token; every other answer cancels."""
    print(
        "\nHave a current Windows backup before installing.\n"
        "To perform this exact installation, type: " + token
    )
    answer = input_fn("Confirmation (Enter cancels): ").strip()
    if answer != token:
        print("Cancelled. No installation writes occurred.")
        return None
    return answer


def execute_install(plan, session, confirmation, assets=INSTALLER_ASSETS):
    """Apply only the plan whose exact confirmation was just supplied."""
    print("\nInstalling. Keep all drives connected and power attached.\n")
    result = apply_plan(
        plan,
        session / "operation",
        assets,
        confirmation,
    )

    print(
        "\nCopy and partition installation completed.\n"
        "Windows retains its boot priority.\n"
    )
    if not result.get("uefi_entry_created"):
        print(
            "UEFI entry registration needs attention. "
            "Preserve the logs; do not reinstall."
        )

    return result


def display_completion(result, standalone, session, input_fn=input):
    """Tell the operator how to boot and where persistent logs were stored."""
    if standalone:
        disconnect_message = "Shut down, disconnect the installer USB, and select GBRUNCH"
    else:
        disconnect_message = (
            "Shut down, disconnect BOTH external drives, and select GBRUNCH"
        )

    print(
        disconnect_message
        + " from the HP boot menu.\n"
        "Your existing external Googlebook SSD remains a separate fallback.\n"
        "Logs are on the installer USB in "
        + session.name
    )
    input_fn("Press Enter to shut down: ")


def main():
    """Run discovery, interactive review, exact confirmation and installation."""
    session = create_session_directory()
    standalone = pathlib.Path(
        "/run/standalone-source-verified.json"
    ).exists()

    print("\nGBRUNCH experimental internal installer\n")
    if standalone:
        introduction = (
            "Uses the locally assembled Lenovo recovery and V7 fixes on this USB."
        )
    else:
        introduction = "Copies your tested V7 external SSD."

    print(
        introduction
        + "\nWindows must already have unallocated space.\n"
        "Windows is not resized. The internal install starts with fresh Android data.\n"
    )

    disks, sources, inspection_errors = discover_disks(standalone)
    save_discovery_errors(session, inspection_errors)
    display_disks(disks)

    source = choose_source(sources, standalone)
    target = choose_target(disks)
    if target is None:
        return

    print("\nInspecting source and destination. No writes to either disk.\n")
    plan = make_plan(source, target, 32)
    (session / "inspection-plan.json").write_text(
        json.dumps(plan, indent=2) + "\n"
    )

    token = display_plan(plan)
    confirmation = confirm_plan(token)
    if confirmation is None:
        return

    result = execute_install(plan, session, confirmation)
    display_completion(result, standalone, session)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("\nStopped: " + str(exc))
        traceback.print_exc()
        try:
            with open("/logs/installer-error.txt", "a") as error_log:
                traceback.print_exc(file=error_log)
        except OSError:
            pass
        input("\nPreserve the installer USB logs. Press Enter to shut down: ")
