# Developer map

This page is the shortest route from a user-facing command to the code that
actually performs the work. It describes the current structure, not a promise
that every research path is fully reproducible on a clean host.

## 1. Find the entrypoint

| Task | Start here | What it coordinates |
| --- | --- | --- |
| Download and verify the official recovery | `tools/prepare_recovery.py` | Pinned lock file, ZIP verification, sparse extraction, raw-image verification |
| Inspect GPT, boot images, liblp and initramfs | `tools/inspect_recovery.py` | `boot()` dispatches to separate Android boot and vendor-boot parsers; GPT primitives live in `disk_layout.py` |
| Build a local recovery/vendor view | `tools/assemble_native_android.py` or `tools/build_vendor_view.py` | Selects the local source, build assets and output format |
| Build a QEMU-only external lab view | `tools/assemble_external_lab.py` | Creates a disposable QCOW2 image; does not target physical disks |
| Plan/apply an internal installation | `tools/installer_console.py` → `tools/dualboot_installer.py` | Console handles discovery, explicit target selection and exact confirmation; the facade delegates to `installer_plan.py` and `installer_apply.py` |
| Update an existing external SSD | `tools/update_external_ssd_macos.py --version N` | Version-specific manifest and image selection, host identity guards and verified writes |
| Initialize or deploy a Toolbox USB | `toolkit/live/root/opt/gbrunch/storage.py` / `trial.py` | USB-only workspace setup and trial deployment |
| Maintain userdata | `tools/maintain_external_ssd_macos.py` | Host wrapper; `tools/maintain_userdata_guest.py` owns isolated guest operations |

Do not start by reading the largest file. Start at the command, follow the
function it calls, and then read the one lower-level module that owns that
operation.

## 2. Shared layers

| Module | Owns | Must not own |
| --- | --- | --- |
| `tools/disk_layout.py` | GPT parsing, both-copy validation, layout snapshots, entry allocation and primary/backup GPT payload creation | Target-device selection, installer policy, user prompts or writing to a disk |
| `tools/dualboot_installer.py` | Device identity, installation planning, source/target policy, bounded partition copying, readback and apply sequence | A second implementation of GPT parsing or GPT entry encoding |
| `tools/inspect_recovery.py` | Android boot/vendor-boot, liblp, ramdisk compression and CPIO inspection | GPT parsing or installation policy |
| `tools/prepare_recovery.py` | Pinned Recovery URL/ZIP/raw-image verification and shared Recovery resolution | Vendor assembly or disk installation |
| `tools/toolbox_source.py` | Verifies the local source build and exposes it read-only to the Toolbox workflow | GPT binary encoding or installation UI |
| `tools/bootstrap.py` | Restore pinned, redistributable host/build assets through named actions | Recovery-derived payloads or physical-disk writes |

The intended dependency direction is:

```text
CLI / desktop action
        |
        v
workflow module
        |
        +------> disk_layout.py       (GPT format and geometry)
        |
        +------> inspect_recovery.py  (Android image formats)
        |
        +------> prepare_recovery.py  (pinned source acquisition)
        |
        v
validated output / report
```

The installer path is deliberately split between presentation and policy:

1. `installer_console.py` filters sysfs whole-disk candidates, records inspection
   failures, requires exactly one verified source, and accepts only a listed
   internal destination selected by the operator.
2. It displays the generated partition plan and requires the exact plan-derived
   confirmation token. It never selects a target automatically.
3. `dualboot_installer.py` rechecks disk identity, source profile, Windows
   partition identity and GPT snapshots before preparing any payload.
4. Prepared EFI/log images are copied only into plan-bounded extents and read
   back. The userdata formatter is bounded by the planned userdata extent.
5. GPT is committed backup-first, then primary, read back and rolled back on
   an interrupted or failed commit. UEFI registration happens after GPT commit.

Recovery image parsing follows the same ownership rule: `_inspect_android_boot()`
owns Android boot v3/v4 headers, `_inspect_vendor_boot()` owns vendor-boot
v3/v4 headers, and `boot()` only validates the output name, dispatches the
format parser and writes the common report.

## 2.1 Asset staging and standalone USB preparation

| Stage | Entrypoint | Responsibility |
| --- | --- | --- |
| Stage native Android assets | `tools/prepare_native_assets.py` | Joins the local XE manifest with module/firmware inventory; emits a template with target-specific boot and vbmeta tokens |
| Stage standalone runtime | `tools/build_standalone_assets.py` | Reuses the open-source native asset tree, appends the local vendor-builder overlay to the V7 tool initrd, and writes provenance |
| Stage external-lab bundle | `tools/prepare_external_lab_assets.py` | Builds an owned EFI loader/ESP, copies local compatibility assets, and creates a hash manifest and archive |
| Assemble standalone USB contents | `tools/prepare_standalone_guest.py` | Runs only in the marked QEMU preparation VM; writes the disposable USB GPT and installer extents, then verifies GPT, installer partitions and payload readback |
| Select and prepare a physical USB | `tools/prepare_standalone_usb_macos.py` | macOS host checks whole-disk USB identity, displays the exact erase confirmation, exposes only that USB plus work/source images to QEMU, then verifies the guest result |

The standalone USB path is a two-sided boundary: the macOS wrapper never
passes internal disks to QEMU, while the guest writer independently requires
the QEMU marker and exact USB serial before writing. The raw USB is selected
and confirmed by the operator; it is never auto-discovered as a destination.

### Installer internals

```
installer_console.py
    -> dualboot_installer.py  (CLI + compatibility exports)
        -> installer_plan.py  (device identity, source/Windows policy, allocation)
            -> disk_layout.py (GPT format parsing and metadata)
        -> installer_apply.py (payload preparation, bounded writes, GPT transaction)
            -> installer_plan.py
            -> disk_layout.py
```

`dualboot_installer.py` remains the stable import/CLI surface for existing
callers. The implementation layers do not import the facade; GPT byte-format
code does not depend on installer policy. USB initrd and USB/standalone source
bundles must include both implementation modules plus their transitive local
dependencies (`toolbox_source.py` and `prepare_recovery.py` for NBD identity).

The arrows are directional. A low-level module must not import an installer,
a CLI, a Toolbox screen or a packaging script. In particular,
`inspect_recovery.py` consumes `disk_layout.py`; it must never become the
owner of GPT parsing again.

## 3. Packaging is a dependency boundary

A module that works in the repository can still fail after packaging if its
imports are not shipped beside it. When adding an import, check all relevant
source lists and runtime payloads:

- `tools/package_installer.py`: USB and standalone source bundles.
- `tools/build_installer_usb.py`: `SOURCE_TOOLS` copied into the installer initrd; keep its local Python import closure complete.
- `tools/package_userdata.py`: diagnostic and reset source bundles.
- `tools/build_userdata_vm.py`: files copied into the isolated userdata initrd.
- `toolkit/build/build-in-container.sh`: Python files copied into the live Toolbox.
- `tools/test_installer_block_guest.py`: import-safe and helper-only checks.

Tests that deliberately use the compatibility facade
(`import dualboot_installer`) should say so. New production consumers should
import a lower-level primitive from the module that owns it.

## 4. Conventions for new code

1. Importing a module defines functions and constants; it must not download,
   build, extract, mount, prompt or write output. Put execution behind
   `main()` or an explicitly called workflow function.
2. Use one small `main()` to parse arguments, select a workflow and report its
   result. Keep detailed format handling and safety checks in the module that
   owns that format or operation.
3. Use explicit validation exceptions for input, bounds, identity and readback
   checks. Do not use `assert` for runtime safety; `python -O` removes it.
4. Keep writes behind a plan or an explicit action. Validate the source,
   destination, bounds and expected bytes immediately before writing, then
   read back what was written.
5. Before adding a helper, search for an existing owner. Add a module only when
   it creates a real boundary with a clear name and a small public API.
6. When an import changes, update release-bundle and VM/ISO source manifests
   in the same change, then test the packaged path where practical.

## 5. Tests

The fast, hardware-independent checks run as independent GitHub Actions steps. Each domain can be run on its own:

```sh
python -m compileall -q .
python tools/test_installer_block_guest.py --helpers-only
python tools/test_asset_builders.py
python tools/test_standalone_preparation.py
python -O tools/test_installer_block_guest.py --helpers-only
python -O tools/test_asset_builders.py
python -O tools/test_standalone_preparation.py
```

The core helper suite exercises GPT geometries, primary/backup metadata,
bounded copy/readback, Recovery extraction, sparse-super chunks, import safety
and write-critical validation. `test_asset_builders.py` covers native,
standalone and external-lab packaging; `test_standalone_preparation.py` covers
the USB writer, source-image verification, macOS disk selection and installer
source-bundle closure. All three suites also run under `python -O`. QEMU integration, macOS raw-disk operations and
physical HP boot/radio tests are separate evidence and must not be inferred
from a passing helper run.
