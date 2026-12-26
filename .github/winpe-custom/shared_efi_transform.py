#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""shared_efi_transform.py - adapt SharkyWoA v1.9.3 WinShengPeInstall.cmd for the
macOS + Windows shared-EFI layout (YF-97: winesp = 1 GiB shared ESP).

This module is a pure text transformer.  The upstream v1.9.3 generated
WinShengPeInstall.cmd is passed through `transform_install_cmd()`; the
returned text adds ONLY the shared-EFI backup/restore steps and their helper
labels.  DISM/driver/registry/bcdboot/GptGuard logic is untouched.

Transform points in the generated script (all matched by assertions):
  * after  `echo MODE=dual UFS_DISK=... >> "%LOG%"`  (before any diskpart/format)
      -> call :shared_efi_backup
  * right before `echo [5b/6] ...`  (after bcdboot + BCD edits + esp_backup)
      -> call :shared_efi_restore
  * append the :shared_efi_* labels at EOF.

It never adds WinShengUefiFlash / --dualboot / boot_a / boot_b references.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import sys
from pathlib import Path

TRANSFORMER_VERSION = "shared-efi-1.0"
MARKER = "SHARED-EFI-CUSTOM v1"
BACKUP_REL = r"WinSheng\shared_efi_backup"


class TransformError(ValueError):
    """Raised when the input is not the expected v1.9.3 generated command."""


BACKUP_CALL_BLOCK = [
    "",
    "rem ==== SHARED-EFI-CUSTOM v1: back up shared EFI before ANY format ====",
    "call :shared_efi_backup",
    'if not "!ERRORLEVEL!"=="0" goto :shared_efi_fail',
]

RESTORE_CALL_BLOCK = [
    "rem ==== SHARED-EFI-CUSTOM v1: restore UniXNU + menu cfg after bcdboot ====",
    "call :shared_efi_restore",
    'if not "!ERRORLEVEL!"=="0" goto :shared_efi_fail',
    "",
]

HELPER_BLOCK = "rem =====================================================================\nrem SHARED-EFI-CUSTOM v1 (local patch; adds backup/restore around WinPE)\nrem   backup : %SRC%\\WinSheng\\shared_efi_backup\\EFI\\UniXNU + sharky-boot.cfg\nrem   restore: after bcdboot, put EFI\\UniXNU + sharky-boot.cfg back on winesp\nrem   no boot-slot flash helper is invoked by this block\nrem =====================================================================\n\n:shared_efi_backup\nset \"SE_BACKUP=%SRC%\\WinSheng\\shared_efi_backup\"\nif defined SRC goto :shared_efi_backup_src_ok\necho [SHARED-EFI][ERROR] SRC not defined; cannot back up shared EFI.\nexit /b 1\n:shared_efi_backup_src_ok\nif defined ESP_LTR goto :shared_efi_backup_letter_ok\necho [SHARED-EFI][ERROR] ESP_LTR not defined; cannot back up shared EFI.\nexit /b 1\n:shared_efi_backup_letter_ok\nif exist \"!ESP_LTR!:\\EFI\\UniXNU\\unixnu.toml\" goto :shared_efi_backup_have_unixnu\necho [SHARED-EFI][ERROR] \"!ESP_LTR!:\\EFI\\UniXNU\\unixnu.toml\" missing.\necho [SHARED-EFI][ERROR] Refusing to format a non-shared ESP. Copy EFI/UniXNU first.\nexit /b 1\n:shared_efi_backup_have_unixnu\nif exist \"%SE_BACKUP%\" rd /s /q \"%SE_BACKUP%\" >nul 2>&1\nmkdir \"%SE_BACKUP%\\EFI\" >nul 2>&1\nif not exist \"%SE_BACKUP%\\EFI\" (\n    echo [SHARED-EFI][ERROR] Cannot create \"%SE_BACKUP%\" on winstage.\n    exit /b 1\n)\necho [SHARED-EFI] Backup start -> \"%SE_BACKUP%\" >> \"%LOG%\"\nrobocopy \"!ESP_LTR!:\\EFI\\UniXNU\" \"%SE_BACKUP%\\EFI\\UniXNU\" /E /R:1 /W:1 /NFL /NDL /NJH /NJS /NP >> \"%LOG%\" 2>&1\nset \"SE_RC=!ERRORLEVEL!\"\nif !SE_RC! GEQ 8 goto :shared_efi_backup_fail\nif not exist \"%SE_BACKUP%\\EFI\\UniXNU\\unixnu.toml\" goto :shared_efi_backup_fail\nif exist \"!ESP_LTR!:\\sharky-boot.cfg\" (\n    copy /Y \"!ESP_LTR!:\\sharky-boot.cfg\" \"%SE_BACKUP%\\sharky-boot.cfg\" >> \"%LOG%\" 2>&1\n    if not \"!ERRORLEVEL!\"==\"0\" goto :shared_efi_backup_fail\n) else (\n    echo [SHARED-EFI][WARN] sharky-boot.cfg not present; will restore nothing for it. >> \"%LOG%\"\n)\nif exist \"!ESP_LTR!:\\EFI\\Boot\" (\n    robocopy \"!ESP_LTR!:\\EFI\\Boot\" \"%SE_BACKUP%\\EFI\\Boot.orig\" /E /R:1 /W:1 /NFL /NDL /NJH /NJS /NP >> \"%LOG%\" 2>&1\n    set \"SE_RC=!ERRORLEVEL!\"\n    if !SE_RC! GEQ 8 goto :shared_efi_backup_fail\n)\n> \"%SE_BACKUP%\\BACKUP_OK.txt\" echo SHARED_EFI_BACKUP_OK\nif not \"!ERRORLEVEL!\"==\"0\" goto :shared_efi_backup_fail\necho [SHARED-EFI] Backup OK (EFI\\UniXNU + sharky-boot.cfg[if present] + EFI\\Boot.orig). >> \"%LOG%\"\nexit /b 0\n:shared_efi_backup_fail\necho [SHARED-EFI][ERROR] Backup FAILED (robocopy rc=!SE_RC!); ESP was NOT formatted.\nexit /b 1\n\n:shared_efi_restore\nif exist \"%SE_BACKUP%\\BACKUP_OK.txt\" goto :shared_efi_restore_ready\necho [SHARED-EFI][ERROR] Missing \"%SE_BACKUP%\\BACKUP_OK.txt\"; cannot restore shared EFI.\nexit /b 1\n:shared_efi_restore_ready\necho [SHARED-EFI] Restoring EFI\\UniXNU + sharky-boot.cfg after bcdboot >> \"%LOG%\"\nif not exist \"!ESP!\\EFI\" md \"!ESP!\\EFI\" >nul 2>&1\nrobocopy \"%SE_BACKUP%\\EFI\\UniXNU\" \"!ESP!\\EFI\\UniXNU\" /E /R:1 /W:1 /NFL /NDL /NJH /NJS /NP >> \"%LOG%\" 2>&1\nset \"SE_RC=!ERRORLEVEL!\"\nif !SE_RC! GEQ 8 goto :shared_efi_restore_fail\nif not exist \"!ESP!\\EFI\\UniXNU\\unixnu.toml\" goto :shared_efi_restore_fail\nif exist \"%SE_BACKUP%\\sharky-boot.cfg\" (\n    copy /Y \"%SE_BACKUP%\\sharky-boot.cfg\" \"!ESP!\\sharky-boot.cfg\" >> \"%LOG%\" 2>&1\n    if not \"!ERRORLEVEL!\"==\"0\" goto :shared_efi_restore_fail\n)\nif not exist \"!ESP!\\EFI\\Microsoft\\Boot\\bootmgfw.efi\" goto :shared_efi_restore_fail\nif not exist \"!ESP!\\EFI\\Microsoft\\Boot\\BCD\" goto :shared_efi_restore_fail\nif not exist \"!ESP!\\EFI\\Boot\\bootaa64.efi\" goto :shared_efi_restore_fail\n> \"%SE_BACKUP%\\RESTORE_OK.txt\" echo SHARED_EFI_RESTORE_OK\necho [SHARED-EFI] Restore OK: Windows EFI + EFI\\UniXNU + sharky-boot.cfg coexist. >> \"%LOG%\"\nexit /b 0\n:shared_efi_restore_fail\necho [SHARED-EFI][ERROR] Shared EFI restore FAILED; do not boot until ESP is fixed.\nexit /b 1\n\n:shared_efi_fail\necho [SHARED-EFI][STOP] Shared EFI backup/restore FAILED. Automatic reboot blocked.\necho [SHARED-EFI][STOP] Inspect \"%LOG%\" and \"%SE_BACKUP%\"; do not power-cycle blindly.\nif defined LOG if exist \"%LOG%\" type \"%LOG%\"\n:shared_efi_hold\npause\ngoto :shared_efi_hold".splitlines()

# Tokens that must NOT appear in a --flash-uefi no generated command/transform.
# (Defence in depth: a released shared-EFI command must never flash a boot slot.)
FORBIDDEN_TOKENS = (
    "WinShengUefiFlash",
    "--dualboot",
    "BootShim",
    "boot_a",
    "boot_b",
)


def _one_index(lines: list[str], predicate, label: str) -> int:
    hits = [i for i, line in enumerate(lines) if predicate(line)]
    if len(hits) != 1:
        raise TransformError(
            f"expected exactly one {label} line, found {len(hits)}; "
            f"this is not the expected v1.9.3 --flash-uefi no WinShengPeInstall.cmd"
        )
    return hits[0]


def _first_index(lines: list[str], predicate, label: str) -> int:
    hits = [i for i, line in enumerate(lines) if predicate(line)]
    if not hits:
        raise TransformError(f"no {label} line found")
    return hits[0]


def transform_install_cmd(text: str) -> str:
    """Return a shared-EFI adapted copy of an upstream generated cmd text."""
    if not text:
        raise TransformError("empty input")
    if MARKER in text:
        raise TransformError("input is already a SHARED-EFI-CUSTOM transformed script")
    if "\x00" in text:
        raise TransformError("input contains NUL bytes")

    newline = "\r\n" if "\r\n" in text else "\n"
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = norm.split("\n")

    # --- Required context: mode=dual, --flash-uefi no, 30/31/32 ---
    if "MODE=dual UFS_DISK=" not in norm:
        raise TransformError("only --mode dual scripts are supported")
    if "In-place UEFI slot flashing disabled by requested flash_uefi mode." not in norm:
        raise TransformError(
            "expected the --flash-uefi no disabled branch; refusing to transform a script "
            "that might call WinShengUefiFlash"
        )
    for tok in FORBIDDEN_TOKENS:
        if tok in norm:
            raise TransformError(f"forbidden token {tok!r} present in source (would touch a boot slot)")

    mode_i = _one_index(
        lines,
        lambda l: l.startswith("echo MODE=dual UFS_DISK=") and l.endswith(' >> "%LOG%"'),
        "echo MODE=dual ... header",
    )
    fmt_i = _first_index(
        lines,
        lambda l: ("format fs=fat32 quick label=WINESP" in l) or ("format fs=fat quick label=WINESP" in l),
        "WINESP format line",
    )
    bcd_i = _one_index(
        lines,
        lambda l: l.startswith("bcdboot !WIN_DRV!\\Windows /s !ESP! /f UEFI"),
        "bcdboot line",
    )
    fiveb_i = _one_index(
        lines,
        lambda l: l.startswith("echo [5b/6]"),
        "echo [5b/6] line",
    )
    final_i = _one_index(
        lines,
        lambda l: "call :check_ufs final" in l,
        "final check_ufs line",
    )
    if not (mode_i < fmt_i < bcd_i < fiveb_i < final_i):
        raise TransformError(
            f"unexpected anchor order: mode={mode_i} fmt={fmt_i} bcd={bcd_i} "
            f"5b={fiveb_i} final={final_i}"
        )

    # Insert the higher-index block first so indices stay valid.
    lines[fiveb_i:fiveb_i] = RESTORE_CALL_BLOCK
    lines[mode_i + 1:mode_i + 1] = BACKUP_CALL_BLOCK
    # Append helper labels at EOF (after :hold_winpe loop). Keep ASCII only.
    if lines and lines[-1] == "":
        lines.pop()
    lines.append("")
    lines.extend(HELPER_BLOCK)
    # SHARED-EFI v1.1: Windows does not auto-assign a drive letter to an ESP; assign it before backup.
    try:
        letter_i = lines.index(":shared_efi_backup_letter_ok")
    except ValueError as exc:
        raise TransformError("missing :shared_efi_backup_letter_ok anchor") from exc
    letter_fix = [
        "rem SHARED-EFI-CUSTOM v1.1: Windows does not auto-letter an ESP; assign it before backup",
        'if exist "!ESP_LTR!:\\EFI\\UniXNU\\unixnu.toml" goto :shared_efi_backup_have_unixnu',
        'echo [SHARED-EFI] Assigning drive letter !ESP_LTR!: to verified ESP Disk %UFS_DISK% Part 30...',
        '> X:\\dp_shared_esp_assign.txt echo select disk %UFS_DISK%',
        '>> X:\\dp_shared_esp_assign.txt echo select partition 30',
        '>> X:\\dp_shared_esp_assign.txt echo assign letter=!ESP_LTR!',
        'diskpart /s X:\\dp_shared_esp_assign.txt >> "%LOG%" 2>&1',
        'ping -n 4 127.0.0.1 >nul',
    ]
    lines[letter_i + 1:letter_i + 1] = letter_fix
    out = "\n".join(lines) + "\n"
    out = out.replace("\n", newline)
    verify_transformed_cmd(out)
    return out


def verify_transformed_cmd(text: str) -> dict:
    """Raise TransformError on any structural violation; return summary metrics."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = norm.split("\n")

    def need(cond: bool, msg: str) -> None:
        if not cond:
            raise TransformError(msg)

    need(MARKER in norm, "missing shared-EFI marker")
    for tok in FORBIDDEN_TOKENS:
        need(tok not in norm, f"forbidden token {tok!r} present after transform")

    def lines_exact(expect: str) -> list[int]:
        return [i for i, l in enumerate(lines) if l.strip() == expect]

    for label in (":shared_efi_backup", ":shared_efi_restore", ":shared_efi_fail", ":shared_efi_hold"):
        need(len(lines_exact(label)) == 1, f"label {label} must occur exactly once")

    backup_calls = lines_exact("call :shared_efi_backup")
    restore_calls = lines_exact("call :shared_efi_restore")
    need(len(backup_calls) == 1, f"call :shared_efi_backup count={len(backup_calls)}")
    need(len(restore_calls) == 1, f"call :shared_efi_restore count={len(restore_calls)}")
    backup_call, restore_call = backup_calls[0], restore_calls[0]

    mode_i = _one_index(lines, lambda l: l.startswith("echo MODE=dual UFS_DISK="), "MODE header")
    fmt_i = _first_index(
        lines,
        lambda l: ("format fs=fat32 quick label=WINESP" in l) or ("format fs=fat quick label=WINESP" in l),
        "WINESP format line",
    )
    bcd_i = _one_index(lines, lambda l: l.startswith("bcdboot !WIN_DRV!\\Windows /s !ESP! /f UEFI"), "bcdboot line")
    fiveb_i = _one_index(lines, lambda l: l.startswith("echo [5b/6]"), "echo [5b/6] line")
    final_i = _one_index(lines, lambda l: "call :check_ufs final" in l, "final check_ufs line")
    need(mode_i < backup_call < fmt_i, "shared_efi_backup call must be after MODE header and before ESP format")
    need(bcd_i < restore_call < fiveb_i, "shared_efi_restore call must be after bcdboot and before 5b/6")
    need(fiveb_i < final_i, "5b/6 must precede final check_ufs")

    # Helper block sanity: backup reads from ESP_LTR, restore writes to ESP.
    bi = lines_exact(":shared_efi_backup")[0]
    ri = lines_exact(":shared_efi_restore")[0]
    fi = lines_exact(":shared_efi_fail")[0]
    hi = lines_exact(":shared_efi_hold")[0]
    need(bi < ri < fi < hi, "helper label ordering")
    backup_block = "\n".join(lines[bi:ri])
    restore_block = "\n".join(lines[ri:fi])
    fail_block = "\n".join(lines[fi:hi])
    need("robocopy" in backup_block and "EFI\\UniXNU" in backup_block, "backup lacks EFI\\UniXNU robocopy")
    need("sharky-boot.cfg" in backup_block and "BACKUP_OK.txt" in backup_block, "backup lacks marker/cfg handling")
    need("robocopy" in restore_block and "!ESP!\\EFI\\UniXNU" in restore_block, "restore lacks EFI\\UniXNU target")
    need("bootmgfw.efi" in restore_block and "bootaa64.efi" in restore_block, "restore lacks Windows EFI checks")
    need("wpeutil reboot" not in fail_block, "shared_efi_fail must not auto-reboot")
    need("pause" in "\n".join(lines[hi:hi + 4]), "shared_efi_fail must hold WinPE")

    return {
        "transformer_version": TRANSFORMER_VERSION,
        "marker": MARKER,
        "mode_header_line": mode_i + 1,
        "backup_call_line": backup_call + 1,
        "winsp_format_line": fmt_i + 1,
        "bcdboot_line": bcd_i + 1,
        "restore_call_line": restore_call + 1,
        "fiveb_line": fiveb_i + 1,
        "final_ufs_line": final_i + 1,
        "line_count": len(lines),
        "sha256": hashlib.sha256(text.encode("ascii", "strict")).hexdigest(),
    }


def unified_diff(original: str, transformed: str) -> str:
    """Return a compact unified diff (for reports / review)."""
    a = original.replace("\r\n", "\n").splitlines(keepends=True)
    b = transformed.replace("\r\n", "\n").splitlines(keepends=True)
    return "".join(difflib.unified_diff(a, b, fromfile="WinShengPeInstall.upstream.cmd", tofile="WinShengPeInstall.shared-efi.cmd", n=2))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Transform a v1.9.3 WinShengPeInstall.cmd for shared EFI")
    ap.add_argument("--in", dest="inp", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--diff", type=Path, default=None)
    ap.add_argument("--json", dest="json_out", type=Path, default=None)
    args = ap.parse_args(argv)
    raw = args.inp.read_bytes()
    try:
        txt = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise SystemExit(f"input is not ASCII: {exc}")
    out = transform_install_cmd(txt)
    args.out.write_bytes(out.encode("ascii"))
    info = verify_transformed_cmd(out)
    if args.diff:
        args.diff.write_text(unified_diff(txt, out), encoding="utf-8")
    if args.json_out:
        args.json_out.write_text(json.dumps(info, indent=2), encoding="utf-8")
    print(json.dumps(info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
