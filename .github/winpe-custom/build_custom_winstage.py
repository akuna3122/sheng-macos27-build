#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_custom_winstage.py - build a shared-EFI WinPE stage from SharkyWoA v1.9.3.

Pipeline (single command, reproducible):
  1. clone the extracted v1.9.3 release tree into a private staging dir (hardlinks
     where possible; the upstream directory is never modified);
  2. swap ONLY dist/tools/WinShengPeAudit.exe for the v2.1.4.2 build (N-7 96-entry
     GPT audit fix); drop WinShengUefiFlash.exe from the staged tree;
  3. import the staged generate_payload.py, run main() with --flash-uefi no, and
     monkeypatch generate_pe_install_cmd() to return shared_efi_transform output;
  4. build the auto-sized 4K-sector FAT32 winstage.img, validate BPB, hashes and
     the transformed command; write manifest / diff / command copies.

Example (GitHub Actions ubuntu-latest):
  python3 build_custom_winstage.py \
    --upstream-dir SharkyWoA-sheng \
    --iso Win11_ARM64_en-US.iso \
    --work-dir wpe-build --stage-img wpe-build/winstage.img \
    --report-dir wpe-build/report --win-gb 94

Dry-run (no ISO, script-only; used by local self-test):
  python3 build_custom_winstage.py --upstream-dir ... --work-dir ... --skip-iso
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import shared_efi_transform as tf  # noqa: E402

# ---- pinned hashes (v1.9.3 release + audit swap) -------------------------
UPSTREAM_GENERATE_PAYLOAD_SHA256 = "52244c16c0fa54496c9ed6827082c6bc22cbd97cdbb926373ae8c5487091790d"
UPSTREAM_AUDIT_V193_SHA256 = "8361e2cb213491b6104528b8c79f08a67821656609bf3269efda6a36bac24de6"
UPSTREAM_GPTSX_V193_SHA256 = "f8604549009849139409a7463004055c9a913f45eb361dab53dea24b5863d606"
AUDIT_V2142_SHA256 = "59c09b1baa041b0ed525f3a3b881eafe96029149fd1761691b56b2187774f73d"
UPSTREAM_ZIP_SHA256 = "c84af7363141a8b5e67a276e7315f7a5a22a4f263c1b67896b1bb8cc21c9d10f"
ISO_EN_US_SHA256 = "32cde0071ed8086b29bb6c8c3bf17ba9e3cdf43200537434a811a9b6cc2711a1"

TARGET_ESP_PART = 30
TARGET_STAGE_PART = 31
TARGET_WIN_PART = 32
TARGET_WIN_GB = 94
DEFAULT_MAX_STAGE_GIB = 9.0
DEFAULT_MIN_FREE_MIB = 768


def sha256_file(path: Path, chunk: int = 8 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def _link_or_copy(src: str, dst: str) -> None:
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def clone_tree(src: Path, dst: Path) -> None:
    """Clone a directory using hardlinks (fallback copy).  Never writes source."""
    if dst.exists():
        shutil.rmtree(dst)
    for root, dirs, files in os.walk(src):
        rel = Path(root).relative_to(src)
        outdir = dst / rel
        outdir.mkdir(parents=True, exist_ok=True)
        for name in files:
            s = Path(root) / name
            d = outdir / name
            if s.is_symlink():
                os.symlink(os.readlink(s), d)
            else:
                _link_or_copy(str(s), str(d))
        dirs[:] = [d for d in dirs if not (Path(root) / d).is_symlink()]


def tool_version(cmd: list[str]) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return (p.stdout or p.stderr).strip().splitlines()[0][:200] if (p.stdout or p.stderr) else ""
    except Exception as exc:
        return f"<unavailable: {exc}>"


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--upstream-dir", type=Path, required=True, help="extracted SharkyWoA-sheng v1.9.3 root")
    ap.add_argument("--iso", type=Path, default=None, help="Windows 11 ARM64 ISO (omit only with --skip-iso)")
    ap.add_argument("--work-dir", type=Path, required=True, help="scratch dir (staging, payload, report)")
    ap.add_argument("--stage-img", type=Path, default=None, help="output winstage.img (required unless --skip-iso)")
    ap.add_argument("--report-dir", type=Path, default=None, help="report output dir (default: <work-dir>/report)")
    ap.add_argument("--audit-exe", type=Path, default=SCRIPT_DIR / "assets" / "WinShengPeAudit.v2.1.4.2.exe",
                    help="v2.1.4.2 WinShengPeAudit.exe to swap in")
    ap.add_argument("--win-gb", type=int, default=TARGET_WIN_GB)
    ap.add_argument("--username", default="sheng")
    ap.add_argument("--password", default="")
    ap.add_argument("--index", type=int, default=0)
    ap.add_argument("--stage-mb", type=int, default=0, help="0 = auto (payload + 512 MiB)")
    ap.add_argument("--max-stage-gib", type=float, default=DEFAULT_MAX_STAGE_GIB)
    ap.add_argument("--min-free-mib", type=int, default=DEFAULT_MIN_FREE_MIB)
    ap.add_argument("--skip-iso", action="store_true", help="dry run: generate command only (no ISO/no stage)")
    ap.add_argument("--keep-payload", action="store_true", help="do not delete payload after stage build")
    ap.add_argument("--keep-staging", action="store_true", help="keep cloned upstream staging dir")
    ap.add_argument("--allow-unexpected-upstream", action="store_true",
                    help="skip the v1.9.3 generate_payload sha check (transform anchors still enforced)")
    ap.add_argument("--allow-no-hivex", action="store_true",
                    help="DANGEROUS: permit build without offline registry backend (GptGuard/PeAudit would be skipped)")
    ap.add_argument("--staging-dir", type=Path, default=None)
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    report_dir = (args.report_dir or (work / "report")).resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    staging = (args.staging_dir or (work / "upstream-staging")).resolve()
    payload_dir = (work / "payload").resolve()
    stage_img = args.stage_img.resolve() if args.stage_img else None

    if not args.skip_iso:
        if args.iso is None or not args.iso.is_file():
            raise SystemExit("ERROR: --iso is required unless --skip-iso")
        if stage_img is None:
            raise SystemExit("ERROR: --stage-img is required unless --skip-iso")
    upstream = args.upstream_dir.resolve()
    gp_path = upstream / "installer" / "generate_payload.py"
    if not gp_path.is_file():
        raise SystemExit(f"ERROR: not a SharkyWoA-sheng root (missing {gp_path})")

    print("=" * 78)
    print("  build_custom_winstage.py - shared-EFI WinPE stage builder")
    print("=" * 78)

    # 0. verify upstream fingerprints
    gp_sha = sha256_file(gp_path)
    print(f"[check] upstream generate_payload.py sha256={gp_sha}")
    if gp_sha != UPSTREAM_GENERATE_PAYLOAD_SHA256:
        if not args.allow_unexpected_upstream:
            raise SystemExit(
                "ERROR: generate_payload.py does not match the v1.9.3 release hash "
                f"(expected {UPSTREAM_GENERATE_PAYLOAD_SHA256}). "
                "Refusing to patch an unknown generator. "
                "Use --allow-unexpected-upstream after reviewing transform anchors."
            )
        print("[WARN] upstream generate_payload.py hash differs; --allow-unexpected-upstream set")
    ua = upstream / "dist" / "tools" / "WinShengPeAudit.exe"
    if ua.is_file():
        print(f"[check] upstream v1.9.3 WinShengPeAudit.exe sha256={sha256_file(ua)}")
    audit = args.audit_exe.resolve()
    if not audit.is_file():
        raise SystemExit(f"ERROR: audit exe not found: {audit}")
    audit_sha = sha256_file(audit)
    if audit_sha != AUDIT_V2142_SHA256:
        raise SystemExit(
            f"ERROR: audit exe hash {audit_sha} != expected v2.1.4.2 {AUDIT_V2142_SHA256}"
        )
    print(f"[check] v2.1.4.2 WinShengPeAudit.exe sha256={audit_sha}")

    # 1. clone upstream to staging (hardlinks -> cheap); never modify upstream
    print(f"[stage] cloning upstream tree -> {staging}")
    before_clean = set(p.relative_to(upstream).as_posix() for p in upstream.rglob("*") if p.is_file())
    clone_tree(upstream, staging)
    # 2. swap audit exe and drop the UEFI flasher from the staged tree
    dst_audit = staging / "dist" / "tools" / "WinShengPeAudit.exe"
    if dst_audit.exists():
        dst_audit.unlink()  # break hardlink if any
    shutil.copyfile(audit, dst_audit)
    os.chmod(dst_audit, 0o644)
    assert sha256_file(dst_audit) == AUDIT_V2142_SHA256
    removed = []
    for rel in ("dist/tools/WinShengUefiFlash.exe",):
        p = staging / rel
        if p.exists():
            p.unlink()
            removed.append(rel)
    print(f"[stage] swapped WinShengPeAudit.exe -> v2.1.4.2; removed from staging: {removed}")
    # upstream untouched (we copied/hardlinked; unlink only affects staging dir entry)
    after_clean = set(p.relative_to(upstream).as_posix() for p in upstream.rglob("*") if p.is_file())
    if before_clean != after_clean:
        raise SystemExit("ERROR: upstream file set changed during staging (should be read-only)")

    # 3. import staged generator & check offline registry backend (hivex)
    sys.path.insert(0, str(staging / "installer"))
    import pe_guard  # from staging (sys.path first)  # noqa: E402
    has_backend = bool(pe_guard.has_offline_registry_backend())
    print(f"[check] has_offline_registry_backend() = {has_backend}")
    if not has_backend and not args.skip_iso:
        if args.allow_no_hivex:
            print("[WARN] --allow-no-hivex: GptGuard + WinShengPeAudit will NOT be injected into boot.wim!")
        else:
            raise SystemExit(
                "ERROR: no offline registry backend. On Linux: sudo apt-get install -y python3-hivex "
                "(then python3 -c \"import hivex\"). Without it generate_payload.py silently "
                "skips WinShengGptGuard.sys + WinShengPeAudit.exe + WinPE testsigning BCD."
            )
    spec = importlib.util.spec_from_file_location("winsheng_generate_payload_staged", staging / "installer" / "generate_payload.py")
    if spec is None or spec.loader is None:
        raise SystemExit("ERROR: cannot load staged generate_payload.py")
    gp = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = gp
    spec.loader.exec_module(gp)

    # 3b. Ubuntu GitHub runner 无 loop device：把上游的 Linux mount 调用替换为 7z 解包回退（仅改 staging 副本）
    if sys.platform != "darwin":
        gen_path = staging / "installer" / "generate_payload.py"
        gen_src = gen_path.read_text(encoding="utf-8")
        old_mount = '            subprocess.check_call(["mount", "-o", "loop,ro", str(iso_path), str(mount_dir)])'
        if gen_src.count(old_mount) != 1:
            raise SystemExit("ERROR: expected exactly one Linux loop-mount call in staged generate_payload.py")
        new_mount = '\n'.join([
            '            try:',
            '                subprocess.check_call(["mount", "-o", "loop,ro", str(iso_path), str(mount_dir)])',
            '            except subprocess.CalledProcessError:',
            '                print("[iso] loop mount unavailable; extracting ISO with 7z into temp dir", flush=True)',
            '                subprocess.check_call(["7z", "x", "-bd", "-y", f"-o{mount_dir}", str(iso_path)], stdout=subprocess.DEVNULL)',
        ])
        gen_path.unlink()  # 断开 staging 硬链接，绝不修改上游文件
        gen_path.write_text(gen_src.replace(old_mount, new_mount, 1), encoding="utf-8")
        print('[stage] Linux loop-mount fallback installed: 7z ISO extraction')

    # 4. monkeypatch generate_pe_install_cmd -> shared-EFI transform
    captured: dict = {}
    orig_generate = gp.generate_pe_install_cmd

    def wrapped_generate(*a, **kw):
        original = orig_generate(*a, **kw)
        new = tf.transform_install_cmd(original)
        info = tf.verify_transformed_cmd(new)
        captured["orig"] = original
        captured["new"] = new
        captured["info"] = info
        return new

    gp.generate_pe_install_cmd = wrapped_generate

    # snapshot small artifacts BEFORE build_fat32_stage_image may delete payload
    payload_snapshot: dict = {}
    orig_build_stage = gp.build_fat32_stage_image

    def wrapped_build_stage(pd, si, size_mb=0):
        pd = Path(pd)
        payload_snapshot["payload_dir"] = str(pd)
        payload_snapshot["payload_bytes"] = sum(p.stat().st_size for p in pd.rglob("*") if p.is_file())
        payload_snapshot["sources"] = [
            {"name": p.name, "bytes": p.stat().st_size} for p in sorted((pd / "sources").glob("*")) if p.is_file()
        ] if (pd / "sources").is_dir() else []
        for name in ("WinShengPeInstall.cmd", "winpeshl.ini", "unattend.xml"):
            s = pd / name
            if s.is_file():
                shutil.copyfile(s, report_dir / name)
        return orig_build_stage(pd, si, size_mb)

    gp.build_fat32_stage_image = wrapped_build_stage

    # 5. run upstream main() with exact argv
    gp_argv = [
        "generate_payload.py", "--action", "install", "--mode", "dual",
        "--win-gb", str(args.win_gb),
        "--esp-part", str(TARGET_ESP_PART), "--stage-part", str(TARGET_STAGE_PART), "--win-part", str(TARGET_WIN_PART),
        "--username", args.username, "--password", args.password,
        "--index", str(args.index), "--non-interactive",
        "--flash-uefi", "no",
        "--out", str(payload_dir),
    ]
    if args.skip_iso:
        gp_argv.append("--skip-iso")
    else:
        gp_argv += ["--iso", str(args.iso), "--build-stage-img", str(stage_img), "--stage-mb", str(args.stage_mb)]
    print("[run] " + " ".join(gp_argv))
    old_argv = sys.argv
    old_clean = os.environ.get("WINSHENG_CLEAN_PAYLOAD_BEFORE_SPARSE")
    if not args.skip_iso and not args.keep_payload:
        os.environ["WINSHENG_CLEAN_PAYLOAD_BEFORE_SPARSE"] = "1"
    sys.argv = gp_argv
    try:
        rc = gp.main()
    finally:
        sys.argv = old_argv
        if old_clean is None:
            os.environ.pop("WINSHENG_CLEAN_PAYLOAD_BEFORE_SPARSE", None)
        else:
            os.environ["WINSHENG_CLEAN_PAYLOAD_BEFORE_SPARSE"] = old_clean
    if rc != 0:
        raise SystemExit(f"ERROR: generate_payload main() returned {rc}")

    # 6. collect artifacts & validate command text
    if not captured:
        raise SystemExit("ERROR: generate_pe_install_cmd was never called - no command captured")
    cmd_text = captured["new"]
    info = captured["info"]
    (report_dir / "WinShengPeInstall.cmd").write_bytes(cmd_text.encode("ascii"))
    (report_dir / "WinShengPeInstall.upstream.cmd").write_bytes(captured["orig"].encode("ascii"))
    (report_dir / "WinShengPeInstall.diff").write_text(tf.unified_diff(captured["orig"], cmd_text), encoding="utf-8")
    (report_dir / "transform_info.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    print(f"[ok] captured transformed command ({len(cmd_text)} chars, {info['line_count']} lines)")

    result: dict = {
        "schema": "winstage-shared-efi/1",
        "generated_at_utc": utc_now(),
        "transformer": info,
        "parameters": {
            "action": "install", "mode": "dual", "win_gb": args.win_gb,
            "esp_part": TARGET_ESP_PART, "stage_part": TARGET_STAGE_PART, "win_part": TARGET_WIN_PART,
            "username": args.username, "password_set": bool(args.password),
            "index": args.index, "stage_mb": args.stage_mb, "flash_uefi": "no",
        },
        "upstream": {
            "dir": str(upstream),
            "generate_payload_sha256": gp_sha,
            "expected_generate_payload_sha256": UPSTREAM_GENERATE_PAYLOAD_SHA256,
            "expected_release_zip_sha256": UPSTREAM_ZIP_SHA256,
            "v193_audit_sha256": UPSTREAM_AUDIT_V193_SHA256,
            "v193_gptfix_sha256": UPSTREAM_GPTSX_V193_SHA256,
        },
        "audit_swap": {
            "file": "dist/tools/WinShengPeAudit.exe",
            "from": "v1.9.3 (8361e2...)", "to": "v2.1.4.2",
            "sha256": AUDIT_V2142_SHA256,
            "reason": "v1.9.3 PeAudit accepts N-7 backup array only when count==32; LUN4 is N-7/96. v2.1.4.2 drops count!=32.",
        },
        "removed_from_staging": removed,
        "has_offline_registry_backend": has_backend,
    }
    if args.iso is not None:
        result["inputs_iso"] = {"path": str(args.iso), "bytes": args.iso.stat().st_size}
        if not args.skip_iso:
            t0 = time.time()
            result["inputs_iso"]["sha256"] = sha256_file(args.iso)
            result["inputs_iso"]["sha_check_expected_en_us"] = ISO_EN_US_SHA256
            result["inputs_iso"]["sha_matches_expected_en_us"] = result["inputs_iso"]["sha256"] == ISO_EN_US_SHA256
            print(f"[ok] iso sha256={result['inputs_iso']['sha256']} ({time.time() - t0:.1f}s)")

    if not args.skip_iso:
        if not stage_img.is_file():
            raise SystemExit(f"ERROR: stage image missing: {stage_img}")
        sz = stage_img.stat().st_size
        bps, spc, clusters = gp.verify_fat32_bpb(stage_img, 4096)
        print(f"[check] stage image bytes={sz} bps={bps} spc={spc} clusters={clusters}")
        problems = []
        if bps != 4096: problems.append(f"bps={bps} != 4096")
        if clusters < gp.FAT32_MIN_CLUSTERS: problems.append(f"clusters={clusters} < {gp.FAT32_MIN_CLUSTERS}")
        if sz % 4096 != 0: problems.append("size not 4K aligned")
        max_bytes = int(args.max_stage_gib * 1024 ** 3)
        if sz > max_bytes: problems.append(f"stage image {sz} > max {max_bytes} (partition is 9 GiB)")
        if problems:
            raise SystemExit("ERROR: stage image validation failed: " + "; ".join(problems))
        free_mib = (max_bytes - sz) // (1024 * 1024)
        print(f"[check] stage headroom vs {args.max_stage_gib:g} GiB partition: {free_mib} MiB")
        if free_mib < args.min_free_mib:
            print(f"[WARN] stage headroom {free_mib} MiB < {args.min_free_mib} MiB; "
                  "runtime shared-EFI backup (~200 MiB) may not fit. Consider lower --stage-mb? (0 is minimal)")
        sha = sha256_file(stage_img)
        result["output"] = {
            "stage_img": str(stage_img), "bytes": sz, "sha256": sha,
            "fat32": {"bps": bps, "spc": spc, "clusters": clusters},
            "partition_target": "winstage (part 31), 9 GiB, 4K sectors",
            "headroom_mib": free_mib,
            "flash_with": "fastboot flash winstage winstage.img  (or flash_raw_sparse.py --partition winstage --image winstage.img)",
        }
        result["payload_snapshot"] = payload_snapshot
    result["snapshot_files"] = ["WinShengPeInstall.cmd", "WinShengPeInstall.upstream.cmd",
                               "WinShengPeInstall.diff", "transform_info.json", "manifest.json",
                               "SHA256SUMS.txt", "BUILD_REPORT.md"]
    (report_dir / "manifest.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # SHA256SUMS (report files + stage img if any)
    lines = []
    for fname in ("WinShengPeInstall.cmd", "WinShengPeInstall.upstream.cmd", "WinShengPeInstall.diff",
                  "transform_info.json", "manifest.json"):
        p = report_dir / fname
        if p.is_file():
            lines.append(f"{sha256_file(p)}  {fname}")
    if not args.skip_iso and stage_img.is_file():
        lines.append(f"{result['output']['sha256']}  {stage_img.name}")
    (report_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="ascii")

    # human report
    md = []
    md.append("# winstage shared-EFI build report")
    md.append("")
    md.append(f"- generated (UTC): {result['generated_at_utc']}")
    md.append(f"- transformer: {tf.TRANSFORMER_VERSION}")
    md.append(f"- upstream generate_payload sha256: {gp_sha}")
    md.append(f"- audit exe: v2.1.4.2 sha256 {AUDIT_V2142_SHA256}")
    md.append(f"- offline registry backend (hivex): {has_backend}")
    md.append("- flash-uefi: no (no WinShengUefiFlash anywhere; no boot slot write in cmd)")
    md.append("")
    md.append("## Transform anchors (1-based line numbers in transformed cmd)")
    for k in ("mode_header_line", "backup_call_line", "winsp_format_line", "bcdboot_line", "restore_call_line", "fiveb_line", "final_ufs_line", "line_count"):
        md.append(f"- {k}: {info.get(k)}")
    md.append("")
    md.append("## Command sha256")
    md.append(f"- transformed WinShengPeInstall.cmd: {info['sha256']}")
    md.append("")
    if not args.skip_iso:
        md.append("## Output")
        md.append(f"- stage image: {stage_img} ({result['output']['bytes']} bytes)")
        md.append(f"- stage sha256: {result['output']['sha256']}")
        md.append(f"- FAT32 bps={result['output']['fat32']['bps']} spc={result['output']['fat32']['spc']} clusters={result['output']['fat32']['clusters']}")
        md.append(f"- headroom vs 9 GiB: {result['output']['headroom_mib']} MiB")
    md.append("")
    md.append("## Critical checks embedded in the transformed cmd")
    md.append("- backup call is after the MODE header and before the first WINESP format.")
    md.append("- restore call is after bcdboot and before echo [5b/6].")
    md.append("- :shared_efi_fail blocks auto-reboot (pause loop); restore checks both Windows and UnixNU files.")
    md.append("- forbidden token scan: no WinShengUefiFlash / --dualboot / BootShim / boot_a / boot_b.")
    (report_dir / "BUILD_REPORT.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    print("=" * 78)
    print("  BUILD OK")
    print(f"  report: {report_dir}")
    print(f"  cmd sha256: {info['sha256']}")
    if not args.skip_iso:
        print(f"  stage: {stage_img} ({result['output']['bytes']} bytes, sha256={result['output']['sha256']})")
    print("=" * 78)

    if not args.keep_staging:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
