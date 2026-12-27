# SPDX-License-Identifier: AGPL-3.0-or-later
"""Inject boot-start WinShengGptGuard and 6-LUN WinShengPeAudit into WinPE boot.wim."""
from __future__ import annotations

import ctypes
import os
import shutil
import struct
import subprocess
import tempfile
import uuid
from contextlib import closing, contextmanager
from pathlib import Path

FILTER = "WinShengGptGuard"
DISK_CLASS = r"Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}"
SYSTEM = "Windows/System32/config/SYSTEM"
AUDIT = "WinShengPeAudit.exe"
IMAGE_FILE_MACHINE_ARM64 = 0xAA64


def boot_index(wim: Path) -> int:
    with wim.open("rb") as stream:
        header = stream.read(124)
    if len(header) != 124 or header[:8] != b"MSWIM\0\0\0":
        raise ValueError("Invalid boot.wim header")
    count = struct.unpack_from("<I", header, 44)[0]
    index = struct.unpack_from("<I", header, 120)[0]
    if not 1 <= index <= count:
        raise ValueError("Missing or invalid WIM boot index")
    return index


def filter_order(values: list[str]) -> list[str]:
    keep = [value for value in values if value.casefold() != FILTER.casefold()]
    positions = [idx for idx, value in enumerate(keep) if value.casefold() == "partmgr"]
    if len(positions) != 1:
        raise ValueError("Cannot uniquely identify WinPE partmgr in DiskDrive UpperFilters")
    keep.insert(positions[0], FILTER)
    return keep


def _verify_arm64_pe(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError(f"Missing mandatory WinPE protection binary: {path}")
    raw = path.read_bytes()
    if len(raw) < 0x100 or raw[:2] != b"MZ":
        raise ValueError(f"Invalid PE header: {path}")
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 6 > len(raw) or raw[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError(f"Invalid PE signature: {path}")
    machine = struct.unpack_from("<H", raw, pe_off + 4)[0]
    if machine != IMAGE_FILE_MACHINE_ARM64:
        raise ValueError(f"Expected ARM64 PE (0xAA64) for {path}, got {machine:#x}")


def _check(code: int) -> None:
    if code:
        raise ctypes.WinError(code)


class OfflineRegistry:
    def __init__(self, path: Path):
        self.api = ctypes.WinDLL("offreg.dll", winmode=0x800)
        self.root = ctypes.c_void_p()
        _check(self.api.OROpenHive(str(path), ctypes.byref(self.root)))

    def close(self) -> None:
        _check(self.api.ORCloseHive(self.root))

    @contextmanager
    def key(self, path: str, create: bool = False):
        handle = ctypes.c_void_p()
        if create:
            _check(self.api.ORCreateKey(self.root, path, None, 0, None, ctypes.byref(handle), None))
        else:
            _check(self.api.OROpenKey(self.root, path, ctypes.byref(handle)))
        try:
            yield handle
        finally:
            _check(self.api.ORCloseKey(handle))

    def get(self, path: str, name: str) -> tuple[int, bytes]:
        size = ctypes.c_uint32(65536)
        buf = ctypes.create_string_buffer(size.value)
        kind = ctypes.c_uint32()
        _check(self.api.ORGetValue(self.root, path, name, ctypes.byref(kind), buf, ctypes.byref(size)))
        return kind.value, buf.raw[:size.value]

    def put(self, path: str, name: str, kind: int, data: bytes) -> None:
        with self.key(path, create=True) as handle:
            _check(self.api.ORSetValue(handle, name, kind, data, len(data)))

    def save(self, target: Path) -> None:
        _check(self.api.ORSaveHive(self.root, str(target), 10, 0))


class HivexRegistry:
    def __init__(self, path: Path):
        import hivex  # type: ignore[import-not-found]
        self.hive = hivex.Hivex(str(path), write=True)

    def close(self) -> None:
        self.hive = None

    def key(self, path: str, create: bool = False):
        node = self.hive.root()
        for name in path.split("\\"):
            child = self.hive.node_get_child(node, name)
            if not child and create:
                child = self.hive.node_add_child(node, name)
            if not child:
                raise ValueError("Missing WinPE key " + path)
            node = child
        return node

    def get(self, path: str, name: str) -> tuple[int, bytes]:
        return self.hive.value_value(self.hive.node_get_value(self.key(path), name))

    def put(self, path: str, name: str, kind: int, data: bytes) -> None:
        self.hive.node_set_value(self.key(path, True), {"key": name, "t": kind, "value": data})

    def save(self, target: Path) -> None:
        self.hive.commit(str(target))


def has_offline_registry_backend() -> bool:
    if os.name == "nt":
        return True
    try:
        import hivex  # noqa: F401
        return True
    except ImportError:
        return False


def guard_values(registry):
    def dword(name: str) -> int:
        kind, raw = registry.get("Select", name)
        if kind != 4 or len(raw) != 4 or not 1 <= int.from_bytes(raw, "little") <= 999:
            raise ValueError("Invalid SYSTEM Select\\" + name)
        return int.from_bytes(raw, "little")

    for index in sorted({dword("Default"), dword("Current")}):
        control = f"ControlSet{index:03d}\\"
        disk = control + DISK_CLASS
        kind, raw = registry.get(disk, "UpperFilters")
        if kind != 7 or not raw.endswith(b"\0\0\0\0"):
            raise ValueError("Invalid WinPE DiskDrive UpperFilters")
        filters = filter_order(raw.decode("utf-16le").rstrip("\0").split("\0"))
        service = control + "Services\\" + FILTER
        for name, value in (("Type", 1), ("Start", 0), ("ErrorControl", 1)):
            yield service, name, 4, struct.pack("<I", value)
        yield service, "Group", 1, "Filter\0".encode("utf-16le")
        yield service, "ImagePath", 2, ("System32\\drivers\\" + FILTER + ".sys\0").encode("utf-16le")
        yield disk, "UpperFilters", 7, ("\0".join(filters) + "\0\0").encode("utf-16le")


def configure_system(source: Path, target: Path) -> None:
    backend = OfflineRegistry if os.name == "nt" else HivexRegistry
    if source.resolve() == target.resolve() or target.exists():
        raise ValueError("Expected a fresh offline SYSTEM destination")
    with closing(backend(source)) as registry:
        expected = list(guard_values(registry))
        for item in expected:
            registry.put(*item)
        registry.save(target)
    with closing(backend(target)) as registry:
        for path, name, kind, data in expected:
            if registry.get(path, name) != (kind, data):
                raise ValueError(f"WinPE registry readback failed for {path}\\{name}")


def _loader_elements(registry) -> str:
    manager = r"Objects\{9dea862c-5cdd-4e70-acc1-f32b344d4795}\Elements\23000003"
    kind, encoded = registry.get(manager, "Element")
    if kind != 1:
        raise ValueError("Unexpected BCD default loader value type")
    loader = uuid.UUID(encoded.decode("utf-16le").rstrip("\0"))
    base = f"Objects\\{{{loader}}}\\Elements\\"
    if registry.get(base + "26000022", "Element") != (3, b"\x01"):
        raise ValueError("Refusing to alter a non-WinPE loader")
    for name in ("11000001", "21000001"):
        kind, device = registry.get(base + name, "Element")
        if kind != 3 or "\\sources\\boot.wim\0".encode("utf-16le") not in device.lower():
            raise ValueError("Expected WinPE ramdisk backed by sources/boot.wim")
    return base


def configure_pe_bcd(source: Path, target: Path) -> None:
    backend = OfflineRegistry if os.name == "nt" else HivexRegistry
    if target.exists() or source.resolve() == target.resolve():
        raise ValueError("Expected a fresh offline BCD destination")
    with closing(backend(source)) as registry:
        loader = _loader_elements(registry)
        registry.put(loader + "16000049", "Element", 3, b"\x01")
        registry.save(target)
    with closing(backend(target)) as registry:
        if _loader_elements(registry) != loader or registry.get(loader + "16000049", "Element") != (3, b"\x01"):
            raise ValueError("WinPE testsigning readback failed")


def prepare_pe_boot(payload: Path) -> None:
    source = payload
    for component in ("efi", "microsoft", "boot", "bcd"):
        matches = [entry for entry in source.iterdir() if entry.name.lower() == component]
        if len(matches) != 1 or matches[0].is_symlink():
            raise ValueError(f"Missing or ambiguous WinPE path: {component}")
        source = matches[0]
    with tempfile.TemporaryDirectory(dir=source.parent) as folder:
        output = Path(folder) / "BCD"
        configure_pe_bcd(source, output)
        source.chmod(0o644)
        output.replace(source)
    print("[OK] Enabled test-signed drivers on the staged WinPE loader only.", flush=True)


def files(root: Path) -> dict[str, Path]:
    audit = root / "dist" / "tools" / AUDIT
    driver = root / "dist" / "drivers" / FILTER / (FILTER + ".sys")
    _verify_arm64_pe(audit)
    _verify_arm64_pe(driver)
    return {
        "Windows/System32/" + AUDIT: audit,
        "Windows/System32/drivers/" + driver.name: driver,
    }


def inject_mounted(root: Path, mount: Path) -> None:
    with tempfile.TemporaryDirectory() as temp:
        assets = files(root)
        assets[SYSTEM] = Path(temp) / "SYSTEM"
        configure_system(mount / SYSTEM, assets[SYSTEM])
        for dest, source in assets.items():
            target = mount / dest
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            if source.read_bytes() != target.read_bytes():
                raise OSError(f"WinPE file readback failed for {dest}")


def inject_wimlib(root: Path, tool: str, wim: Path, index: int, commands: str) -> None:
    def extract(dest: Path, paths: list[str]) -> None:
        for path in paths:
            with (dest / Path(path).name).open("xb") as stream:
                subprocess.run(
                    [tool, "extract", str(wim), str(index), path, "--to-stdout"],
                    stdout=stream,
                    check=True,
                )

    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        assets = files(root)
        extract(work, [SYSTEM])
        assets[SYSTEM] = work / "new_SYSTEM"
        configure_system(work / "SYSTEM", assets[SYSTEM])
        for dest, source in assets.items():
            if any(char in str(source) for char in '"\r\n'):
                raise ValueError("Invalid WinPE input path")
            commands += f'add "{source}" /{dest}\n'
        subprocess.run(
            [tool, "update", str(wim), str(index), "--no-acls", "--check"],
            input=commands,
            text=True,
            check=True,
        )
        check = work / "readback"
        check.mkdir()
        extract(check, list(assets))
        for dest, source in assets.items():
            if (check / Path(dest).name).read_bytes() != source.read_bytes():
                raise OSError(f"WIM verification failed for {dest}")
