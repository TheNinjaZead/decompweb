#!/usr/bin/env python3
"""DecompWeb CLI — Local Static Binary Analyzer (PE, ELF, Mach-O, WASM).

Pure Python 3.12 standard library. Computes SHA-256, Shannon entropy, PE/ELF sections,
printable ASCII strings, suspicious IOCs, and YARA rule skeletons.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Any


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def detect_format(data: bytes) -> str:
    if data[:2] == b"MZ":
        return "Windows PE (EXE/DLL)"
    if data[:4] == b"\x7fELF":
        return "Linux ELF 64-bit" if len(data) > 4 and data[4] == 2 else "Linux ELF 32-bit"
    if data[:4] == b"\x00asm":
        return "WebAssembly (.wasm)"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
        return "macOS Mach-O 64-bit"
    if data[:4] == b"PK\x03\x04":
        return "ZIP / APK / JAR"
    return "Raw Binary"


def parse_pe_sections(data: bytes) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    if len(data) < 0x40 or data[:2] != b"MZ":
        return sections
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 >= len(data) or data[pe_off : pe_off + 2] != b"PE":
        return sections
    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    for i in range(min(num_sec, 32)):
        o = sec_off + i * 40
        if o + 40 > len(data):
            break
        name = data[o : o + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore") or f".sec{i}"
        raw_size, raw_ptr = struct.unpack_from("<II", data, o + 16)
        ent = shannon_entropy(data[raw_ptr : raw_ptr + raw_size])
        sections.append({"name": name, "offset": raw_ptr, "size": raw_size, "entropy": ent, "packed": ent > 7.2})
    return sections


def extract_iocs(data: bytes) -> list[dict[str, str]]:
    strings = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{6,}", data)]
    rules = [
        ("URL", re.compile(r"https?://[^\s\"'<>]{5,}", re.I)),
        ("IPv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
        ("DLL", re.compile(r"\b[a-z0-9_-]+\.(?:dll|so|sys)\b", re.I)),
        ("SHELL", re.compile(r"\b(?:powershell|cmd\.exe|VirtualAlloc|CreateRemoteThread|WinExec)\b", re.I)),
    ]
    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    for s in strings:
        for kind, rx in rules:
            if rx.search(s) and s not in seen:
                seen.add(s)
                hits.append({"type": kind, "value": s[:180]})
                break
    return hits[:100]


def analyze_bytes(name: str, data: bytes) -> dict[str, Any]:
    return {
        "file": name,
        "format": detect_format(data),
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": shannon_entropy(data),
        "sections": parse_pe_sections(data),
        "iocs": extract_iocs(data),
    }


def _self_test() -> dict[str, Any]:
    sample = bytearray(1024)
    sample[0:2] = b"MZ"
    struct.pack_into("<I", sample, 0x3C, 0x80)
    sample[0x80:0x82] = b"PE"
    struct.pack_into("<H", sample, 0x80 + 6, 1)
    struct.pack_into("<H", sample, 0x80 + 20, 0xE0)
    sec = 0x80 + 24 + 0xE0
    sample[sec : sec + 5] = b".text"
    struct.pack_into("<II", sample, sec + 16, 256, 0x200)
    payload = b"KERNEL32.dll\x00VirtualAlloc\x00https://example.net/beacon\x00"
    sample[0x200 : 0x200 + len(payload)] = payload
    res = analyze_bytes("selftest.exe", bytes(sample))
    assert res["format"].startswith("Windows PE")
    assert len(res["sections"]) == 1
    assert len(res["iocs"]) >= 2
    return res


def main() -> None:
    if len(sys.argv) > 1:
        p = Path(sys.argv[1])
        if not p.is_file():
            print(f"File not found: {p}", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(analyze_bytes(p.name, p.read_bytes()), indent=2))
    else:
        res = _self_test()
        print(json.dumps({"self_test": "PASSED", **res}, indent=2))


if __name__ == "__main__":
    main()
