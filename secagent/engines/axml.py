"""Minimal decoder for Android binary XML (AndroidManifest.xml and res/xml/*.xml inside an APK).

Pure Python, no Android SDK needed. Handles UTF-8 and UTF-16 string pools and resolves stripped
attribute names through the resource map for the android:* attributes we check.
"""
from __future__ import annotations

import struct
import xml.etree.ElementTree as ET

RES_XML = 0x0003
STRING_POOL = 0x0001
RESOURCE_MAP = 0x0180
START_NS, END_NS, START_EL, END_EL, CDATA = 0x0100, 0x0101, 0x0102, 0x0103, 0x0104
ANDROID_NS = "http://schemas.android.com/apk/res/android"

ATTR_IDS = {
    0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission", 0x01010008: "writePermission",
    0x01010009: "protectionLevel", 0x0101000f: "debuggable", 0x01010010: "exported", 0x0101001b: "grantUriPermissions",
    0x01010027: "scheme", 0x01010028: "host", 0x0101020c: "minSdkVersion", 0x01010270: "targetSdkVersion",
    0x01010280: "allowBackup", 0x010104ec: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig",
}


def _read_pool(data: bytes, off: int) -> list[str]:
    _type, hsize, size, count, _styles, flags, str_start, _ = struct.unpack_from("<HHIIIIII", data, off)
    utf8 = bool(flags & (1 << 8))
    offsets = struct.unpack_from(f"<{count}I", data, off + hsize)
    base = off + str_start
    out = []
    for o in offsets:
        p = base + o
        try:
            if utf8:
                n = data[p]; p += 2 if n & 0x80 else 1           # utf-16 length (skipped)
                n = data[p]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | data[p + 1]; p += 2
                else:
                    p += 1
                out.append(data[p:p + n].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", data, p)[0]; p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]; p += 2
                out.append(data[p:p + n * 2].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def _value(strings: list[str], raw_idx: int, dtype: int, data: int) -> str:
    if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
        return strings[raw_idx]
    if dtype == 0x12:
        return "true" if data else "false"
    if dtype in (0x10,):
        return str(struct.unpack("<i", struct.pack("<I", data))[0])
    if dtype == 0x11:
        return hex(data)
    if dtype == 0x01:
        return f"@0x{data:08x}"
    if dtype == 0x03 and data < len(strings):
        return strings[data]
    return str(data)


def decode(data: bytes) -> ET.Element:
    """Return an ElementTree root. Attribute keys are local names (android: prefix dropped)."""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != RES_XML:
        # might already be plain-text XML (e.g. apktool output)
        return ET.fromstring(data)
    off = struct.unpack_from("<H", data, 2)[0]
    strings: list[str] = []
    resmap: list[int] = []
    stack: list[ET.Element] = []
    root = None
    while off + 8 <= len(data):
        ctype, hsize, csize = struct.unpack_from("<HHI", data, off)
        if csize < 8:
            break
        if ctype == STRING_POOL:
            strings = _read_pool(data, off)
        elif ctype == RESOURCE_MAP:
            n = (csize - hsize) // 4
            resmap = list(struct.unpack_from(f"<{n}I", data, off + hsize))
        elif ctype == START_EL:
            _ns, name_idx, a_start, a_size, a_count = struct.unpack_from("<IIHHH", data, off + 16)
            tag = strings[name_idx] if name_idx < len(strings) else "?"
            el = ET.Element(tag)
            base = off + 16 + a_start
            for i in range(a_count):
                ans, aname, araw, _sz, _r0, dtype, adata = struct.unpack_from("<IIIHBBI", data, base + i * a_size)
                key = strings[aname] if aname < len(strings) else ""
                if (not key or key.isdigit()) and aname < len(resmap):
                    key = ATTR_IDS.get(resmap[aname], key)
                if aname < len(resmap) and resmap[aname] in ATTR_IDS:
                    key = ATTR_IDS[resmap[aname]]
                el.set(key, _value(strings, araw, dtype, adata))
            if stack:
                stack[-1].append(el)
            else:
                root = el
            stack.append(el)
        elif ctype == END_EL:
            if stack:
                stack.pop()
        off += csize
    if root is None:
        raise ValueError("no elements in binary XML")
    return root


def encode(root: ET.Element) -> bytes:
    """Tiny encoder (UTF-16 pool, android attrs resolved through a resource map). Used by the tests."""
    rev = {v: k for k, v in ATTR_IDS.items()}
    attr_names: list[str] = []
    for el in root.iter():
        for k in el.attrib:
            if k in rev and k not in attr_names:
                attr_names.append(k)
    strings: list[str] = list(attr_names)
    def sidx(s: str) -> int:
        if s not in strings:
            strings.append(s)
        return strings.index(s)
    body = b""
    def emit(el: ET.Element):
        nonlocal body
        attrs = []
        for k, v in el.attrib.items():
            name_i = sidx(k)
            if v in ("true", "false"):
                attrs.append(struct.pack("<IIIHBBI", 0, name_i, 0xFFFFFFFF, 8, 0, 0x12, 0xFFFFFFFF if v == "true" else 0))
            elif v.lstrip("-").isdigit():
                attrs.append(struct.pack("<IIIHBBI", 0, name_i, 0xFFFFFFFF, 8, 0, 0x10, int(v) & 0xFFFFFFFF))
            else:
                si = sidx(v)
                attrs.append(struct.pack("<IIIHBBI", 0, name_i, si, 8, 0, 0x03, si))
        tag_i = sidx(el.tag)
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, tag_i, 20, 20, len(attrs), 0, 0, 0)
        chunk = ext + b"".join(attrs)
        body += struct.pack("<HHIII", START_EL, 16, 16 + len(chunk), 1, 0xFFFFFFFF) + chunk
        for c in el:
            emit(c)
        endext = struct.pack("<II", 0xFFFFFFFF, tag_i)
        body += struct.pack("<HHIII", END_EL, 16, 16 + len(endext), 1, 0xFFFFFFFF) + endext
    emit(root)
    enc = []
    for s in strings:
        b = s.encode("utf-16-le")
        enc.append(struct.pack("<H", len(s)) + b + b"\x00\x00")
    offs, pos = [], 0
    for e in enc:
        offs.append(pos); pos += len(e)
    sdata = b"".join(enc)
    while len(sdata) % 4:
        sdata += b"\x00"
    hsize = 28
    str_start = hsize + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", STRING_POOL, hsize, str_start + len(sdata), len(strings), 0, 0, str_start, 0) + \
        struct.pack(f"<{len(offs)}I", *offs) + sdata
    rmap_ids = [rev[n] for n in attr_names]
    rmap = struct.pack("<HHI", RESOURCE_MAP, 8, 8 + 4 * len(rmap_ids)) + struct.pack(f"<{len(rmap_ids)}I", *rmap_ids)
    payload = pool + rmap + body
    return struct.pack("<HHI", RES_XML, 8, 8 + len(payload)) + payload
