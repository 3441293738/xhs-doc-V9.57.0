#!/usr/bin/env python3
"""Extract 9.57.0 libxyass static constants and parse its DVMP v4 bytecode blobs.

Sources of truth are read from the supplied ELF (``--so``) or the
``lib/armeabi-v7a/libxyass.so`` entry inside an APK (``--apk``):

* ``.rodata`` DVMP v4 blobs (magic, header, CRC32, method table, bytecode sizes)
* the 72-byte UTF-8 warning string at file offset 0xf194, used as the RC4 key
* the 64-word compression round-constant table located in ``.data``
* protocol-derived constants rebuilt from the RC4 keystream and the raw TLV
  template fields (versionCode + deviceId), never copied from offline_sign

``--verify`` imports ``scripts/xhs_offline_sign.py`` ONLY as an independent
truth table after extraction and prints per-item match status plus N/M counts.
Unrecovered obfuscated roots are reported explicitly, not faked.

Usage:
    python scripts/extract_libxyass_constants.py \
        --so evidence/native/lib/armeabi-v7a/libxyass.so --verify
    python scripts/extract_libxyass_constants.py \
        --apk com.xingin.xhs_9.57.0.apk --verify
    python scripts/extract_libxyass_constants.py --so ... --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import zipfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

# Protocol inputs for the 9.57.0 capture vector.  These are inputs used to
# rebuild the per-device raw TLV record; they are not target constants.
DEFAULT_VERSION_CODE = "9570805"
DEFAULT_DEVICE_ID = "00000000-0000-4000-8000-000000000001"

# Raw TLV record prefixes (before RC4 XOR).  The first 5 bytes encode the
# record kind/field layout, followed by ASCII versionCode, '$', deviceId, 0x10.
RAW_TLV_PREFIX_MAIN = bytes.fromhex("faec040607")
RAW_TLV_PREFIX_GUEST = bytes.fromhex("faec000507")
RAW_TLV_SEPARATOR = b"$"
RAW_TLV_TERMINATOR = 0x10

# Locator anchor for the native 64-word compression round table in .data.
# Only used to find the table inside the binary; all 64 words are then read
# verbatim from the ELF and hashed.  If a future version moves/re-encodes the
# table, re-locate the table pointer from the compression routine at 0x5212c.
TABLE_O_ANCHOR = bytes.fromhex("56b7c9e979a41bd7db811024d9881068")
TABLE_O_LEN = 256

DVMP_MAGIC = b"DVMP"
DVMP_VERSION = 4
DVMP_HEADER_SIZE = 0x40
DVMP_ENTRY_SIZE = 20


class ExtractError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# ELF32 little-endian parser
# ---------------------------------------------------------------------------
class ELF32:
    def __init__(self, data: bytes, path: str = "<memory>"):
        self.data = data
        self.path = path
        if len(data) < 0x34 or data[:4] != b"\x7fELF":
            raise ExtractError("not an ELF file")
        if data[4] != 1 or data[5] != 1:
            raise ExtractError("only ELF32 little-endian is supported")
        e_type, e_machine = struct.unpack_from("<HH", data, 0x10)
        if e_machine != 40:
            raise ExtractError(f"expected ARM (e_machine=40), got {e_machine}")
        self.e_type = e_type
        self.e_machine = e_machine
        self.e_entry = struct.unpack_from("<I", data, 0x18)[0]
        shoff = struct.unpack_from("<I", data, 0x20)[0]
        shentsize = struct.unpack_from("<H", data, 0x2E)[0]
        shnum = struct.unpack_from("<H", data, 0x30)[0]
        shstrndx = struct.unpack_from("<H", data, 0x32)[0]
        if not shoff or not shnum or shentsize < 40 or shstrndx >= shnum:
            raise ExtractError("invalid ELF section table")
        raw_sections = []
        for i in range(shnum):
            off = shoff + i * shentsize
            vals = struct.unpack_from("<10I", data, off)
            raw_sections.append(vals)
        shstr_hdr = raw_sections[shstrndx]
        shstr_off, shstr_size = shstr_hdr[4], shstr_hdr[5]
        shstr = data[shstr_off:shstr_off + shstr_size]
        self.sections = []
        for vals in raw_sections:
            name_off, sh_type, flags, addr, off, size = vals[:6]
            end = shstr.find(b"\0", name_off)
            name = shstr[name_off:end if end >= 0 else len(shstr)].decode("utf-8", "replace")
            self.sections.append({
                "index": len(self.sections),
                "name": name,
                "type": sh_type,
                "flags": flags,
                "addr": addr,
                "offset": off,
                "size": size,
            })
        self.by_name = {s["name"]: s for s in self.sections}

    def section(self, name: str) -> dict:
        if name not in self.by_name:
            raise ExtractError(f"missing ELF section {name}")
        return self.by_name[name]

    def va_to_off(self, va: int) -> int | None:
        for s in self.sections:
            if s["type"] != 8 and s["addr"] <= va < s["addr"] + s["size"]:
                return s["offset"] + (va - s["addr"])
        return None

    def off_to_va(self, off: int) -> int | None:
        for s in self.sections:
            if s["type"] != 8 and s["offset"] <= off < s["offset"] + s["size"]:
                return s["addr"] + (off - s["offset"])
        return None


# ---------------------------------------------------------------------------
# DVMP v4 blob parser
# ---------------------------------------------------------------------------
def parse_dvmp_blobs(elf: ELF32) -> list[dict]:
    data = elf.data
    ro = elf.section(".rodata")
    start = ro["offset"]
    end = start + ro["size"]
    blobs = []
    pos = start
    while True:
        magic = data.find(DVMP_MAGIC, pos, end)
        if magic < 0:
            break
        pos = magic + 4
        if magic + DVMP_HEADER_SIZE > len(data):
            continue
        version, hsize = struct.unpack_from("<HH", data, magic + 4)
        if version != DVMP_VERSION or hsize != DVMP_HEADER_SIZE:
            continue
        f = struct.unpack_from("<10I", data, magic + 8)
        (flags, total_size, stored_crc, method_count, aux_count,
         method_table_offset, code_offset, data_offset, code_size,
         packed_entry_meta) = f
        if total_size < hsize or magic + total_size > len(data):
            continue
        if method_count == 0 or method_count > 4096:
            continue
        if method_table_offset != hsize:
            continue
        table_end = method_table_offset + method_count * DVMP_ENTRY_SIZE
        if table_end != code_offset:
            continue
        if code_offset + code_size != total_size:
            continue
        payload = data[magic + hsize:magic + total_size]
        calc_crc = zlib.crc32(payload) & 0xFFFFFFFF
        methods = []
        prev_end = 0
        contiguous = True
        for i in range(method_count):
            p = magic + method_table_offset + i * DVMP_ENTRY_SIZE
            code_rel, code_len, meta0, meta1, meta2, meta3, digest = struct.unpack_from(
                "<IIHHHHI", data, p)
            method = {
                "index": i,
                "code_offset": code_rel,
                "code_size": code_len,
                "meta_u16": [meta0, meta1, meta2, meta3],
                "method_digest32": f"0x{digest:08x}",
                "bytecode_file_offset": magic + code_offset + code_rel,
                "bytecode_va": (elf.off_to_va(magic + code_offset + code_rel) or 0),
            }
            if code_rel != prev_end:
                contiguous = False
            prev_end = code_rel + code_len
            methods.append(method)
        covers = (prev_end == code_size) and contiguous
        blobs.append({
            "file_offset": magic,
            "va": elf.off_to_va(magic) or 0,
            "magic": DVMP_MAGIC.decode(),
            "version": version,
            "header_size": hsize,
            "flags": flags,
            "total_size": total_size,
            "bytecode_crc32": f"0x{stored_crc:08x}",
            "bytecode_crc32_calc": f"0x{calc_crc:08x}",
            "bytecode_crc32_ok": calc_crc == stored_crc,
            "method_count": method_count,
            "aux_count": aux_count,
            "method_table_offset": method_table_offset,
            "code_offset": code_offset,
            "data_offset": data_offset,
            "code_size": code_size,
            "code_end": code_offset + code_size,
            "packed_entry_meta": f"0x{packed_entry_meta:08x}",
            "entry_meta_low16": packed_entry_meta & 0xFFFF,
            "entry_meta_high16": packed_entry_meta >> 16,
            "header_reserved16": data[magic + 0x30:magic + 0x40].hex(),
            "methods_contiguous_cover_code": covers,
            "methods": methods,
            "code_sha256": hashlib.sha256(
                data[magic + code_offset:magic + code_offset + code_size]).hexdigest(),
        })
    blobs.sort(key=lambda b: b["file_offset"])
    if not blobs:
        raise ExtractError("no valid DVMP v4 blobs found in .rodata")
    return blobs


# ---------------------------------------------------------------------------
# Static constants / tables
# ---------------------------------------------------------------------------
def find_rc4_key(elf: ELF32) -> dict:
    data = elf.data
    ascii_anchor = b"Reverse engineering is illegal. Cease now!"
    pos = data.find(ascii_anchor)
    if pos < 0:
        raise ExtractError("RC4 warning string anchor not found")
    # Scan backwards over the contiguous non-ASCII UTF-8 prefix.
    start = pos
    while start > 0 and data[start - 1] >= 0x80:
        start -= 1
    # Include any UTF-8 punctuation byte immediately before the ASCII suffix.
    while start > 0:
        try:
            data[start - 1:pos + len(ascii_anchor)].decode("utf-8")
        except UnicodeDecodeError:
            break
        break
    key = data[start:pos + len(ascii_anchor)]
    try:
        text = key.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ExtractError(f"RC4 key at 0x{start:x} is not valid UTF-8: {exc}")
    if len(key) != 72:
        raise ExtractError(f"RC4 key length expected 72, got {len(key)} at 0x{start:x}")
    return {
        "file_offset": start,
        "va": elf.off_to_va(start) or 0,
        "bytes": key,
        "text": text,
    }


def rc4_keystream(key: bytes, length: int) -> bytes:
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for _ in range(length):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def find_compression_table(elf: ELF32) -> dict | None:
    data = elf.data
    sec = elf.section(".data")
    base = sec["offset"]
    limit = base + sec["size"]
    pos = data.find(TABLE_O_ANCHOR, base, limit)
    if pos < 0:
        return None
    raw = data[pos:pos + TABLE_O_LEN]
    if len(raw) != TABLE_O_LEN:
        return None
    words = list(struct.unpack("<64I", raw))
    return {
        "file_offset": pos,
        "va": elf.off_to_va(pos) or 0,
        "length": len(raw),
        "hex": raw.hex(),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "words_u32": [f"0x{w:08x}" for w in words],
        "locator": "16-byte anchor from previously recovered native round table; "
                   "all 64 words read verbatim from .data",
    }


# ---------------------------------------------------------------------------
# APK helpers
# ---------------------------------------------------------------------------
def _axml_string_pool(data: bytes, off: int) -> tuple[list[str], int]:
    # chunk: type(u16) headerSize(u16) size(u32)
    _, hsize, size = struct.unpack_from("<HHI", data, off)
    string_count, style_count, flags, strings_start, styles_start = struct.unpack_from(
        "<IIIII", data, off + 8)
    offsets = struct.unpack_from(f"<{string_count}I", data, off + 28)
    utf8 = bool(flags & (1 << 8))
    strings = []
    for item_off in offsets:
        p = off + strings_start + item_off
        if utf8:
            # UTF-8: char-length (1-2 bytes), byte-length (1-2 bytes), bytes, NUL.
            first = data[p]
            p += 1
            if first & 0x80:
                p += 1
            blen = data[p]
            p += 1
            if blen & 0x80:
                blen = ((blen & 0x7F) << 8) | data[p]
                p += 1
            strings.append(data[p:p + blen].decode("utf-8", "replace"))
        else:
            slen = struct.unpack_from("<H", data, p)[0]
            p += 2
            if slen & 0x8000:
                slen = ((slen & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                p += 2
            strings.append(data[p:p + slen * 2].decode("utf-16-le", "replace"))
    return strings, size


def parse_apk_version_code(apk_path: str) -> str | None:
    with zipfile.ZipFile(apk_path) as zf:
        manifest = zf.read("AndroidManifest.xml")
    try:
        # Chunk header is 8 bytes; string pool + resource map follow.
        pos = 8
        strings: list[str] = []
        resmap: list[int] = []
        while pos + 8 <= len(manifest):
            ctype, chsize, csize = struct.unpack_from("<HHI", manifest, pos)
            if csize < 8 or pos + csize > len(manifest):
                break
            if ctype == 0x0001:
                strings, _ = _axml_string_pool(manifest, pos)
            elif ctype == 0x0180:
                n = (csize - chsize) // 4
                resmap = list(struct.unpack_from(f"<{n}I", manifest, pos + chsize))
            elif ctype == 0x0102:
                # ResXMLTree_node header: 8B header + 8B line/comment.
                # ResXMLTree_attrExt starts at pos+16.
                ns_idx, name_idx, attr_start, attr_size, attr_count, id_idx, class_idx, style_idx = \
                    struct.unpack_from("<IIHHHHHH", manifest, pos + 16)
                attr_base = pos + 16 + attr_start
                for i in range(attr_count):
                    ap = attr_base + i * attr_size
                    ans, aname, raw_val, vsize, res0, dtype, dval = struct.unpack_from(
                        "<IIIHBBI", manifest, ap)
                    rid = resmap[aname] if aname < len(resmap) else None
                    sname = strings[aname] if aname < len(strings) else ""
                    if rid == 0x0101021B or sname == "versionCode":
                        if dtype in (0x10, 0x11):  # INT_DEC / INT_HEX
                            return str(dval)
                        if raw_val < len(strings):
                            return strings[raw_val]
            pos += csize
    except Exception:
        return None
    return None


def load_so_from_apk(apk_path: str) -> tuple[bytes, str]:
    with zipfile.ZipFile(apk_path) as zf:
        names = [n for n in zf.namelist() if n.endswith("libxyass.so")]
        preferred = "lib/armeabi-v7a/libxyass.so"
        name = preferred if preferred in names else (names[0] if names else None)
        if not name:
            raise ExtractError("APK contains no libxyass.so")
        return zf.read(name), name


# ---------------------------------------------------------------------------
# Native compression primitive driven by the live .so round-constant table
# ---------------------------------------------------------------------------
# Structural schedule recovered from the .so compression routine at 0x5212c:
# (round function, working slots a,b,c,d, rotate bits, message word index).
# The round constants are NOT stored here; they are read live from TABLE_O.
COMPRESS_SCHEDULE = [
    ('F', 0, 1, 2, 3, 6, 0), ('F', 3, 0, 1, 2, 13, 1), ('F', 2, 3, 0, 1, 17, 2),
    ('F', 1, 2, 3, 0, 21, 3), ('F', 0, 1, 2, 3, 7, 4), ('F', 3, 0, 1, 2, 12, 5),
    ('F', 2, 3, 0, 1, 17, 6), ('F', 1, 2, 3, 0, 20, 7), ('F', 0, 1, 2, 3, 7, 8),
    ('F', 3, 0, 1, 2, 12, 9), ('F', 2, 3, 0, 1, 16, 10), ('F', 1, 2, 3, 0, 22, 11),
    ('F', 0, 1, 2, 3, 7, 12), ('F', 3, 0, 1, 2, 13, 13), ('F', 2, 3, 0, 1, 17, 14),
    ('F', 1, 2, 3, 0, 22, 15),
    ('G', 0, 1, 2, 3, 5, 1), ('G', 3, 0, 1, 2, 9, 6), ('G', 2, 3, 0, 1, 14, 11),
    ('G', 1, 2, 3, 0, 20, 0), ('G', 0, 1, 2, 3, 5, 5), ('G', 3, 0, 1, 2, 9, 10),
    ('G', 2, 3, 0, 1, 14, 15), ('G', 1, 2, 3, 0, 20, 4), ('G', 0, 1, 2, 3, 5, 9),
    ('G', 3, 0, 1, 2, 9, 14), ('G', 2, 3, 0, 1, 14, 3), ('G', 1, 2, 3, 0, 20, 8),
    ('G', 0, 1, 2, 3, 5, 13), ('G', 3, 0, 1, 2, 9, 2), ('G', 2, 3, 0, 1, 14, 7),
    ('G', 1, 2, 3, 0, 20, 12),
    ('H', 0, 1, 2, 3, 4, 5), ('H', 3, 0, 1, 2, 11, 8), ('H', 2, 3, 0, 1, 16, 11),
    ('H', 1, 2, 0, 3, 23, 14), ('H', 0, 1, 2, 3, 4, 1), ('H', 3, 0, 1, 2, 11, 4),
    ('H', 2, 3, 0, 1, 16, 7), ('H', 0, 1, 2, 3, 4, 13), ('H', 1, 2, 0, 3, 23, 10),
    ('H', 2, 3, 0, 1, 16, 3), ('H', 3, 0, 1, 2, 11, 0), ('H', 1, 2, 0, 3, 23, 6),
    ('H', 0, 1, 2, 3, 4, 9), ('H', 3, 0, 1, 2, 11, 12), ('H', 2, 3, 0, 1, 16, 15),
    ('H', 1, 2, 0, 3, 23, 2),
    ('I', 0, 1, 2, 3, 6, 0), ('I', 3, 0, 1, 2, 10, 7), ('I', 2, 3, 0, 1, 15, 14),
    ('I', 1, 2, 3, 0, 21, 5), ('I', 0, 1, 2, 3, 6, 12), ('I', 3, 0, 1, 2, 10, 3),
    ('I', 2, 3, 0, 1, 15, 10), ('I', 1, 2, 3, 0, 21, 1), ('I', 0, 1, 2, 3, 6, 8),
    ('I', 3, 0, 1, 2, 10, 15), ('I', 2, 3, 0, 1, 15, 6), ('I', 1, 2, 3, 0, 21, 13),
    ('I', 0, 1, 2, 3, 6, 4), ('I', 3, 0, 1, 2, 10, 11), ('I', 2, 3, 0, 1, 15, 2),
    ('I', 1, 2, 3, 0, 21, 9),
]

# Fixups between raw TABLE_O words and the constants used by the 64-step loop:
#  * TABLE_O stores two H-round pairs in the swapped execution order
#    (39<->40 and 41<->42), decoded from the 0x5212c execution trace.
#  * Three entries are masked by native code:
#      slot 16: bic   r5, r5, #0xff00ff   @ 0x52ede  (keeps 0xff00ff00)
#      slot 19: and.w r0, r0, fp(0xff0011ff) @ 0x52ee6
#      slot 29: ands  r0, r1(0xff110011)   @ 0x52cec
TABLE_O_SWAPS = ((39, 40), (41, 42))
TABLE_O_MASKS = {16: 0xFF00FF00, 19: 0xFF0011FF, 29: 0xFF110011}

# Native compression initial state.  The 16 bytes are stored verbatim in the
# .so immediately before the compression primitive (file/VA 0x520f0, right
# ahead of 0x5212c) as:
#     76 54 32 10 fe dc ba 98 89 ab cd ef 01 23 45 67
# and are consumed as four LITTLE-ENDIAN u32 words in that byte order, i.e.
#     (0x10325476, 0x98BADCFE, 0xEFCDAB89, 0x67452301)
# This is the *reverse* word order of the classic MD5 IV constant tuple; using
# the MD5 tuple order yields a different (wrong) compression output.
NATIVE_IV_BYTES = bytes.fromhex("76543210fedcba9889abcdef01234567")
NATIVE_IV_WORDS = tuple(struct.unpack("<4I", NATIVE_IV_BYTES))

# K64 byte masks (every byte of the 64-byte K64 is XORed with the mask before
# being fed to the compression primitive):
#     FCA = Compress(NATIVE_IV, K64 XOR 0x36*64)
#     D33 = Compress(NATIVE_IV, K64 XOR 0x5C*64)
# Neither 0x36*64 nor 0x5C*64 appears as a literal blob in libxyass.so: the
# masks are materialised inside the obfuscated K64 handling path reached from
# Native.initialize (0x45530) — 0x501cc (K64 verify/mask copy) and 0x5063c
# (K64 XOR 0x5c stack copy) — and were confirmed from Native.intercept Frida
# traces (see scripts/xhs_kdf.py: FCA_MASK / D33_MASK).  They are protocol
# constants, not version-specific table data.
K64_FCA_MASK = 0x36
K64_D33_MASK = 0x5C

# Raw-TLV tail writer: helper 0x4d4f4 appends 10-byte records
#   [tag, 0x08, u32le(a), u32le(b)]
# The two call sites in 0x4c1d0..0x4c220 pass:
#   record A (tag 0x07): a = ts_ms >> 32, b = ts_ms & 0xFFFFFFFF  (64-bit ms timestamp)
#   record B (tag 0x08): a/b = low/high of a signed 64-bit millisecond delta
# TAIL_PLAIN (14 B) is therefore: u32le(ts_ms >> 32) || 08 08 || i64le(delta).
TAIL_TAG_TIME = 0x07
TAIL_TAG_DELTA = 0x08
TAIL_RECORD_LEN = 0x08

_M32 = 0xFFFFFFFF


def _rotl32(x: int, s: int) -> int:
    s &= 31
    if not s:
        return x & _M32
    return ((x << s) | (x >> (32 - s))) & _M32


def _round_f(kind: str, b: int, c: int, d: int) -> int:
    if kind == 'F':
        return (b & c) | ((~b & _M32) & d)
    if kind == 'G':
        return (d & b) | ((~d & _M32) & c)
    if kind == 'H':
        return b ^ c ^ d
    return c ^ (b | (~d & _M32))


def effective_round_constants(table_o_words: list[int]) -> list[int]:
    """Turn the raw TABLE_O words into the 64 execution-order round constants."""
    if len(table_o_words) != 64:
        raise ExtractError("TABLE_O must hold 64 u32 words")
    words = list(table_o_words)
    for a, b in TABLE_O_SWAPS:
        words[a], words[b] = words[b], words[a]
    for idx, mask in TABLE_O_MASKS.items():
        words[idx] &= mask
    return words


def compress_block_table_o(table_o_words: list[int], state_words, block: bytes) -> list[int]:
    """64-step compression using live TABLE_O words (same schedule as 0x5212c)."""
    if len(block) != 64:
        raise ExtractError("compression block must be 64 bytes")
    ks = effective_round_constants(table_o_words)
    msg = list(struct.unpack("<16I", block))
    st = [w & _M32 for w in state_words]
    work = list(st)
    for i, (fn, a, b, c, d, rot, mi) in enumerate(COMPRESS_SCHEDULE):
        tmp = (work[a] + _round_f(fn, work[b], work[c], work[d]) + ks[i] + msg[mi]) & _M32
        work[a] = (work[b] + _rotl32(tmp, rot)) & _M32
    return [(work[j] + st[j]) & _M32 for j in range(4)]


def derive_fca_d33(table_o_words: list[int], k64: bytes) -> tuple[bytes, bytes]:
    """FCA = Compress(NATIVE_IV, K64 XOR 0x36*64); D33 = Compress(NATIVE_IV, K64 XOR 0x5c*64).

    ``NATIVE_IV`` is the 16-byte literal at .so file/VA 0x520f0
    (``76543210fedcba9889abcdef01234567``) unpacked as four LE u32 words, i.e.
    ``(0x10325476, 0x98BADCFE, 0xEFCDAB89, 0x67452301)``.
    """
    if len(k64) != 64:
        raise ExtractError(f"K64 must be 64 bytes, got {len(k64)}")
    iv = list(NATIVE_IV_WORDS)
    fca_w = compress_block_table_o(table_o_words, iv, bytes(x ^ K64_FCA_MASK for x in k64))
    d33_w = compress_block_table_o(table_o_words, iv, bytes(x ^ K64_D33_MASK for x in k64))
    return struct.pack("<4I", *fca_w), struct.pack("<4I", *d33_w)


def build_tail_plain(ts_ms: int, delta: int) -> bytes:
    """Raw-TLV tail built exactly like helper 0x4d4f4 (records A + B).

    TAIL_PLAIN = u32le(ts_ms >> 32) || 08 08 || i64le(delta)  (14 bytes).
    """
    hi = (ts_ms >> 32) & 0xFFFFFFFF
    return (struct.pack("<I", hi)
            + bytes([TAIL_RECORD_LEN, TAIL_RECORD_LEN])
            + struct.pack("<q", delta))


# ---------------------------------------------------------------------------
# Derivation / extraction
# ---------------------------------------------------------------------------
def build_constants(elf: ELF32, rc4_info: dict, version_code: str, device_id: str,
                    table_o: dict | None = None, k64: bytes | None = None,
                    tail_ts_ms: int | None = None, tail_delta: int | None = None) -> dict:
    data = elf.data
    key = rc4_info["bytes"]
    stream = rc4_keystream(key, 238)
    device_raw = device_id.encode("utf-8")
    if len(device_raw) != 36:
        raise ExtractError("deviceId must be exactly 36 UTF-8 bytes")

    raw_main_prefix = RAW_TLV_PREFIX_MAIN + version_code.encode("utf-8") + RAW_TLV_SEPARATOR
    raw_guest_prefix = RAW_TLV_PREFIX_GUEST + version_code.encode("utf-8") + RAW_TLV_SEPARATOR
    if len(raw_main_prefix) != 13:
        raise ExtractError(f"unexpected raw TLV prefix length {len(raw_main_prefix)}")

    prefix_main = bytes(a ^ b for a, b in zip(raw_main_prefix, stream[2:15]))
    prefix_guest = bytes(a ^ b for a, b in zip(raw_guest_prefix, stream[2:15]))
    pad = stream[15:51]
    suffix = bytes([RAW_TLV_TERMINATOR ^ stream[51]])
    device_xor = bytes(a ^ b for a, b in zip(device_raw, pad))
    c454 = prefix_main + device_xor + suffix
    guest_block = prefix_guest + device_xor + suffix

    # Derived protocol markers (also checked in the report, not counted in M).
    marker_4c57 = bytes(a ^ b for a, b in zip(bytes.fromhex("0414"), stream[68:70]))
    marker_4d6a = bytes(a ^ b for a, b in zip(bytes.fromhex("0518"), stream[90:92]))
    marker_4f4b = bytes(a ^ b for a, b in zip(bytes.fromhex("0708"), stream[68:70]))
    guest_time_xor = struct.unpack("<I", stream[70:74])[0]
    guest_time_xor_bytes = struct.pack("<I", guest_time_xor)

    # FCA / D33: per-K64 hash states derived with the live TABLE_O words.
    fca_bytes = d33_bytes = None
    if k64 is not None and table_o is not None:
        table_words = [int(w, 16) for w in table_o["words_u32"]]
        fca_bytes, d33_bytes = derive_fca_d33(table_words, k64)

    # TAIL_PLAIN / GUEST_TAIL: raw-TLV tail written at runtime by helper
    # 0x4d4f4 from a 64-bit millisecond timestamp and a signed 64-bit delta.
    tail_plain_bytes = None
    guest_tail_bytes = None
    if tail_ts_ms is not None and tail_delta is not None:
        tail_plain_bytes = build_tail_plain(tail_ts_ms, tail_delta)
        if len(tail_plain_bytes) != 14:
            raise ExtractError("TAIL_PLAIN must be 14 bytes")
        guest_tail_bytes = bytes(a ^ b for a, b in zip(tail_plain_bytes, stream[74:88]))
    return {
        "stream": stream,
        "records": [
            {
                "name": "RC4_KEY",
                "status": "EXTRACTED_EXACT",
                "length": len(key),
                "bytes": key,
                "source": f"libxyass.so+0x{rc4_info['file_offset']:x} (file offset 0x{rc4_info['file_offset']:x}, VA 0x{rc4_info['va']:x})",
                "derivation": "72-byte UTF-8 warning string read verbatim from .rodata; "
                              "RC4 key for the standard KSA/PRGA stream",
            },
            {
                "name": "KEY16",
                "status": "DERIVED_EXACT",
                "length": 16,
                "bytes": stream[52:68],
                "source": f"libxyass.so+0x{rc4_info['file_offset']:x} via RC4 PRGA",
                "derivation": "RC4(stream)[52:68]",
            },
            {
                "name": "KEY20",
                "status": "DERIVED_EXACT",
                "length": 20,
                "bytes": stream[70:90],
                "source": f"libxyass.so+0x{rc4_info['file_offset']:x} via RC4 PRGA",
                "derivation": "RC4(stream)[70:90]",
            },
            {
                "name": "KEY24",
                "status": "DERIVED_EXACT",
                "length": 24,
                "bytes": stream[92:116],
                "source": f"libxyass.so+0x{rc4_info['file_offset']:x} via RC4 PRGA",
                "derivation": "RC4(stream)[92:116]",
            },
            {
                "name": "KS",
                "status": "DERIVED_EXACT",
                "length": 120,
                "bytes": stream[118:238],
                "source": f"libxyass.so+0x{rc4_info['file_offset']:x} via RC4 PRGA",
                "derivation": "RC4(stream)[118:238] (120 bytes, 160-byte payload range)",
            },
            {
                "name": "C_4_54",
                "status": "DERIVED_EXACT",
                "length": 50,
                "bytes": c454,
                "source": "RC4 stream + raw TLV template + deviceId input",
                "derivation": "XOR(raw=device TLV 50B, stream[2:52]) where "
                              f"raw=faec040607+{version_code}+'$'+deviceId+0x10",
            },
            {
                "name": "TAIL_PLAIN",
                "status": "DERIVED_RUNTIME_TLV" if tail_plain_bytes is not None else "RUNTIME_TIMESTAMP_TLV",
                "length": 14,
                "bytes": tail_plain_bytes,
                "source": "runtime raw-TLV tail written by helper 0x4d4f4 "
                          "(call sites 0x4c1d0..0x4c1f8 / 0x4c1fa..0x4c220): "
                          "records 0x07 0x08 [ts_hi,u32] and 0x08 0x08 [i64 delta]",
                "derivation": "u32le(ts_ms>>32) || 08 08 || i64le(delta_ms); "
                              "runtime 64-bit ms timestamp + signed 64-bit delta, "
                              "not a static version constant (supply --tail-ts-ms/--tail-delta)",
            },
            {
                "name": "GUEST_BLOCK",
                "status": "DERIVED_EXACT",
                "length": 50,
                "bytes": guest_block,
                "source": "RC4 stream + raw TLV template + deviceId input",
                "derivation": "XOR(raw=faec000507+versionCode+'$'+deviceId+0x10, stream[2:52])",
            },
            {
                "name": "GUEST_TAIL",
                "status": "DERIVED_EXACT" if guest_tail_bytes is not None else "RUNTIME_TIMESTAMP_TLV",
                "length": 14,
                "bytes": guest_tail_bytes,
                "source": "TAIL_PLAIN XOR stream[74:88]",
                "derivation": "XOR(TAIL_PLAIN, stream[74:88]); needs the runtime "
                              "timestamp/delta TLV (--tail-ts-ms/--tail-delta)",
            },
            {
                "name": "GUEST_TIME_XOR",
                "status": "DERIVED_EXACT",
                "length": 4,
                "bytes": guest_time_xor_bytes,
                "source": f"libxyass.so+0x{rc4_info['file_offset']:x} via RC4 PRGA",
                "derivation": "u32le(stream[70:74]) = 0x1408179f",
            },
            {
                "name": "DEVICE_BLOCK_PAD",
                "status": "DERIVED_EXACT",
                "length": 36,
                "bytes": pad,
                "source": f"libxyass.so+0x{rc4_info['file_offset']:x} via RC4 PRGA",
                "derivation": "RC4(stream)[15:51]",
            },
            {
                "name": "DEVICE_BLOCK_PREFIX.main",
                "status": "DERIVED_EXACT",
                "length": 13,
                "bytes": prefix_main,
                "source": "RC4 stream XOR raw TLV main prefix",
                "derivation": f"XOR(faec040607+{version_code}+'$', stream[2:15])",
            },
            {
                "name": "DEVICE_BLOCK_PREFIX.guest",
                "status": "DERIVED_EXACT",
                "length": 13,
                "bytes": prefix_guest,
                "source": "RC4 stream XOR raw TLV guest prefix",
                "derivation": f"XOR(faec000507+{version_code}+'$', stream[2:15])",
            },
            {
                "name": "DEVICE_BLOCK_SUFFIX",
                "status": "DERIVED_EXACT",
                "length": 1,
                "bytes": suffix,
                "source": "RC4 stream XOR raw TLV terminator",
                "derivation": "0x10 XOR stream[51]",
            },
            {
                "name": "FCA",
                "status": "DERIVED_FROM_K64" if fca_bytes is not None else "RUNTIME_K64_REQUIRED",
                "length": 16,
                "bytes": fca_bytes,
                "source": "live TABLE_O (.data VA 0x7ab78) + NATIVE_IV (.so VA 0x520f0, LE words) + "
                          "K64 via native compression schedule (0x5212c)",
                "derivation": "Compress(NATIVE_IV=(0x10325476,0x98BADCFE,0xEFCDAB89,0x67452301), "
                              "K64 XOR 0x36*64) with TABLE_O + swaps "
                              "39<->40/41<->42 + masks (0x52ede bic 0xff00ff, 0x52ee6 and 0xff0011ff, "
                              "0x52cec and 0xff110011)",
            },
            {
                "name": "D33",
                "status": "DERIVED_FROM_K64" if d33_bytes is not None else "RUNTIME_K64_REQUIRED",
                "length": 16,
                "bytes": d33_bytes,
                "source": "live TABLE_O (.data VA 0x7ab78) + NATIVE_IV (.so VA 0x520f0, LE words) + "
                          "K64 via native compression schedule (0x5212c)",
                "derivation": "Compress(NATIVE_IV=(0x10325476,0x98BADCFE,0xEFCDAB89,0x67452301), "
                              "K64 XOR 0x5c*64) with TABLE_O + swaps "
                              "39<->40/41<->42 + masks (0x52ede bic 0xff00ff, 0x52ee6 and 0xff0011ff, "
                              "0x52cec and 0xff110011)",
            },
        ],
        "auxiliary": {
            "stream_hex": stream.hex(),
            "marker_4c57": marker_4c57.hex(),
            "marker_4d6a": marker_4d6a.hex(),
            "marker_4f4b": marker_4f4b.hex(),
            "guest_time_xor_u32": f"0x{guest_time_xor:08x}",
            "raw_tlv_prefix_main": raw_main_prefix.hex(),
            "raw_tlv_prefix_guest": raw_guest_prefix.hex(),
            "raw_tlv_suffix": bytes([RAW_TLV_TERMINATOR]).hex(),
        },
    }


# ---------------------------------------------------------------------------
# Verification against scripts/xhs_offline_sign.py (truth table only)
# ---------------------------------------------------------------------------
def load_truth() -> dict:
    sign_path = HERE / "xhs_offline_sign.py"
    if not sign_path.exists():
        raise ExtractError(f"truth module not found: {sign_path}")
    import importlib.util
    spec = importlib.util.spec_from_file_location("_u3_truth_xhs_offline_sign", str(sign_path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    src_globals = getattr(mod._source16, "__globals__", {})
    kdf_globals = getattr(mod.source16_from_k64, "__globals__", {})
    truth = {
        "RC4_KEY": kdf_globals.get("RC4_KEY"),
        "KEY16": mod.KEY16,
        "KEY20": mod.KEY20,
        "KEY24": mod.KEY24,
        "KS": mod.KS,
        "C_4_54": mod.C_4_54,
        "TAIL_PLAIN": mod.TAIL_PLAIN,
        "GUEST_BLOCK": mod.GUEST_BLOCK,
        "GUEST_TAIL": mod.GUEST_TAIL,
        "GUEST_TIME_XOR": struct.pack("<I", mod.GUEST_TIME_XOR),
        "DEVICE_BLOCK_PAD": mod.DEVICE_BLOCK_PAD,
        "DEVICE_BLOCK_PREFIX.main": mod.DEVICE_BLOCK_PREFIX["main"],
        "DEVICE_BLOCK_PREFIX.guest": mod.DEVICE_BLOCK_PREFIX["guest"],
        "DEVICE_BLOCK_SUFFIX": mod.DEVICE_BLOCK_SUFFIX,
        "FCA": src_globals.get("FCA"),
        "D33": src_globals.get("D33"),
    }
    missing = [k for k, v in truth.items() if v is None]
    if missing:
        raise ExtractError(f"truth symbols missing from xhs_offline_sign.py: {missing}")
    return truth


def verify_records(records: list[dict], truth: dict) -> list[dict]:
    rows = []
    for r in records:
        name = r["name"]
        tval = truth.get(name)
        eval_ = r.get("bytes")
        match = bool(eval_ is not None and tval is not None and eval_ == tval)
        rows.append({
            "name": name,
            "status": r["status"],
            "length": r["length"],
            "match": match,
            "extracted_hex": eval_.hex() if eval_ is not None else None,
            "truth_hex": tval.hex() if isinstance(tval, (bytes, bytearray)) else None,
            "derivation": r["derivation"],
        })
    return rows


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def format_human(result: dict, verify_rows: list[dict] | None = None) -> str:
    lines = []
    lines.append("== libxyass 9.57.0 static constants extraction ==")
    lines.append(f"input: {result['input']['kind']} {result['input']['path']}")
    if result['input'].get("apk_member"):
        lines.append(f"apk member: {result['input']['apk_member']}")
    lines.append(f"version_code={result['inputs']['version_code']} "
                 f"device_id={result['inputs']['device_id']}")
    lines.append("")
    lines.append("-- ELF sections --")
    for s in result["elf"]["sections"]:
        if s["name"] in (".text", ".rodata", ".ppp.ttl", ".data", ".data.rel.ro", ".bss"):
            lines.append(f"  {s['name']:12s} VA=0x{s['addr']:06x} off=0x{s['offset']:06x} size=0x{s['size']:x}")
    lines.append("")
    lines.append("-- DVMP v4 blobs --")
    for b in result["dvmp_blobs"]:
        lines.append(f"  blob VA=0x{b['va']:06x} off=0x{b['file_offset']:06x} "
                     f"total=0x{b['total_size']:x} methods={b['method_count']} "
                     f"code=0x{b['code_offset']:x}+0x{b['code_size']:x} "
                     f"crc32={b['bytecode_crc32']} calc={b['bytecode_crc32_calc']} "
                     f"crc_ok={b['bytecode_crc32_ok']} cover={b['methods_contiguous_cover_code']}")
        for m in b["methods"]:
            lines.append(f"    m{m['index']:02d} rel=0x{m['code_offset']:04x} len=0x{m['code_size']:03x} "
                         f"meta={m['meta_u16']} digest={m['method_digest32']}")
    lines.append("")
    lines.append("-- Static tables --")
    lines.append(f"  RC4_KEY @ file+0x{result['rc4_key']['file_offset']:x} VA 0x{result['rc4_key']['va']:x} "
                 f"len={result['rc4_key']['length']} text={result['rc4_key']['text']!r}")
    t = result.get("table_o")
    if t:
        lines.append(f"  TABLE_O @ file+0x{t['file_offset']:x} VA 0x{t['va']:x} "
                     f"len={t['length']} sha256={t['sha256']}")
    else:
        lines.append("  TABLE_O: NOT FOUND (anchor missing)")
    lines.append("")
    lines.append("-- Constants --")
    lines.append(f"  {'name':25s} {'status':22s} {'len':>4s}  value/derivation")
    for r in result["constants"]:
        val = r["hex"] if r.get("hex") else "-"
        short = r["derivation"]
        lines.append(f"  {r['name']:25s} {r['status']:22s} {r['length']:4d}  {val}  # {short}")
    if verify_rows is not None:
        lines.append("")
        lines.append("-- VERIFY vs scripts/xhs_offline_sign.py (truth only, no truth fed into extraction) --")
        exact = 0
        for row in verify_rows:
            icon = "OK" if row["match"] else ("--" if row["status"].startswith(("UNRECOVERED", "RUNTIME")) else "MISMATCH")
            if row["match"]:
                exact += 1
            eh = (row["extracted_hex"] or "-")
            th = (row["truth_hex"] or "-")
            if len(eh) > 64:
                eh = eh[:64] + "…"
            if len(th) > 64:
                th = th[:64] + "…"
            lines.append(f"  [{icon:8s}] {row['name']:25s} {row['status']:22s} "
                         f"extracted={eh} truth={th}")
        total = len(verify_rows)
        by_status = {}
        for row in verify_rows:
            by_status[row["status"]] = by_status.get(row["status"], 0) + 1
        lines.append("")
        lines.append(f"  VERIFY SUMMARY: byte-exact {exact}/{total}  "
                     f"status={by_status}")
    lines.append("")
    lines.append("-- Boundary note --")
    lines.append("  Unrecovered roots are reported with exact boundary VAs; no truth "
                 "bytes were fed into extraction.")
    return "\n".join(lines)


def to_jsonable(result: dict) -> dict:
    out = json.loads(json.dumps(result, default=lambda b: b.hex() if isinstance(b, (bytes, bytearray)) else str(b)))
    # records carry raw bytes under 'bytes'; expose hex + keep non-bytes fields
    return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--so", help="path to libxyass.so")
    src.add_argument("--apk", help="path to APK; extracts lib/armeabi-v7a/libxyass.so")
    ap.add_argument("--verify", action="store_true", help="compare against scripts/xhs_offline_sign.py truth table")
    ap.add_argument("--json", action="store_true", help="emit JSON only")
    ap.add_argument("--version-code", default=None,
                    help=f"versionCode string for raw TLV template (default {DEFAULT_VERSION_CODE}; parsed from APK when possible)")
    ap.add_argument("--device-id", default=DEFAULT_DEVICE_ID,
                    help=f"36-byte deviceId for C_4_54/GUEST_BLOCK derivation (default capture vector)")
    ap.add_argument("--k64", default=None,
                    help="explicit 64-byte K64 (128 hex chars); derives FCA/D33 with the live TABLE_O")
    ap.add_argument("--main-hmac", default=None,
                    help="real main_hmac (base64, 96B); derives K64 then FCA/D33 with the live TABLE_O")
    ap.add_argument("--tail-ts-ms", default=None, type=int,
                    help="runtime 64-bit millisecond timestamp for the TAIL_PLAIN TLV (0x4d4f4 record A)")
    ap.add_argument("--tail-delta", default=None, type=int,
                    help="runtime signed 64-bit ms delta for the TAIL_PLAIN TLV (0x4d4f4 record B)")
    args = ap.parse_args(argv)

    apk_member = None
    if args.so:
        so_path = args.so
        so_bytes = Path(so_path).read_bytes()
        kind = "so"
        display_path = str(Path(so_path).resolve())
    else:
        so_path = args.apk
        so_bytes, apk_member = load_so_from_apk(so_path)
        kind = "apk"
        display_path = str(Path(so_path).resolve())

    version_source = "cli"
    version_code = args.version_code
    if version_code is None:
        if args.apk:
            parsed = parse_apk_version_code(args.apk)
            if parsed:
                version_code = parsed
                version_source = "AndroidManifest.xml"
            else:
                version_code = DEFAULT_VERSION_CODE
                version_source = "default"
        else:
            version_code = DEFAULT_VERSION_CODE
            version_source = "default"
    elif args.apk:
        version_source = "cli-override"

    elf = ELF32(so_bytes, display_path)
    blobs = parse_dvmp_blobs(elf)
    rc4 = find_rc4_key(elf)
    table_o = find_compression_table(elf)

    k64_bytes = None
    k64_source = None
    if args.k64:
        try:
            k64_bytes = bytes.fromhex(args.k64.strip())
        except ValueError as exc:
            raise ExtractError(f"--k64 must be hex: {exc}")
        if len(k64_bytes) != 64:
            raise ExtractError(f"K64 must be 64 bytes, got {len(k64_bytes)}")
        k64_source = "cli --k64"
    elif args.main_hmac:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from xhs_k64_chain import derive_k64 as _derive_k64
        k64_bytes = _derive_k64(args.main_hmac.strip(), args.device_id)
        k64_source = "main_hmac -> K64 via scripts/xhs_k64_chain.derive_k64"

    built = build_constants(elf, rc4, version_code, args.device_id,
                            table_o=table_o, k64=k64_bytes,
                            tail_ts_ms=args.tail_ts_ms, tail_delta=args.tail_delta)

    result = {
        "input": {
            "kind": kind,
            "path": display_path,
            "apk_member": apk_member,
            "size": len(so_bytes),
            "sha256": hashlib.sha256(so_bytes).hexdigest(),
        },
        "inputs": {
            "version_code": version_code,
            "version_code_source": version_source,
            "device_id": args.device_id,
            "k64_source": k64_source,
            "k64_hex": k64_bytes.hex() if k64_bytes is not None else None,
            "tail_ts_ms": args.tail_ts_ms,
            "tail_delta": args.tail_delta,
            "protocol_template_prefix_main": RAW_TLV_PREFIX_MAIN.hex(),
            "protocol_template_prefix_guest": RAW_TLV_PREFIX_GUEST.hex(),
        },
        "elf": {
            "entry": f"0x{elf.e_entry:08x}",
            "machine": elf.e_machine,
            "sections": elf.sections,
        },
        "dvmp_blobs": blobs,
        "rc4_key": {
            "file_offset": rc4["file_offset"],
            "va": rc4["va"],
            "length": len(rc4["bytes"]),
            "text": rc4["text"],
            "sha256": hashlib.sha256(rc4["bytes"]).hexdigest(),
            "hex": rc4["bytes"].hex(),
        },
        "table_o": table_o,
        "constants": [
            {
                "name": r["name"],
                "status": r["status"],
                "length": r["length"],
                "hex": r["bytes"].hex() if r.get("bytes") is not None else None,
                "source": r["source"],
                "derivation": r["derivation"],
            }
            for r in built["records"]
        ],
        "auxiliary": built["auxiliary"],
        "boundaries": {
            "TAIL_PLAIN": {
                "status": "RUNTIME_PARAMETERIZED",
                "length": 14,
                "reason": "raw TLV tail is written at runtime by helper 0x4d4f4 (call sites "
                          "0x4c1d0..0x4c1f8 / 0x4c1fa..0x4c220) as two 10B TLV records: "
                          "07 08 [u64 ts_ms] and 08 08 [i64 delta_ms]; the 14B tail window is "
                          "u32le(ts_ms>>32) || 08 08 || i64le(delta_ms). Pass --tail-ts-ms and "
                          "--tail-delta to derive it for a captured request.",
                "boundary_vas": [
                    "0x4d4f4 (tail record writer helper)",
                    "0x4c1d0..0x4c1f8 / 0x4c1fa..0x4c220 (call sites)",
                    "0x5c6b0..0x5c6d2 (64-bit delta read)",
                    "0x1372e/0x13740 (raw TLV prefix/string copies)",
                    "0x13a8e/0x13a34 (native raw-buffer field appends)",
                    "0x4b4c0..0x4b746 (obfuscated RC4 PRGA path)",
                    "0x6ab14 (.ppp.ttl anti-tamper init; skip in offline emulation)",
                ],
            },
            "GUEST_TAIL": {
                "status": "RUNTIME_PARAMETERIZED",
                "length": 14,
                "reason": "GUEST_TAIL = TAIL_PLAIN XOR RC4 stream[74:88]; derive TAIL_PLAIN "
                          "from --tail-ts-ms/--tail-delta (helper 0x4d4f4) and XOR.",
                "boundary_vas": ["same raw-TLV tail materializer; see TAIL_PLAIN"],
            },
            "FCA_D33": {
                "status": "RUNTIME_PARAMETERIZED",
                "length": 16,
                "reason": "FCA/D33 are per-K64 runtime hash states (K64 from account main_hmac + "
                          "deviceId), not 9.57.0 version-level constants. Formula: "
                          "Compress(NATIVE_IV, K64 XOR 0x36*64 / 0x5c*64) with the live TABLE_O "
                          "(VA 0x7ab78) and NATIVE_IV = LE words of .so VA 0x520f0 "
                          "(0x10325476,0x98BADCFE,0xEFCDAB89,0x67452301). "
                          "Pass --main-hmac (or --k64) to derive them.",
                "boundary_vas": [
                    "0x520f0 (NATIVE_IV 16B literal)",
                    "0x5212c (native compression primitive)",
                    "0x501cc (K64 verify/mask copy)",
                    "0x5063c (K64 XOR 0x5c stack copy)",
                    "0x45530 (Native.initialize)",
                ],
            },
            "jni_registry": {
                "initializeNative": "0x29af4",
                "initialize": "0x45530",
                "intercept": "0x3ad78",
            },
            "anti_tamper": {
                "section": ".ppp.ttl",
                "va": "0x6ab14",
                "role": "APK signature/certificate anti-tamper check; not a constants initializer",
            },
        },
    }

    verify_rows = None
    rc = 0
    if args.verify:
        try:
            truth = load_truth()
            verify_rows = verify_records(built["records"], truth)
            exact = sum(1 for r in verify_rows if r["match"])
            total = len(verify_rows)
            bad_derived = [r["name"] for r in verify_rows
                           if not r["status"].startswith(("UNRECOVERED", "RUNTIME"))
                           and not r["match"]]
            if bad_derived:
                rc = 2
            if args.json:
                payload = to_jsonable(result)
                payload["verification"] = {
                    "source": "scripts/xhs_offline_sign.py (truth comparison only)",
                    "exact": exact,
                    "total": total,
                    "n_of_m": f"{exact}/{total}",
                    "rows": verify_rows,
                    "bad_derived": bad_derived,
                }
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                print(format_human(result, verify_rows))
                print(f"  EXACT {exact}/{total}" + (f"  MISMATCHES={bad_derived}" if bad_derived else ""))
        except Exception as exc:
            print(f"VERIFY ERROR: {exc}", file=sys.stderr)
            rc = 3
    else:
        if args.json:
            print(json.dumps(to_jsonable(result), indent=2, ensure_ascii=False))
        else:
            print(format_human(result))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
