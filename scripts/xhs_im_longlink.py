#!/usr/bin/env python3
"""xhs_im_longlink.py — pure-Python offline codec for the Xiaohongshu IM longlink wire protocol.

Single source of truth for every constant/field in this file:
    analysis/im_longlink_schema.json   (schema_version "1.0", generated_at 2026-12-27T14:23:39Z)

What the schema establishes (and what this module mirrors byte-for-byte):

  * java_crypto  — `Lo69/d` secp256r1 (NIST P-256) ECDH
        - public key wire form : SEC1 compressed point, 33 bytes = [0x02|0x03 prefix][32B big-endian X]
        - text form            : 66 UPPERCASE hex chars (`String.format("%02X", b)` per byte)
        - shared secret        : raw KeyAgreement("ECDH").generateSecret() -> 32 bytes, **no** SHA-256/HKDF
        - `LongLink$C2Java.onEncrypt(data, key, iv)` / `onDecrypt(data, key, iv)`
                                 : AES/CBC/PKCS5Padding, IV passed separately (never prepended), no MAC/tag
  * frame_header — 10-byte fixed prefix, identical in 3 inlined Thumb-2 decoder copies
        (block VAs 0x967b0..0x9681c, 0x9a04c..0x9a0ac, 0xa1028..0xa1058 of libxhslonglink.so)
            offset 0     : b0                  (1 byte, unreferenced by all 3 decoders — semantics unknown)
            offset 1     : b1                  (1 byte, loaded + stored, semantics unknown)
            offset 2..3  : packed big-endian   ext_len  = (b2 << 4) | (b3 >> 4)      12-bit
                                               body_len high nibble = b3 & 0x0F
            offset 4..5  : be16                body_len & 0xFFFF                     20-bit total
            offset 6..9  : be32                u32_field (seq or cmd/seq — name inferred only)
            offset 10    : ext[ext_len]
            offset 10+ext: body[body_len]
        total_len = 10 + ext_len + body_len   (cmp r2, r3; bls => complete frame)
  * protobuf_messages — all 25 `longlink::packet::*` classes: 22 message classes + 3 MapEntry classes,
        76 field evidence rows -> 68 unique (number, wire_type) pairs, 34 confirmed named fields.

Honest boundaries carried over from the schema (do NOT treat as recovered):
    - b0 / b1 single-byte semantics are unrecovered; the frame *writer* (packer) was never located;
      this module's `pack_frame` is therefore a reconstruction of the decoder inverse, not recovered code.
    - offset-6 be32 is an opaque integer whose meaning (seq / cmdid / seq|cmd) is inferred only.
    - fields whose schema row has no `name` are exposed as `field_<N>`; `message`-typed fields have no
      statically recovered target message type, so they are exposed as already-serialized submessage bytes.
    - `map<string,string>` fields carry `confidence="inferred"` in the schema (the VerifyUTF8 name comes
      from the inlined MapEntry serialization); `LoginPacket` fields #5 and #6 are BOTH tagged as that
      map, so #6 is exposed as `extInfo__f6`.

Live device capture (2026-12-27, Pixel 5, `com.xingin.xhs:longlinkNew`, 4 TX + 4 RX frames,
`dynamic/tools/im_longlink_live_capture_20261227.json`) closes the gaps left by the static pass:
    * `b0 = 0x60 | direction`            -> 0x61 = C->S, 0x60 = S->C (magic mask 0xFE)
    * `b1 = frame type`                  -> 0x00 heartbeat/noop, 0x02 SignalFrame observed on the
                                            wire; 0x01 DataFrame / 0x03 SyncFrame inferred from the
                                            three `longlink.packet.*Frame` classes
    * `u32_field = Mars taskid`          -> 0x00000021 pairs a TX request with its RX response;
                                            0xFFFFFFFF is the heartbeat sentinel
    * `ext = longlink.packet.Options`    -> TX: mid + is_compress=1 + is_encrypt=1 (38B)
                                            RX: mid + is_encrypt=1 (36B, no is_compress)
    * `body = AES-256-CBC(GZIP(SignalFrame))`: `#100` = C->S request, `#101` = S->C response;
      GZIP is RFC 1952 (zlib wbits=31), AES is AES-256-CBC/PKCS5 with the 32B key + 16B IV that the
      native tunnel hands to `LongLink$C2Java.onEncrypt/onDecrypt` (constant for the whole session)
    * the session key(32B)/iv(16B) are NOT an ECDH-KDF output (see `derive_session_key_iv`)

Pure Python (stdlib + `cryptography`).  Zero network, zero Unicorn, zero Frida.

CLI:
    python -X utf8 scripts/xhs_im_longlink.py --selftest
    python -X utf8 scripts/xhs_im_longlink.py --list-messages
    python -X utf8 scripts/xhs_im_longlink.py --describe LoginPacket
    python -X utf8 scripts/xhs_im_longlink.py --decode-frame <HEX> --msg Options
"""
from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import hmac
import json
import pathlib
import struct
import sys
import zlib
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

__all__ = [
    # schema / constants
    "SCHEMA_PATH", "SCHEMA_VERSION", "FRAME_PREFIX_LEN", "MAX_EXT_LEN", "MAX_BODY_LEN", "MAX_U32",
    "HEADER_MAGIC_MASK", "HEADER_VERSION_PREFIX", "DIR_SERVER_TO_CLIENT", "DIR_CLIENT_TO_SERVER",
    "FRAME_TYPE_HEARTBEAT", "FRAME_TYPE_DATA", "FRAME_TYPE_SIGNAL", "FRAME_TYPE_SYNC",
    "HEARTBEAT_TASK_ID", "GZIP_WBITS", "SESSION_KEY_LEN", "SESSION_IV_LEN", "SESSION_KEYIV_SCHEMES",
    "DEFAULT_AES_IV_VA", "DEFAULT_AES_IV_HEX", "DEFAULT_AES_IV", "DEFAULT_AES_IV_SHA256_8",
    "LIVE_KEYIV_SCHEME",
    # errors
    "IncompleteFrameError", "SchemaMismatchError",
    # frame layer
    "FrameHeader", "LongLinkFrame", "pack_frame", "unpack_frame", "iter_frames", "split_frames",
    "pack_heartbeat", "pack_typed_frame",
    # zlib layer
    "compress_payload", "decompress_payload",
    # gzip layer (Options.is_compress == 1)
    "compress_gzip", "decompress_gzip",
    # ECDH (o69/d)
    "generate_ecdh_keypair", "ec_public_key", "encode_compressed_pubkey_hex",
    "decode_compressed_pubkey_hex", "derive_ecdh_shared_secret",
    "derive_session_key_iv", "parse_server_key_pub",
    # AES (LongLink$C2Java)
    "aes_cbc_encrypt", "aes_cbc_decrypt",
    # protobuf wire engine
    "WIRE_VARINT", "WIRE_64BIT", "WIRE_LEN", "WIRE_32BIT",
    "encode_varint", "decode_varint", "encode_field", "RawField", "decode_raw_fields",
    "format_raw_fields", "MessageDict",
    # schema-driven messages
    "FieldSpec", "MessageSpec", "MESSAGES", "MESSAGE_NAMES",
    "encode_message", "decode_message", "describe_message", "sample_fields",
    "load_schema_json", "cross_check_schema",
    # high level helpers
    "build_options", "build_login_envelope", "decode_frame_protobuf",
    "build_first_packet_options", "encrypt_session_payload", "decrypt_session_payload",
    "selftest",
]

# --------------------------------------------------------------------------------------
# constants (from analysis/im_longlink_schema.json)
# --------------------------------------------------------------------------------------
_IM_BASE_DIR = (
    pathlib.Path(getattr(sys, "_MEIPASS")).resolve()
    if (getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))
    else pathlib.Path(__file__).resolve().parent.parent
)
SCHEMA_PATH = _IM_BASE_DIR / "analysis" / "im_longlink_schema.json"
SCHEMA_VERSION = "1.0"

FRAME_PREFIX_LEN = 10          # 0x967dc: total_len = 10 + ext_len + body_len
MAX_EXT_LEN = 0xFFF            # 12-bit, ext_len = (b2 << 4) | (b3 >> 4)
MAX_BODY_LEN = 0xFFFFF         # 20-bit, body_len = ((b3 & 0x0F) << 16) | be16@4
MAX_U32 = 0xFFFFFFFF
MASK64 = (1 << 64) - 1

# ---- on-wire header semantics, confirmed by the 2026-12-27 live Pixel 5 capture ----------------
# Every observed frame had b0 in {0x61 (TX), 0x60 (RX)}: the high 7 bits are a constant version/magic
# prefix and bit 0 carries the direction.  b1 is the longlink frame type.
HEADER_VERSION_PREFIX = 0x60
HEADER_MAGIC_MASK = 0xFE
DIR_SERVER_TO_CLIENT = 0
DIR_CLIENT_TO_SERVER = 1
FRAME_TYPE_HEARTBEAT = 0x00    # confirmed on the wire: b1=0, ext_len=0, body_len=0, taskid=0xFFFFFFFF
FRAME_TYPE_DATA = 0x01         # INFERRED: longlink.packet.DataFrame (never observed on the wire yet)
FRAME_TYPE_SIGNAL = 0x02       # confirmed on the wire: b1=2, SignalFrame{ #100 = request, #101 = ack }
FRAME_TYPE_SYNC = 0x03         # INFERRED: longlink.packet.SyncFrame (never observed on the wire yet)
HEARTBEAT_TASK_ID = 0xFFFFFFFF

WIRE_VARINT = 0
WIRE_64BIT = 1
WIRE_LEN = 2
WIRE_32BIT = 5

GZIP_WBITS = 16 + zlib.MAX_WBITS   # 31: zlib's RFC 1952 (GZIP) wrapper, Options.is_compress == 1
SESSION_KEY_LEN = 32
SESSION_IV_LEN = 16
SESSION_KEYIV_SCHEMES = ("raw-split", "sha256", "hkdf-sha256")
SERVER_KEY_PUB_DEFAULT_TTL_MS = 1209600000   # 14 days, third line of the device cache file

# ---- Wave 8 (2026-12-28): key32/iv16 closed loop (static + live Pixel 5) ------------------
# analysis/im_longlink_handshake_static_2026-12-28.json (Wave 8A-1R) proves statically:
#   key32 = tunnel+0xb8 = raw Java LongLink$C2Java.getSharedKeyECDH() byte[32], ZERO KDF
#           (direct ldm/stm container copy @0x118f56 / 0x11dab8, used @0x11b6c6 / 0x11ce1a / 0x11dbd0)
#   iv16  = tunnel+0x110 = hardcoded 16-byte .rodata constant at VA 0x2f0f0 (copied once in
#           TNBaseTunnel init @0x118868/0x11886c/0x118872), NOT random, NOT derived from key
# dynamic/tools/im_longlink_handshake_live_20261228.json (Wave 8A-2R, 7 TX + 7 RX frames, 0 leftover)
# confirms both byte-for-byte on the device: key_equals_ecdh_shared (sha256_8 6dfaedb5),
# iv_equals_rodata_0x2f0f0 (sha256_8 f4c549db), first_packet_options (#1/#3/#4/#5 and
# #1/#2/#3/#4/#5, #4/#5 66-hex public keys), live_decrypt_roundtrip.
DEFAULT_AES_IV_VA = 0x2F0F0
DEFAULT_AES_IV_HEX = "6b1e85a4123f9d7a4bf38c2a6894715f"
DEFAULT_AES_IV = bytes.fromhex(DEFAULT_AES_IV_HEX)
DEFAULT_AES_IV_SHA256_8 = "f4c549db"
LIVE_KEYIV_SCHEME = "xhs-live"

# proto_type strings seen verbatim in the schema's `proto_type` column
_PROTO_STR = "string"
_PROTO_BYTES = "bytes (length-delimited, no VerifyUTF8)"
_PROTO_INT = "int32/int64 (signed varint, wire 0)"
_PROTO_INT64 = "int64/uint64 (varint, wire 0)"
_PROTO_UINT32 = "uint32/enum (varint, wire 0)"
_PROTO_MSG = "message"
_PROTO_MAP = "map<string,string> (parent field; nested MapEntry: key=1,value=2)"
_PROTO_MAPENTRY = "string/bytes (no VerifyUTF8 seen)"
_PROTO_BYTES_OR_STRING = "string/bytes (no VerifyUTF8 seen)"


# --------------------------------------------------------------------------------------
# errors
# --------------------------------------------------------------------------------------
class IncompleteFrameError(ValueError):
    """Raised when a buffer holds fewer bytes than a full 10-byte-prefixed longlink frame."""

    def __init__(self, message: str, *, need: int = 0, have: int = 0):
        super().__init__(message)
        self.need = need
        self.have = have


class SchemaMismatchError(ValueError):
    """Raised when the built-in message table diverges from analysis/im_longlink_schema.json."""


# ======================================================================================
# 1. 10-byte binary frame header (3 inlined decoder copies: 0x967b0 / 0x9a04c / 0xa1028)
# ======================================================================================
def _check_u8(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be int, got {type(value).__name__}")
    if not 0 <= value <= 0xFF:
        raise ValueError(f"{name} out of range 0..255: {value}")
    return value


@dataclass(frozen=True)
class FrameHeader:
    """The 10-byte fixed prefix of every longlink frame.

    Byte map (schema `frame_header.layout`):
        [0]      b0                          (unrecovered semantics)
        [1]      b1                          (confirmed byte, semantics unknown)
        [2..3]   word_be = (ext_len << 4) | ((body_len >> 16) & 0x0F)
                 ext_len  = (b2 << 4) | (b3 >> 4)         # 12-bit, max 4095
        [4..5]   be16 = body_len & 0xFFFF            # low 16 bits of the 20-bit body length
        [6..9]   u32_field  (big-endian; seq or cmd/seq — inferred name only)
    """

    b0: int = 0
    b1: int = 0
    ext_len: int = 0
    body_len: int = 0
    u32_field: int = 0

    def __post_init__(self) -> None:
        _check_u8("b0", self.b0)
        _check_u8("b1", self.b1)
        if not isinstance(self.ext_len, int) or isinstance(self.ext_len, bool):
            raise TypeError("ext_len must be int")
        if not isinstance(self.body_len, int) or isinstance(self.body_len, bool):
            raise TypeError("body_len must be int")
        if not isinstance(self.u32_field, int) or isinstance(self.u32_field, bool):
            raise TypeError("u32_field must be int")
        if not 0 <= self.ext_len <= MAX_EXT_LEN:
            raise ValueError(f"ext_len out of range 0..{MAX_EXT_LEN} (12-bit): {self.ext_len}")
        if not 0 <= self.body_len <= MAX_BODY_LEN:
            raise ValueError(f"body_len out of range 0..{MAX_BODY_LEN} (20-bit): {self.body_len}")
        if not 0 <= self.u32_field <= MAX_U32:
            raise ValueError(f"u32_field out of range 0..{MAX_U32}: {self.u32_field}")

    # -- packing ---------------------------------------------------------------
    def pack(self) -> bytes:
        """Serialize to the 10-byte prefix.  Inverse of `FrameHeader.unpack`."""
        word = ((self.ext_len & 0xFFF) << 4) | ((self.body_len >> 16) & 0x0F)
        b2 = (word >> 8) & 0xFF
        b3 = word & 0xFF
        return (
            bytes((self.b0 & 0xFF, self.b1 & 0xFF, b2, b3))
            + struct.pack(">H", self.body_len & 0xFFFF)
            + struct.pack(">I", self.u32_field & MAX_U32)
        )

    @property
    def total_len(self) -> int:
        return FRAME_PREFIX_LEN + self.ext_len + self.body_len

    # -- live-confirmed semantics (2026-12-27) ---------------------------------
    @property
    def version_prefix(self) -> int:
        """`b0 & HEADER_MAGIC_MASK` — the constant high 7 bits (0x60 in every captured frame)."""
        return self.b0 & HEADER_MAGIC_MASK

    @property
    def has_valid_magic(self) -> bool:
        """True when b0's high 7 bits equal HEADER_VERSION_PREFIX (0x60)."""
        return self.version_prefix == HEADER_VERSION_PREFIX

    @property
    def direction(self) -> int:
        """Bit 0 of b0: 0 = server->client (0x60), 1 = client->server (0x61)."""
        return self.b0 & 0x01

    @property
    def is_client_to_server(self) -> bool:
        return self.direction == DIR_CLIENT_TO_SERVER

    @property
    def frame_type(self) -> int:
        """b1: FRAME_TYPE_HEARTBEAT (0) / DATA (1) / SIGNAL (2) / SYNC (3)."""
        return self.b1

    @property
    def is_heartbeat(self) -> bool:
        """A heartbeat/noop frame: b1 == 0, no ext, no body and the 0xFFFFFFFF taskid sentinel."""
        return (self.b1 == FRAME_TYPE_HEARTBEAT and self.ext_len == 0 and self.body_len == 0
                and self.u32_field == HEARTBEAT_TASK_ID)

    @property
    def task_id(self) -> Optional[int]:
        """Mars taskid/sequence carried by u32_field; None for the 0xFFFFFFFF sentinel."""
        return None if self.u32_field == HEARTBEAT_TASK_ID else self.u32_field

    def semantic_dict(self) -> Dict[str, Any]:
        """Header fields plus the live-confirmed semantics (JSON friendly)."""
        return {
            **self.to_dict(),
            "version_prefix": self.version_prefix,
            "has_valid_magic": self.has_valid_magic,
            "direction": self.direction,
            "is_client_to_server": self.is_client_to_server,
            "frame_type": self.frame_type,
            "is_heartbeat": self.is_heartbeat,
            "task_id": self.task_id,
            "header_hex": self.pack().hex(),
        }

    # -- unpacking -------------------------------------------------------------
    @classmethod
    def unpack(cls, data: bytes) -> "FrameHeader":
        if len(data) < FRAME_PREFIX_LEN:
            raise IncompleteFrameError(
                f"need at least {FRAME_PREFIX_LEN} bytes for a longlink frame prefix, have {len(data)}",
                need=FRAME_PREFIX_LEN, have=len(data),
            )
        b0 = data[0]
        b1 = data[1]
        b2 = data[2]
        b3 = data[3]
        ext_len = (b2 << 4) | (b3 >> 4)                      # 0x967c0/0x967ca formula
        body_len = ((b3 & 0x0F) << 16) | struct.unpack_from(">H", data, 4)[0]  # rev16 + lsl #16
        u32_field = struct.unpack_from(">I", data, 6)[0]     # rev (byte-swap) at 0x967da
        return cls(b0=b0, b1=b1, ext_len=ext_len, body_len=body_len, u32_field=u32_field)

    def to_dict(self) -> Dict[str, int]:
        return {
            "b0": self.b0, "b1": self.b1, "ext_len": self.ext_len,
            "body_len": self.body_len, "u32_field": self.u32_field,
            "total_len": self.total_len,
        }


@dataclass
class LongLinkFrame:
    """A full longlink frame: 10-byte prefix + ext + body.

    `ext_len` / `body_len` may be left as None on construction and are derived from the
    concrete `ext` / `body` byte strings; if given they must agree with them.
    """

    b0: int = 0
    b1: int = 0
    ext_len: Optional[int] = None
    body_len: Optional[int] = None
    u32_field: int = 0
    ext: bytes = b""
    body: bytes = b""

    def __post_init__(self) -> None:
        if isinstance(self.ext, bytearray):
            self.ext = bytes(self.ext)
        if isinstance(self.body, bytearray):
            self.body = bytes(self.body)
        if not isinstance(self.ext, (bytes, bytearray)):
            raise TypeError(f"ext must be bytes, got {type(self.ext).__name__}")
        if not isinstance(self.body, (bytes, bytearray)):
            raise TypeError(f"body must be bytes, got {type(self.body).__name__}")
        if self.ext_len is None:
            self.ext_len = len(self.ext)
        if self.body_len is None:
            self.body_len = len(self.body)
        if not 0 <= self.ext_len <= MAX_EXT_LEN:
            raise ValueError(f"ext_len out of range 0..{MAX_EXT_LEN} (12-bit): {self.ext_len}")
        if not 0 <= self.body_len <= MAX_BODY_LEN:
            raise ValueError(f"body_len out of range 0..{MAX_BODY_LEN} (20-bit): {self.body_len}")
        if self.ext_len != len(self.ext):
            raise ValueError(f"ext_len={self.ext_len} disagrees with len(ext)={len(self.ext)}")
        if self.body_len != len(self.body):
            raise ValueError(f"body_len={self.body_len} disagrees with len(body)={len(self.body)}")

    @property
    def header(self) -> FrameHeader:
        return FrameHeader(b0=self.b0, b1=self.b1, ext_len=int(self.ext_len),
                           body_len=int(self.body_len), u32_field=self.u32_field)

    def pack(self) -> bytes:
        return self.header.pack() + self.ext + self.body

    def to_dict(self) -> Dict[str, Any]:
        return {
            "b0": self.b0, "b1": self.b1, "ext_len": self.ext_len, "body_len": self.body_len,
            "u32_field": self.u32_field, "ext_hex": self.ext.hex(), "body_hex": self.body.hex(),
            "total_len": FRAME_PREFIX_LEN + len(self.ext) + len(self.body),
        }


def pack_frame(body: bytes, ext: bytes = b"", *, b0: int = 0, b1: int = 0,
               u32_field: int = 0) -> bytes:
    """Build a complete longlink frame: 10-byte prefix + ext + body.

    NOTE: the on-wire *writer* was not recovered from libxhslonglink.so (schema
    `frame_header.unrecovered_notes`); this is the exact inverse of the recovered
    decoder formula, with b0/b1 passed through as opaque caller-supplied bytes.
    """
    if isinstance(body, bytearray):
        body = bytes(body)
    if isinstance(ext, bytearray):
        ext = bytes(ext)
    if not isinstance(body, (bytes, bytearray)):
        raise TypeError(f"body must be bytes, got {type(body).__name__}")
    if not isinstance(ext, (bytes, bytearray)):
        raise TypeError(f"ext must be bytes, got {type(ext).__name__}")
    if len(ext) > MAX_EXT_LEN:
        raise ValueError(f"ext too long: {len(ext)} > {MAX_EXT_LEN} (12-bit ext_len)")
    if len(body) > MAX_BODY_LEN:
        raise ValueError(f"body too long: {len(body)} > {MAX_BODY_LEN} (20-bit body_len)")
    header = FrameHeader(b0=b0, b1=b1, ext_len=len(ext), body_len=len(body), u32_field=u32_field)
    return header.pack() + ext + body


def pack_typed_frame(body: bytes, ext: bytes = b"", *,
                     client_to_server: bool = True,
                     frame_type: int = FRAME_TYPE_SIGNAL,
                     task_id: int = 0) -> bytes:
    """Build a frame with the live-confirmed b0/b1 convention:
    `b0 = 0x60 | direction`, `b1 = frame_type`, `u32_field = task_id`.
    Reproduces the captured SignalFrame headers `6102026000f000000021` / `60020240002000000021`
    byte-for-byte when fed the captured ext/body.
    """
    b0 = HEADER_VERSION_PREFIX | (DIR_CLIENT_TO_SERVER if client_to_server
                                  else DIR_SERVER_TO_CLIENT)
    return pack_frame(body, ext, b0=b0, b1=frame_type, u32_field=task_id)


def pack_heartbeat(client_to_server: bool = True) -> bytes:
    """The 10-byte heartbeat/noop frame exactly as captured on the wire:
        TX `610000000000ffffffff` / RX `600000000000ffffffff`
    (b0 = 0x60 | direction, b1 = 0x00, ext_len = body_len = 0, taskid = 0xFFFFFFFF).
    """
    return pack_typed_frame(b"", b"", client_to_server=client_to_server,
                            frame_type=FRAME_TYPE_HEARTBEAT, task_id=HEARTBEAT_TASK_ID)


def unpack_frame(data: bytes) -> Tuple[LongLinkFrame, bytes]:
    """Split the first complete frame off `data`.

    Returns (frame, remaining_bytes).  Raises IncompleteFrameError when fewer than 10
    prefix bytes are present or when `len(data) < 10 + ext_len + body_len`
    (0x967e2 `cmp r2, r3; bls` -> need-more-data path).
    """
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    header = FrameHeader.unpack(data)
    total = header.total_len
    if len(data) < total:
        raise IncompleteFrameError(
            f"truncated frame: need {total} bytes (10 + ext_len {header.ext_len} + body_len "
            f"{header.body_len}), have {len(data)}",
            need=total, have=len(data),
        )
    ext = data[FRAME_PREFIX_LEN:FRAME_PREFIX_LEN + header.ext_len]
    body_start = FRAME_PREFIX_LEN + header.ext_len
    body = data[body_start:body_start + header.body_len]
    frame = LongLinkFrame(b0=header.b0, b1=header.b1, ext_len=header.ext_len,
                          body_len=header.body_len, u32_field=header.u32_field, ext=ext, body=body)
    return frame, data[total:]


def split_frames(stream: bytes) -> Tuple[List[LongLinkFrame], bytes]:
    """Split as many complete frames as possible; return (frames, leftover_bytes)."""
    frames: List[LongLinkFrame] = []
    rest = bytes(stream)
    while rest:
        if len(rest) < FRAME_PREFIX_LEN:
            break
        header = FrameHeader.unpack(rest)
        if len(rest) < header.total_len:
            break
        frame, rest = unpack_frame(rest)
        frames.append(frame)
    return frames, rest


def iter_frames(stream: bytes) -> Iterator[LongLinkFrame]:
    """Yield every complete frame in `stream`; raise IncompleteFrameError on a partial tail."""
    frames, rest = split_frames(stream)
    yield from frames
    if rest:
        header = FrameHeader.unpack(rest) if len(rest) >= FRAME_PREFIX_LEN else None
        if header is not None:
            raise IncompleteFrameError(
                f"trailing incomplete frame: need {header.total_len} bytes, have {len(rest)}",
                need=header.total_len, have=len(rest),
            )
        raise IncompleteFrameError(
            f"trailing incomplete frame: need {FRAME_PREFIX_LEN} prefix bytes, have {len(rest)}",
            need=FRAME_PREFIX_LEN, have=len(rest),
        )


# ======================================================================================
# 2. zlib helpers (libxhslonglink.so links libz.so: deflate/inflate, "compress success." /
#    "uncompress success" @0x2a08e / 0x2a0a0; whether a frame bit flags it is unrecovered)
# ======================================================================================
def compress_payload(data: bytes, level: int = 6) -> bytes:
    """zlib deflate (RFC 1950 wrapper, == zlib.compress)."""
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    if not -1 <= level <= 9:
        raise ValueError(f"zlib level out of range -1..9: {level}")
    return zlib.compress(bytes(data), level)


def decompress_payload(data: bytes) -> bytes:
    """zlib inflate.  Raises ValueError on a malformed / truncated stream."""
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    try:
        return zlib.decompress(bytes(data))
    except zlib.error as exc:
        raise ValueError(f"zlib inflate failed: {exc}") from exc


# --------------------------------------------------------------------------------------
# 2b. GZIP helpers — Options.is_compress == 1 on the wire (live capture 2026-12-27)
# --------------------------------------------------------------------------------------
def compress_gzip(data: Union[bytes, bytearray], level: int = 6) -> bytes:
    """GZIP (RFC 1952) deflate via `zlib.compressobj(level, DEFLATED, wbits=31)`.

    Matches `Options.is_compress = 1` on the wire: the Pixel 5 TX body was
    `1f 8b 08 00 00000000 00 03` (MTIME=0, XFL=0, OS=3=Unix) with a deflate payload byte-identical
    to zlib level 4..8 (default 6 used here); a non-Unix host only differs in the OS byte
    (zlib's compile-time OS_CODE), which `decompress_gzip` ignores.
    """
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    if not isinstance(level, int) or isinstance(level, bool):
        raise TypeError(f"level must be int, got {type(level).__name__}")
    if not -1 <= level <= 9:
        raise ValueError(f"gzip level out of range -1..9: {level}")
    comp = zlib.compressobj(level, zlib.DEFLATED, GZIP_WBITS)
    return comp.compress(bytes(data)) + comp.flush()


def decompress_gzip(data: Union[bytes, bytearray]) -> bytes:
    """GZIP inflate (`gzip.decompress`).  Raises ValueError on any non-GZIP, truncated or
    CRC-corrupt stream (a zlib/RFC1950 stream is rejected too — the two wrappers differ)."""
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    raw = bytes(data)
    if len(raw) < 18:   # 10-byte header + 8-byte CRC32/ISIZE trailer
        raise ValueError(f"gzip stream too short: {len(raw)} bytes (need >= 18)")
    try:
        return gzip.decompress(raw)
    except (OSError, EOFError, zlib.error) as exc:
        raise ValueError(f"gzip inflate failed: {exc}") from exc


# ======================================================================================
# 3. Java o69/d ECDH (secp256r1) + LongLink$C2Java AES/CBC/PKCS5Padding
# ======================================================================================
def generate_ecdh_keypair() -> ec.EllipticCurvePrivateKey:
    """`Lo69/d.c()`: KeyPairGenerator("EC") + ECGenParameterSpec("secp256r1").generateKeyPair()."""
    return ec.generate_private_key(ec.SECP256R1())


def ec_public_key(private_key: ec.EllipticCurvePrivateKey) -> ec.EllipticCurvePublicKey:
    """Public half of a secp256r1 private key (`KeyPair.getPublic()`)."""
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise TypeError(f"expected EllipticCurvePrivateKey, got {type(private_key).__name__}")
    return private_key.public_key()


def encode_compressed_pubkey_hex(pub: Union[ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey]) -> str:
    """`Lo69/d.b(PublicKey)` + `Lo69/d.a(byte[])`:
        SEC1 compressed point = [0x02 even Y | 0x03 odd Y] + 32-byte big-endian X  (33 bytes)
        -> "%02X" per byte, no separator, no "0x"                                    (66 chars)
    """
    if isinstance(pub, ec.EllipticCurvePrivateKey):
        pub = pub.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise TypeError(
            f"expected EllipticCurvePublicKey/PrivateKey, got {type(pub).__name__}")
    if not isinstance(pub.curve, ec.SECP256R1):
        raise ValueError("public key is not on secp256r1 (NIST P-256)")
    raw = pub.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    if len(raw) != 33:
        raise ValueError(f"SEC1 compressed secp256r1 point must be 33 bytes, got {len(raw)}")
    return raw.hex().upper()


def decode_compressed_pubkey_hex(hex_str: Union[str, bytes, bytearray]) -> ec.EllipticCurvePublicKey:
    """`Lo69/d.e(String)` + `Lo69/d.d(byte[])`: 66 hex chars -> compressed point -> ECPublicKey.

    Accepts upper- or lower-case hex (DEX uses `Integer.parseInt(s, 16)`), rejects any
    wrong length, bad prefix byte, non-hex character or off-curve point.
    """
    if isinstance(hex_str, (bytes, bytearray)):
        try:
            hex_str = bytes(hex_str).decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError(f"public key hex is not ASCII: {exc}") from exc
    if not isinstance(hex_str, str):
        raise TypeError(f"expected str hex, got {type(hex_str).__name__}")
    s = hex_str.strip()
    if len(s) != 66:
        raise ValueError(
            f"compressed secp256r1 public key hex must be exactly 66 hex chars (33 bytes), "
            f"got {len(s)}")
    try:
        raw = bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError(f"public key string is not valid hex: {exc}") from exc
    if raw[0] not in (0x02, 0x03):
        raise ValueError(
            f"SEC1 compressed point must start with 0x02 or 0x03, got 0x{raw[0]:02X}")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError as exc:
        raise ValueError(f"invalid secp256r1 compressed point (not on curve): {exc}") from exc


def derive_ecdh_shared_secret(
    private_key: ec.EllipticCurvePrivateKey,
    peer_pubkey_hex: Union[str, bytes, bytearray],
) -> bytes:
    """`LongLink$C2Java.getSharedKeyECDH(String)`:
        o69/d.e(hex) -> o69/d.d(bytes) -> KeyAgreement("ECDH").init(priv).doPhase(peer, true)
        -> generateSecret()
    Returns the RAW 32-byte P-256 X-coordinate secret.  No SHA-256, no HKDF, no truncation,
    no byte reversal (schema `java_crypto.ecdh.shared_secret.kdf` = "NONE").
    """
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise TypeError(f"expected EllipticCurvePrivateKey, got {type(private_key).__name__}")
    peer = decode_compressed_pubkey_hex(peer_pubkey_hex)
    secret = private_key.exchange(ec.ECDH(), peer)
    if len(secret) != 32:
        raise ValueError(f"ECDH shared secret must be 32 bytes for P-256, got {len(secret)}")
    return secret


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA256 (single-block extract + expand loop)."""
    salt = salt or b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def derive_session_key_iv(shared_secret: bytes, scheme: str = "raw-split", *,
                          salt: bytes = b"", info: bytes = b"") -> Tuple[bytes, bytes]:
    """Offline HYPOTHESIS helper for the 32-byte AES key + 16-byte IV — NOT the wire rule.

    What the 2026-12-27 live capture actually proves (4 TX + 4 RX frames, Java
    `onEncrypt`/`onDecrypt` hooks + `getSharedKeyECDH`):
      * the key (32B) and IV (16B) are CONSTANT for the whole longlink session (distinct_keys=1,
        distinct_ivs=1 across both TX and RX directions);
      * they are NOT derived from the ECDH shared secret by any tested construction: not the raw
        secret, not its halves or reversal, not sha256/sha512 of it, not
        hkdf-sha256(secret, salt/info in {"", zeros, "xhs", "longlink", "xingin"} x
        {"", "aes", "key", "iv", "session", mid}), not sha256 of the gzip/cipher body;
      * `libxhslonglink.so` imports NO crypto primitives at all (no EVP_/AES_/SHA/HMAC symbols in
        .dynsym) — AES-256-CBC lives only in Java behind the `onEncrypt`/`onDecrypt` JNI callback,
        so there is no native KDF to recover;
      * therefore the session key/iv are provisioned by the first-packet handshake
        (`Options.clientPublicKey` #4 / `serverPublicKey` #5; strings "is first packet, need add
        client_pub_key and server_pub_key" @0x235d9, caller 0x11c898, and "first packet handshake
        failed, new server key: %_" @0x1a3a0, caller 0x11d484), which is a boundary this capture
        does not resolve (all 4 captured frames are post-handshake: no #4/#5 in their Options).

    The schemes below only reproduce the excluded candidates (and the legacy placeholder
    `raw-split`: key = secret, iv = secret[:16]) for offline experiments.

    Wave 8 (2026-12-28) update — the wire rule is now closed and is scheme `"xhs-live"`:
      * key32 = the raw 32-byte ECDH shared secret (no KDF), and
      * iv16  = the 16-byte `.rodata` constant at VA 0x2f0f0 (`DEFAULT_AES_IV`).
    Statically proven by analysis/im_longlink_handshake_static_2026-12-28.json and confirmed on
    a live Pixel 5 capture (dynamic/tools/im_longlink_handshake_live_20261228.json).  The
    default scheme stays `"raw-split"` for backward compatibility.
    """
    if isinstance(shared_secret, bytearray):
        shared_secret = bytes(shared_secret)
    if not isinstance(shared_secret, (bytes, bytearray)):
        raise TypeError(f"shared secret must be bytes, got {type(shared_secret).__name__}")
    secret = bytes(shared_secret)
    if len(secret) != 32:
        raise ValueError(f"P-256 ECDH shared secret must be 32 bytes, got {len(secret)}")
    if scheme == "raw-split":
        return secret, secret[:SESSION_IV_LEN]
    if scheme == LIVE_KEYIV_SCHEME:
        return secret, DEFAULT_AES_IV
    if scheme == "sha256":
        return (hashlib.sha256(secret).digest(),
                hashlib.sha256(secret + b"|iv").digest()[:SESSION_IV_LEN])
    if scheme == "hkdf-sha256":
        material = _hkdf_sha256(secret, bytes(salt), bytes(info),
                                SESSION_KEY_LEN + SESSION_IV_LEN)
        return material[:SESSION_KEY_LEN], material[SESSION_KEY_LEN:]
    known = ", ".join(SESSION_KEYIV_SCHEMES + (LIVE_KEYIV_SCHEME,))
    raise ValueError(f"unknown key/iv scheme {scheme!r}; known: {known}")


def parse_server_key_pub(text: Union[str, bytes, bytearray]) -> Dict[str, Any]:
    """Parse the device's cached ECDH server key file (`defaultserver_key.pub` / `server_key.pub`).

    Live Pixel 5 sample (95 bytes, 3 lines, captured 2026-12-27):
        line 1 : 66-char SEC1 compressed secp256r1 public key hex (33 B, prefix 0x02/0x03)
                 `02c2f11bb1461fc804134b70189ad0e81b335e48459ff5d823be962eb65841e400`
        line 2 : cache write time, microseconds since the Unix epoch (`1798195763189449`
                 -> 2026-12-25T10:49:23Z)
        line 3 : cache TTL in milliseconds (`1209600000` == 14 days)

    Related .rodata strings: "save server pub key, %_ %_ %_" @0x1b7e2, "read server pub key failed"
    @0x1821c, "read server pub key save time failed" @0x1da5e, "server pub key expired day < 0"
    @0x2a0c3, "get local server pub key, generate share key" @0x1e848.

    Raises TypeError for a non-str/bytes input and ValueError for a malformed file (wrong key
    length/prefix, off-curve point, non-numeric timestamp or TTL, fewer than 2 lines).
    """
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"server key cache is not UTF-8 text: {exc}") from exc
    if not isinstance(text, str):
        raise TypeError(f"expected str, got {type(text).__name__}")
    lines = [ln.strip() for ln in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    lines = [ln for ln in lines if ln]
    if len(lines) < 2:
        raise ValueError(
            f"server key cache needs at least 2 non-empty lines (pubkey + expiry), got {len(lines)}")
    pub_hex = lines[0]
    # validates: 66 hex chars, 02/03 SEC1 prefix, point on secp256r1
    pub = decode_compressed_pubkey_hex(pub_hex)
    nums = pub.public_numbers()
    x_hex = nums.x.to_bytes(32, "big").hex()
    y_hex = nums.y.to_bytes(32, "big").hex()

    exp_str = lines[1]
    if not exp_str.isdigit():
        raise ValueError(f"line 2 must be an integer Unix timestamp, got {exp_str!r}")
    expiry_raw = int(exp_str)
    if expiry_raw >= 10 ** 14:
        unit, div = "us", 1_000_000
    elif expiry_raw >= 10 ** 11:
        unit, div = "ms", 1_000
    else:
        unit, div = "s", 1
    expiry_seconds = expiry_raw / div
    try:
        expiry_iso = datetime.datetime.fromtimestamp(
            int(expiry_raw // div), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"expiry timestamp out of range: {expiry_raw}") from exc

    ttl_ms: Optional[int] = None
    ttl_seconds: Optional[float] = None
    ttl_days: Optional[float] = None
    if len(lines) >= 3:
        ttl_str = lines[2]
        if not ttl_str.isdigit():
            raise ValueError(f"line 3 must be an integer millisecond TTL, got {ttl_str!r}")
        ttl_ms = int(ttl_str)
        ttl_seconds = ttl_ms / 1000.0
        ttl_days = ttl_seconds / 86400.0
    return {
        "raw_lines": lines[:3],
        "line_count": len(lines),
        "extra_lines": lines[3:],
        "pubkey_hex": pub_hex,
        "pubkey_hex_upper": pub_hex.upper(),
        "pubkey_chars": len(pub_hex),
        "pubkey_bytes": len(pub_hex) // 2,
        "sec1_compressed_prefix": pub_hex[:2],
        "valid_66_char_compressed": len(pub_hex) == 66 and pub_hex[:2] in ("02", "03"),
        "x_hex": x_hex,
        "y_hex": y_hex,
        "on_curve": True,
        "expiry_raw": expiry_raw,
        "expiry_unit": unit,
        "expiry_seconds": expiry_seconds,
        "expiry_iso_utc": expiry_iso,
        "cache_ttl_ms": ttl_ms,
        "cache_ttl_seconds": ttl_seconds,
        "cache_ttl_days": ttl_days,
    }


def _validate_aes_key(key: bytes) -> bytes:
    if isinstance(key, bytearray):
        key = bytes(key)
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError(f"AES key must be bytes, got {type(key).__name__}")
    if len(key) not in (16, 24, 32):
        raise ValueError(f"AES key must be 16/24/32 bytes (AES-128/192/256), got {len(key)}")
    return key


def _validate_aes_iv(iv: bytes) -> bytes:
    if isinstance(iv, bytearray):
        iv = bytes(iv)
    if not isinstance(iv, (bytes, bytearray)):
        raise TypeError(f"AES IV must be bytes, got {type(iv).__name__}")
    if len(iv) != 16:
        raise ValueError(f"AES/CBC IV must be exactly 16 bytes, got {len(iv)}")
    return iv


def _pkcs5_pad(data: bytes) -> bytes:
    pad = 16 - (len(data) % 16)
    return data + bytes([pad]) * pad


def _pkcs5_unpad(padded: bytes) -> bytes:
    if not padded or len(padded) % 16 != 0:
        raise ValueError(
            f"ciphertext length must be a non-zero multiple of 16, got {len(padded)}")
    pad = padded[-1]
    if pad < 1 or pad > 16:
        raise ValueError(f"bad PKCS5/PKCS7 padding byte: {pad}")
    if any(b != pad for b in padded[-pad:]):
        raise ValueError("bad PKCS5/PKCS7 padding: padding bytes are not all equal")
    return padded[:-pad]


def aes_cbc_encrypt(data: Union[bytes, bytearray], key: bytes, iv: bytes) -> bytes:
    """`LongLink$C2Java.onEncrypt(byte[] data, byte[] key, byte[] iv)`:
    Cipher.getInstance("AES/CBC/PKCS5Padding") + ENCRYPT_MODE + doFinal(data).
    The IV is a separate parameter and is NEVER prepended to the output.
    """
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    key = _validate_aes_key(key)
    iv = _validate_aes_iv(iv)
    padded = _pkcs5_pad(bytes(data))
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def aes_cbc_decrypt(ciphertext: Union[bytes, bytearray], key: bytes, iv: bytes) -> bytes:
    """`LongLink$C2Java.onDecrypt(byte[] data, byte[] key, byte[] iv)`:
    AES/CBC/PKCS5Padding DECRYPT_MODE; BadPaddingException -> ValueError here.
    """
    if isinstance(ciphertext, bytearray):
        ciphertext = bytes(ciphertext)
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError(f"ciphertext must be bytes, got {type(ciphertext).__name__}")
    key = _validate_aes_key(key)
    iv = _validate_aes_iv(iv)
    ct = bytes(ciphertext)
    if len(ct) == 0 or len(ct) % 16 != 0:
        raise ValueError(
            f"AES/CBC ciphertext length must be a non-zero multiple of 16, got {len(ct)}")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    return _pkcs5_unpad(padded)


# ======================================================================================
# 4. protobuf wire engine (protobuf-lite semantics as in libxhslonglink.so)
# ======================================================================================
def encode_varint(value: int) -> bytes:
    """Base-128 varint.  Negative values are sign-extended to 64 bits (10-byte varint),
    matching `WriteInt32ToArray`'s `asrs r3,r5,#0x1f` + `WriteVarint64ToArray` (0x3efb4/0x379b8).
    """
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"varint value must be int, got {type(value).__name__}")
    if value < 0:
        if value < -(1 << 63):
            raise ValueError(f"varint value below -2^63: {value}")
        value &= MASK64
    elif value > MASK64:
        raise ValueError(f"varint value above 2^64-1: {value}")
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def decode_varint(data: bytes, offset: int = 0) -> Tuple[int, int]:
    """Decode one base-128 varint at `offset`; return (value, next_offset)."""
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    if offset < 0 or offset > len(data):
        raise ValueError(f"varint offset out of range: {offset} (len {len(data)})")
    result = 0
    shift = 0
    pos = offset
    while True:
        if pos >= len(data):
            raise ValueError(f"truncated varint at offset {offset} (data length {len(data)})")
        b = data[pos]
        pos += 1
        if shift > 63:
            raise ValueError(f"varint too long (more than 10 bytes) at offset {offset}")
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result & MASK64, pos
        shift += 7


@dataclass(frozen=True)
class RawField:
    """One decoded protobuf wire field, lossless (number + wire type + raw value)."""

    number: int
    wire_type: int
    value: Any

    def pack(self) -> bytes:
        return encode_field(self.number, self.wire_type, self.value)

    @property
    def signed_value(self) -> int:
        """Wire-0 value interpreted as a two's-complement signed 64-bit integer."""
        if self.wire_type != WIRE_VARINT:
            raise TypeError("signed_value only applies to wire type 0 (varint)")
        v = int(self.value) & MASK64
        return v - (1 << 64) if v >= (1 << 63) else v

    def to_dict(self) -> Dict[str, Any]:
        if self.wire_type == WIRE_LEN:
            return {
                "number": self.number, "wire_type": self.wire_type,
                "bytes_hex": bytes(self.value).hex(), "len": len(self.value),
            }
        return {"number": self.number, "wire_type": self.wire_type, "value": int(self.value)}


def encode_field(number: int, wire_type: int, value: Any) -> bytes:
    """Encode one tagged protobuf field."""
    if not isinstance(number, int) or isinstance(number, bool) or not 1 <= number <= (1 << 29) - 1:
        raise ValueError(f"field number out of range 1..2^29-1: {number!r}")
    tag = (number << 3) | wire_type
    if wire_type == WIRE_VARINT:
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(f"wire 0 value must be int, got {type(value).__name__}")
        return encode_varint(tag) + encode_varint(value)
    if wire_type == WIRE_64BIT:
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(f"wire 1 value must be int, got {type(value).__name__}")
        if not 0 <= value <= MASK64:
            raise ValueError(f"fixed64 out of range: {value}")
        return encode_varint(tag) + struct.pack("<Q", value)
    if wire_type == WIRE_32BIT:
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(f"wire 5 value must be int, got {type(value).__name__}")
        if not 0 <= value <= MAX_U32:
            raise ValueError(f"fixed32 out of range: {value}")
        return encode_varint(tag) + struct.pack("<I", value)
    if wire_type == WIRE_LEN:
        if isinstance(value, str):
            value = value.encode("utf-8")
        elif isinstance(value, bytearray):
            value = bytes(value)
        if not isinstance(value, (bytes, bytearray)):
            raise TypeError(f"wire 2 value must be bytes/str, got {type(value).__name__}")
        payload = bytes(value)
        return encode_varint(tag) + encode_varint(len(payload)) + payload
    raise ValueError(f"unsupported wire type {wire_type} (groups 3/4 are not used by "
                     f"protobuf-lite messages in this schema)")


def decode_raw_fields(data: bytes, *, max_fields: int = 100000) -> List[RawField]:
    """Decode a protobuf message body into an ordered list of RawField (unknown fields kept)."""
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    buf = bytes(data)
    fields: List[RawField] = []
    pos = 0
    end = len(buf)
    while pos < end:
        if len(fields) >= max_fields:
            raise ValueError(f"too many fields (> {max_fields}); refusing to parse")
        tag, pos = decode_varint(buf, pos)
        number = tag >> 3
        wire_type = tag & 0x07
        if number < 1:
            raise ValueError(f"invalid protobuf field number 0 at offset {pos}")
        if wire_type == WIRE_VARINT:
            value, pos = decode_varint(buf, pos)
            fields.append(RawField(number, WIRE_VARINT, value))
        elif wire_type == WIRE_64BIT:
            if pos + 8 > end:
                raise ValueError(f"truncated fixed64 for field #{number} at offset {pos}")
            fields.append(RawField(number, WIRE_64BIT, struct.unpack_from("<Q", buf, pos)[0]))
            pos += 8
        elif wire_type == WIRE_32BIT:
            if pos + 4 > end:
                raise ValueError(f"truncated fixed32 for field #{number} at offset {pos}")
            fields.append(RawField(number, WIRE_32BIT, struct.unpack_from("<I", buf, pos)[0]))
            pos += 4
        elif wire_type == WIRE_LEN:
            length, pos = decode_varint(buf, pos)
            if pos + length > end:
                raise ValueError(
                    f"truncated length-delimited field #{number}: length {length} at offset "
                    f"{pos}, only {end - pos} bytes left")
            fields.append(RawField(number, WIRE_LEN, buf[pos:pos + length]))
            pos += length
        else:
            raise ValueError(
                f"unsupported wire type {wire_type} for field #{number} at offset {pos} "
                f"(protobuf-lite groups are not used in this schema)")
    return fields


def format_raw_fields(fields: Sequence[RawField], *, indent: int = 0) -> str:
    """Human-readable dump of a RawField list (used by --decode-frame and reporting)."""
    pad = "  " * indent
    lines: List[str] = []
    for f in fields:
        if f.wire_type == WIRE_LEN:
            payload = bytes(f.value)
            printable = all(32 <= b < 127 for b in payload) and len(payload) > 0
            if printable:
                lines.append(f"{pad}#{f.number} wt=2 len={len(payload)} str={payload.decode('ascii')!r}")
            else:
                lines.append(f"{pad}#{f.number} wt=2 len={len(payload)} bytes={payload.hex()}")
        else:
            lines.append(f"{pad}#{f.number} wt={f.wire_type} value={f.value}")
    return "\n".join(lines)


# ======================================================================================
# 5. schema-driven `longlink.packet.*` message registry
#    22 message classes + 3 MapEntry classes = 25 (schema `protobuf_messages`)
# ======================================================================================
@dataclass(frozen=True)
class FieldSpec:
    number: int
    name: str                 # confirmed name, inferred name, or "field_<N>"
    kind: str                 # string|bytes|int|int64|uint32|message|map|entry_bytes
    wire_type: int
    proto_type: str           # verbatim schema `proto_type` string
    confidence: str           # confirmed | confirmed_number_wire | inferred | inferred_from_map_proto
    json_name: Optional[str]  # schema `name` (may be None)
    inferred_name: Optional[str] = None
    helper: Optional[str] = None
    helper_va: Optional[str] = None
    note: str = ""


@dataclass(frozen=True)
class MessageSpec:
    name: str
    full_name: str
    class_name: str
    serialize_fn: str
    parse_fn: str
    fields: Tuple[FieldSpec, ...]

    @property
    def by_number(self) -> Dict[int, FieldSpec]:
        return {f.number: f for f in self.fields}

    @property
    def by_name(self) -> Dict[str, FieldSpec]:
        return {f.name: f for f in self.fields}


# field tuple: (number, name_or_None, proto_type, confidence[, note])
_MSG_DEFS: Dict[str, Dict[str, Any]] = {
    # ---- frame-level (frame.pb.cc, 3) ------------------------------------------------
    "DataFrame": {
        "class_name": "N8longlink6packet9DataFrameE", "serialize_fn": "0x107d09", "parse_fn": "0x107a65",
        "fields": [
            (100, None, _PROTO_MSG, "confirmed_number_wire", ""),
            (101, None, _PROTO_MSG, "confirmed_number_wire", ""),
        ],
    },
    "SignalFrame": {
        "class_name": "N8longlink6packet11SignalFrameE", "serialize_fn": "0x103499", "parse_fn": "0x1031f5",
        "fields": [
            (100, None, _PROTO_MSG, "confirmed_number_wire", ""),
            (101, None, _PROTO_MSG, "confirmed_number_wire", ""),
        ],
    },
    "SyncFrame": {
        "class_name": "N8longlink6packet9SyncFrameE", "serialize_fn": "0x10a251", "parse_fn": "0x109fad",
        "fields": [
            (100, None, _PROTO_MSG, "confirmed_number_wire", ""),
            (101, None, _PROTO_MSG, "confirmed_number_wire", ""),
        ],
    },
    # ---- option (option.pb.cc, 1) ----------------------------------------------------
    "Options": {
        "class_name": "N8longlink6packet7OptionsE", "serialize_fn": "0x120121", "parse_fn": "0x11fd9d",
        "fields": [
            (1, "mid", _PROTO_STR, "confirmed", ""),
            (2, "is_compress", _PROTO_INT, "confirmed_number_wire",
             "live capture 2026-12-27: 1 = body is GZIP (RFC1952, zlib wbits=31) before AES; "
             "absent = not compressed (legacy key field_2 still accepted)"),
            (3, "is_encrypt", _PROTO_INT, "confirmed_number_wire",
             "live capture 2026-12-27: 1 = body is AES-256-CBC/PKCS5 via LongLink$C2Java."
             "onEncrypt/onDecrypt; absent = plaintext (legacy key field_3 still accepted)"),
            (4, "clientPublicKey", _PROTO_STR, "confirmed", ""),
            (5, "serverPublicKey", _PROTO_STR, "confirmed", ""),
        ],
    },
    # ---- business messages (packet.pb.cc, 18) ---------------------------------------
    "SignalStreamData": {
        "class_name": "N8longlink6packet16SignalStreamDataE", "serialize_fn": "0x102ddd", "parse_fn": "0x102b69",
        "fields": [
            (1, None, _PROTO_INT, "confirmed_number_wire", ""),
            (2, None, _PROTO_INT, "confirmed_number_wire", ""),
            (3, None, _PROTO_BYTES, "confirmed_number_wire", ""),
        ],
    },
    "CSStreamData": {
        "class_name": "N8longlink6packet12CSStreamDataE", "serialize_fn": "0x104a35", "parse_fn": "0x1040b5",
        "fields": [
            (1, None, _PROTO_INT, "confirmed_number_wire", ""),
            (2, "cmd", _PROTO_STR, "confirmed", ""),
            (3, "bizName", _PROTO_STR, "confirmed", ""),
            (4, None, _PROTO_BYTES, "confirmed_number_wire", ""),
            (5, "extInfo", _PROTO_MAP, "inferred",
             "VerifyUTF8 name comes from the inlined MapEntry serialization; #5 is the parent map field"),
            (6, "serviceId", _PROTO_STR, "confirmed", ""),
            (7, "alias", _PROTO_STR, "confirmed", ""),
        ],
    },
    "SCStreamData": {
        "class_name": "N8longlink6packet12SCStreamDataE", "serialize_fn": "0x109a51", "parse_fn": "0x1096a1",
        "fields": [
            (1, None, _PROTO_INT, "confirmed_number_wire", ""),
            (2, "bizName", _PROTO_STR, "confirmed", ""),
            (3, None, _PROTO_MSG, "confirmed_number_wire", ""),
            (4, None, _PROTO_INT64, "confirmed_number_wire", ""),
        ],
    },
    "AckStreamData": {
        "class_name": "N8longlink6packet13AckStreamDataE", "serialize_fn": "0x1026c5", "parse_fn": "0x102435",
        "fields": [
            (1, None, _PROTO_INT, "confirmed_number_wire", ""),
            (2, "message", _PROTO_STR, "confirmed", ""),
            (3, None, _PROTO_BYTES, "confirmed_number_wire", ""),
        ],
    },
    "Event": {
        "class_name": "N8longlink6packet5EventE", "serialize_fn": "0x108ddd", "parse_fn": "0x10867d",
        "fields": [
            (1, None, _PROTO_BYTES, "confirmed_number_wire", ""),
            (2, "mid", _PROTO_STR, "confirmed", ""),
            (4, "extInfo", _PROTO_MAP, "inferred",
             "VerifyUTF8 name comes from the inlined MapEntry serialization; #4 is the parent map field"),
        ],
    },
    "LoginPacket": {
        "class_name": "N8longlink6packet11LoginPacketE", "serialize_fn": "0x10ed9d", "parse_fn": "0x10e129",
        "fields": [
            (1, "appId", _PROTO_STR, "confirmed", ""),
            (2, None, _PROTO_MSG, "confirmed_number_wire", ""),
            (3, None, _PROTO_MSG, "confirmed_number_wire", ""),
            (4, "serviceTag", _PROTO_STR, "confirmed", ""),
            (5, "extInfo", _PROTO_MAP, "inferred",
             "VerifyUTF8 name comes from the inlined MapEntry serialization; #5 is the parent map field"),
            (6, "extInfo", _PROTO_MAP, "inferred",
             "second map<string,string> in LoginPacket (same inlined ExtInfoEntry VerifyUTF8 names as #5); "
             "exposed as extInfo__f6"),
            (9, None, _PROTO_MSG, "confirmed_number_wire", ""),
            (10, "socketId", _PROTO_STR, "confirmed", ""),
            (11, None, _PROTO_MSG, "confirmed_number_wire", ""),
            (12, None, _PROTO_INT, "confirmed_number_wire", ""),
        ],
    },
    "LoginAckPacket": {
        "class_name": "N8longlink6packet14LoginAckPacketE", "serialize_fn": "0x10fa29", "parse_fn": "0x10f7ed",
        "fields": [
            (1, None, _PROTO_INT64, "confirmed_number_wire", ""),
            (2, "socketId", _PROTO_STR, "confirmed", ""),
        ],
    },
    "KickOutPacket": {
        "class_name": "N8longlink6packet13KickOutPacketE", "serialize_fn": "0x110f89", "parse_fn": "0x110dc1",
        "fields": [
            (1, "info", _PROTO_STR, "confirmed", ""),
        ],
    },
    "RoomPacket": {
        "class_name": "N8longlink6packet10RoomPacketE", "serialize_fn": "0x10ff99", "parse_fn": "0x10fdb5",
        "fields": [
            (1, None, _PROTO_MSG, "confirmed_number_wire", ""),
        ],
    },
    "RoomInfo": {
        "class_name": "N8longlink6packet8RoomInfoE", "serialize_fn": "0x10bc0d", "parse_fn": "0x10b95d",
        "fields": [
            (1, "roomType", _PROTO_STR, "confirmed", ""),
            (2, "roomId", _PROTO_STR, "confirmed", ""),
            (3, "bizName", _PROTO_STR, "confirmed", ""),
        ],
    },
    "AuthInfo": {
        "class_name": "N8longlink6packet8AuthInfoE", "serialize_fn": "0x10c8f9", "parse_fn": "0x10c585",
        "fields": [
            (1, "authType", _PROTO_STR, "confirmed", ""),
            (2, "sid", _PROTO_STR, "confirmed", ""),
            (3, "uid", _PROTO_STR, "confirmed", ""),
            (4, "domain", _PROTO_STR, "confirmed", ""),
        ],
    },
    "DeviceInfo": {
        "class_name": "N8longlink6packet10DeviceInfoE", "serialize_fn": "0x10d4cd", "parse_fn": "0x10d035",
        "fields": [
            (1, "deviceId", _PROTO_STR, "confirmed", ""),
            (2, "osVersion", _PROTO_STR, "confirmed", ""),
            (3, "appVersion", _PROTO_STR, "confirmed", ""),
            (4, "fingerprint", _PROTO_STR, "confirmed", ""),
            (5, "deviceName", _PROTO_STR, "confirmed", ""),
            (6, "platform", _PROTO_STR, "confirmed", ""),
            (7, "os", _PROTO_STR, "confirmed", ""),
        ],
    },
    "BizRegisterPacket": {
        "class_name": "N8longlink6packet17BizRegisterPacketE", "serialize_fn": "0x110525", "parse_fn": "0x1102dd",
        "fields": [
            (1, None, _PROTO_MSG, "confirmed_number_wire", ""),
            (2, None, _PROTO_UINT32, "confirmed_number_wire", ""),
        ],
    },
    "BizInfo": {
        "class_name": "N8longlink6packet7BizInfoE", "serialize_fn": "0x10c359", "parse_fn": "0x10c06d",
        "fields": [
            (1, "bizName", _PROTO_STR, "confirmed", ""),
            (2, "serializeType", _PROTO_STR, "confirmed", ""),
            (3, None, _PROTO_MSG, "confirmed_number_wire", ""),
        ],
    },
    "TagPacket": {
        "class_name": "N8longlink6packet9TagPacketE", "serialize_fn": "0x110a61", "parse_fn": "0x11087d",
        "fields": [
            (1, None, _PROTO_MSG, "confirmed_number_wire", ""),
        ],
    },
    "TagInfo": {
        "class_name": "N8longlink6packet7TagInfoE", "serialize_fn": "0x10b4d9", "parse_fn": "0x10b209",
        "fields": [
            (1, None, _PROTO_MSG, "confirmed_number_wire", ""),
            (2, "bizName", _PROTO_STR, "confirmed", ""),
        ],
    },
    "Tag": {
        "class_name": "N8longlink6packet3TagE", "serialize_fn": "0x10ae39", "parse_fn": "0x10abd9",
        "fields": [
            (1, "key", _PROTO_STR, "confirmed", ""),
            (2, "value", _PROTO_STR, "confirmed", ""),
        ],
    },
    "TimeSyncPacket": {
        "class_name": "N8longlink6packet14TimeSyncPacketE", "serialize_fn": "0x1113cd", "parse_fn": "0x111219",
        "fields": [
            (1, None, _PROTO_INT64, "confirmed_number_wire", ""),
        ],
    },
    # ---- MapEntry classes (3) --------------------------------------------------------
    "CSStreamData_ExtInfoEntry_DoNotUse": {
        "class_name": "N8longlink6packet34CSStreamData_ExtInfoEntry_DoNotUseE",
        "serialize_fn": "0x103ac3", "parse_fn": "0x103961",
        "fields": [
            (1, "key", _PROTO_MAPENTRY, "confirmed_number_wire",
             "schema row: proto_type 'string/bytes (no VerifyUTF8 seen)', helper 0x3efd0 (map-entry writer)"),
            (2, "value", _PROTO_MAPENTRY, "inferred_from_map_proto",
             "inferred: parent map<string,string> declares MapEntry key=1,value=2; schema lists no separate row"),
        ],
    },
    "Event_ExtInfoEntry_DoNotUse": {
        "class_name": "N8longlink6packet27Event_ExtInfoEntry_DoNotUseE",
        "serialize_fn": "0x1083b3", "parse_fn": "0x108251",
        "fields": [
            (1, "key", _PROTO_MAPENTRY, "confirmed_number_wire",
             "schema row: proto_type 'string/bytes (no VerifyUTF8 seen)', helper 0x3efd0 (map-entry writer)"),
            (2, "value", _PROTO_MAPENTRY, "inferred_from_map_proto",
             "inferred: parent map<string,string> declares MapEntry key=1,value=2"),
        ],
    },
    "LoginPacket_ExtInfoEntry_DoNotUse": {
        "class_name": "N8longlink6packet33LoginPacket_ExtInfoEntry_DoNotUseE",
        "serialize_fn": "0x10a797", "parse_fn": "0x10a635",
        "fields": [
            (1, "key", _PROTO_MAPENTRY, "confirmed_number_wire",
             "schema row: proto_type 'string/bytes (no VerifyUTF8 seen)', helper 0x3efd0 (map-entry writer)"),
            (2, "value", _PROTO_MAPENTRY, "inferred_from_map_proto",
             "inferred: parent map<string,string> declares MapEntry key=1,value=2"),
        ],
    },
}

_KIND_BY_PROTO = {
    _PROTO_STR: ("string", WIRE_LEN),
    _PROTO_BYTES: ("bytes", WIRE_LEN),
    _PROTO_INT: ("int", WIRE_VARINT),
    _PROTO_INT64: ("int64", WIRE_VARINT),
    _PROTO_UINT32: ("uint32", WIRE_VARINT),
    _PROTO_MSG: ("message", WIRE_LEN),
    _PROTO_MAP: ("map", WIRE_LEN),
    _PROTO_MAPENTRY: ("bytes", WIRE_LEN),
    _PROTO_BYTES_OR_STRING: ("bytes", WIRE_LEN),
}


def _build_spec(name: str, definition: Dict[str, Any]) -> MessageSpec:
    specs: List[FieldSpec] = []
    used_names: Dict[str, int] = {}
    for entry in definition["fields"]:
        number, fname, proto_type, confidence, note = entry
        kind, wire_type = _KIND_BY_PROTO[proto_type]
        if fname is None:
            resolved = f"field_{number}"
        else:
            resolved = fname
        if resolved in used_names and used_names[resolved] != number:
            resolved = f"{resolved}__f{number}"
        used_names[resolved] = number
        json_name = fname if confidence != "inferred" and confidence != "inferred_from_map_proto" else None
        inferred_name = fname if json_name is None else None
        specs.append(FieldSpec(
            number=number, name=resolved, kind=kind, wire_type=wire_type, proto_type=proto_type,
            confidence=confidence, json_name=json_name, inferred_name=inferred_name, note=note,
        ))
    specs.sort(key=lambda s: s.number)
    return MessageSpec(
        name=name, full_name=f"longlink.packet.{name}",
        class_name=definition["class_name"],
        serialize_fn=definition["serialize_fn"], parse_fn=definition["parse_fn"],
        fields=tuple(specs),
    )


MESSAGES: Dict[str, MessageSpec] = {name: _build_spec(name, d) for name, d in _MSG_DEFS.items()}
MESSAGE_NAMES: Tuple[str, ...] = tuple(sorted(MESSAGES))
MAP_ENTRY_NAMES: Tuple[str, ...] = tuple(n for n in MESSAGE_NAMES if "_DoNotUse" in n)
MESSAGE_CLASS_NAMES: Tuple[str, ...] = tuple(n for n in MESSAGE_NAMES if "_DoNotUse" not in n)


def _get_spec(msg_name: str) -> MessageSpec:
    try:
        return MESSAGES[msg_name]
    except KeyError:
        raise KeyError(
            f"unknown longlink.packet message {msg_name!r}; known: {', '.join(MESSAGE_NAMES)}") from None


# --------------------------------------------------------------------------------------
# encode / decode
# --------------------------------------------------------------------------------------
def _field_key(spec: FieldSpec) -> str:
    return spec.name


def encode_message(msg_name: str, fields: Dict[Union[str, int], Any]) -> bytes:
    """Encode a `longlink.packet.*` message from a Python dict.

    Keys may be field names (e.g. "cmd", "extInfo", "field_100") or field numbers.
    Value types by kind:
        string  : str (UTF-8)
        bytes   : bytes
        int     : int  (negative -> 10-byte two's-complement varint like WriteInt32)
        int64   : int  (0 .. 2^64-1)
        uint32  : int  (0 .. 2^32-1)
        message : bytes (already-serialized submessage — target type is NOT in the schema)
        map     : dict[str, str]  -> repeated MapEntry key=1 string, value=2 string
    Special key "unknown_fields": sequence of RawField, appended verbatim (after the known fields).
    """
    spec = _get_spec(msg_name)
    if not isinstance(fields, dict):
        raise TypeError(f"fields must be a dict, got {type(fields).__name__}")
    by_number = spec.by_number
    resolved: Dict[int, Any] = {}
    unknown: List[RawField] = []
    for key, value in fields.items():
        if key == "unknown_fields":
            if value:
                for item in value:
                    if not isinstance(item, RawField):
                        raise TypeError(
                            f"unknown_fields entries must be RawField, got {type(item).__name__}")
                    unknown.append(item)
            continue
        if isinstance(key, int) and not isinstance(key, bool):
            fspec = by_number.get(key)
        elif isinstance(key, str):
            fspec = spec.by_name.get(key)
            if fspec is None and key.startswith("field_"):
                try:
                    fspec = by_number.get(int(key.split("_", 1)[1]))
                except ValueError:
                    fspec = None
        else:
            raise TypeError(f"field key must be str or int, got {type(key).__name__}")
        if fspec is None:
            known = ", ".join(f"#{f.number}:{f.name}" for f in spec.fields)
            raise KeyError(f"{spec.full_name}: unknown field {key!r}; known fields: {known}")
        if value is None:
            continue
        resolved[fspec.number] = value

    out = bytearray()
    for fspec in spec.fields:
        if fspec.number not in resolved:
            continue
        value = resolved[fspec.number]
        if fspec.kind == "string":
            if not isinstance(value, str):
                raise TypeError(f"{spec.name}.{fspec.name}: expected str, got {type(value).__name__}")
            out += encode_field(fspec.number, WIRE_LEN, value.encode("utf-8"))
        elif fspec.kind == "bytes":
            if isinstance(value, bytearray):
                value = bytes(value)
            if not isinstance(value, (bytes, bytearray)):
                raise TypeError(
                    f"{spec.name}.{fspec.name}: expected bytes, got {type(value).__name__}")
            out += encode_field(fspec.number, WIRE_LEN, bytes(value))
        elif fspec.kind == "message":
            if isinstance(value, bytearray):
                value = bytes(value)
            if not isinstance(value, (bytes, bytearray)):
                raise TypeError(
                    f"{spec.name}.{fspec.name}: anonymous submessage field expects already-serialized "
                    f"bytes (its target message type is not statically recovered), got "
                    f"{type(value).__name__}")
            out += encode_field(fspec.number, WIRE_LEN, bytes(value))
        elif fspec.kind == "map":
            if not isinstance(value, dict):
                raise TypeError(
                    f"{spec.name}.{fspec.name}: map field expects dict[str,str], got "
                    f"{type(value).__name__}")
            for mk, mv in value.items():
                if not isinstance(mk, str) or not isinstance(mv, str):
                    raise TypeError(
                        f"{spec.name}.{fspec.name}: map keys/values must be str, got "
                        f"{type(mk).__name__}/{type(mv).__name__}")
                entry = encode_field(1, WIRE_LEN, mk.encode("utf-8")) + \
                    encode_field(2, WIRE_LEN, mv.encode("utf-8"))
                out += encode_field(fspec.number, WIRE_LEN, entry)
        elif fspec.kind == "int":
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"{spec.name}.{fspec.name}: expected int, got {type(value).__name__}")
            if not -(1 << 63) <= value <= MASK64:
                raise ValueError(f"{spec.name}.{fspec.name}: int out of 64-bit range: {value}")
            out += encode_field(fspec.number, WIRE_VARINT, value)
        elif fspec.kind == "int64":
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"{spec.name}.{fspec.name}: expected int, got {type(value).__name__}")
            if not 0 <= value <= MASK64:
                raise ValueError(f"{spec.name}.{fspec.name}: int64/uint64 out of range: {value}")
            out += encode_field(fspec.number, WIRE_VARINT, value)
        elif fspec.kind == "uint32":
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"{spec.name}.{fspec.name}: expected int, got {type(value).__name__}")
            if not 0 <= value <= MAX_U32:
                raise ValueError(f"{spec.name}.{fspec.name}: uint32/enum out of range: {value}")
            out += encode_field(fspec.number, WIRE_VARINT, value)
        else:  # pragma: no cover - guarded by _KIND_BY_PROTO
            raise AssertionError(f"unhandled kind {fspec.kind!r}")
    for item in unknown:
        out += item.pack()
    return bytes(out)


# --------------------------------------------------------------------------------------
# decoded-message container: plain dict + legacy `field_<N>` aliases
# --------------------------------------------------------------------------------------
class MessageDict(dict):
    """Decoded `longlink.packet.*` message.

    Behaves exactly like the plain dict it has always been (same keys(), len(), ==, json.dumps),
    and additionally answers the legacy `field_<N>` key for every field it carries, e.g.
    `Options.is_compress` (#2) stays readable as `dec["field_2"]` and `Options.is_encrypt` (#3)
    as `dec["field_3"]` without adding those aliases to the mapping itself.
    """

    def __init__(self, *args: Any, field_aliases: Optional[Dict[str, str]] = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._field_aliases = dict(field_aliases or {})

    def _resolved(self, key: Any) -> Any:
        if isinstance(key, str) and not dict.__contains__(self, key):
            target = self._field_aliases.get(key)
            if target is not None and dict.__contains__(self, target):
                return target
        return key

    def __missing__(self, key: Any) -> Any:
        target = self._resolved(key)
        if target != key:
            return dict.__getitem__(self, target)
        raise KeyError(key)

    def __contains__(self, key: Any) -> bool:
        return dict.__contains__(self, key) or self._resolved(key) != key

    def get(self, key: Any, default: Any = None) -> Any:
        if dict.__contains__(self, key):
            return dict.__getitem__(self, key)
        target = self._resolved(key)
        if target != key:
            return dict.__getitem__(self, target)
        return default


def decode_message(msg_name: str, data: bytes) -> Dict[str, Any]:
    """Decode `longlink.packet.*` bytes into a Python dict.

    Every known field is returned under its schema/derived name (`field_<N>` for the
    unnamed wire rows); repeated map entries accumulate into a dict[str,str]; scalar
    repeats keep the last value (proto3 semantics); fields arriving with a wire type that
    mismatches the schema row, and any field number absent from the schema, are collected
    in `unknown_fields` (list[RawField]) so no byte is lost.
    """
    spec = _get_spec(msg_name)
    by_number = spec.by_number
    raw_fields = decode_raw_fields(data)
    result: Dict[str, Any] = {}
    unknown: List[RawField] = []
    for rf in raw_fields:
        fspec = by_number.get(rf.number)
        if fspec is None or fspec.wire_type != rf.wire_type:
            unknown.append(rf)
            continue
        key = _field_key(fspec)
        if fspec.kind == "string":
            try:
                result[key] = bytes(rf.value).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(
                    f"{spec.full_name}.{fspec.name} (#{rf.number}): invalid UTF-8 string: {exc}") from exc
        elif fspec.kind in ("bytes", "message"):
            result[key] = bytes(rf.value)
        elif fspec.kind == "map":
            entry_fields = decode_raw_fields(bytes(rf.value))
            mk = mv = ""
            for ef in entry_fields:
                if ef.number == 1 and ef.wire_type == WIRE_LEN:
                    try:
                        mk = bytes(ef.value).decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise ValueError(
                            f"{spec.full_name}.{fspec.name} map key invalid UTF-8: {exc}") from exc
                elif ef.number == 2 and ef.wire_type == WIRE_LEN:
                    try:
                        mv = bytes(ef.value).decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise ValueError(
                            f"{spec.full_name}.{fspec.name} map value invalid UTF-8: {exc}") from exc
            result.setdefault(key, {})[mk] = mv
        elif fspec.kind == "int":
            v = int(rf.value) & MASK64
            result[key] = v - (1 << 64) if v >= (1 << 63) else v
        elif fspec.kind == "int64":
            result[key] = int(rf.value)
        elif fspec.kind == "uint32":
            v = int(rf.value)
            if v > MAX_U32:
                raise ValueError(
                    f"{spec.full_name}.{fspec.name} (#{rf.number}): uint32/enum out of range: {v}")
            result[key] = v
        else:  # pragma: no cover
            raise AssertionError(f"unhandled kind {fspec.kind!r}")
    result["unknown_fields"] = unknown
    aliases = {
        f"field_{f.number}": f.name
        for f in spec.fields if f.name != f"field_{f.number}"
    }
    return MessageDict(result, field_aliases=aliases)


def describe_message(msg_name: str) -> Dict[str, Any]:
    """JSON-friendly description of one message (used by --describe / --list-messages)."""
    spec = _get_spec(msg_name)
    return {
        "name": spec.name,
        "full_name": spec.full_name,
        "class_name": spec.class_name,
        "serialize_fn": spec.serialize_fn,
        "parse_fn": spec.parse_fn,
        "fields": [
            {
                "number": f.number, "name": f.name, "kind": f.kind, "wire_type": f.wire_type,
                "proto_type": f.proto_type, "confidence": f.confidence,
                "note": f.note,
            }
            for f in spec.fields
        ],
    }


# --------------------------------------------------------------------------------------
# schema JSON loading + cross-check
# --------------------------------------------------------------------------------------
def load_schema_json(path: Union[str, pathlib.Path, None] = None) -> Dict[str, Any]:
    """Load analysis/im_longlink_schema.json (raises FileNotFoundError if absent)."""
    p = pathlib.Path(path) if path is not None else SCHEMA_PATH
    with open(p, "r", encoding="utf-8") as fh:
        return json.load(fh)


def cross_check_schema(schema: Optional[Dict[str, Any]] = None) -> List[str]:
    """Compare the built-in table with the schema JSON.

    Returns a list of human-readable differences (empty == exact match).  Checks:
    message set (25), class_name / serialize_fn / parse_fn, per-message unique field
    numbers, wire types, and confirmed named fields.
    """
    diffs: List[str] = []
    if schema is None:
        schema = load_schema_json()
    pm = schema.get("protobuf_messages", {})
    if set(pm) != set(MESSAGES):
        only_json = sorted(set(pm) - set(MESSAGES))
        only_code = sorted(set(MESSAGES) - set(pm))
        if only_json:
            diffs.append(f"messages missing in code: {only_json}")
        if only_code:
            diffs.append(f"messages not in schema: {only_code}")
    for name in sorted(set(pm) & set(MESSAGES)):
        jm = pm[name]
        cm = MESSAGES[name]
        if jm.get("class_name") != cm.class_name:
            diffs.append(f"{name}: class_name json={jm.get('class_name')} code={cm.class_name}")
        if jm.get("serialize_fn") != cm.serialize_fn:
            diffs.append(f"{name}: serialize_fn json={jm.get('serialize_fn')} code={cm.serialize_fn}")
        if jm.get("parse_fn") != cm.parse_fn:
            diffs.append(f"{name}: parse_fn json={jm.get('parse_fn')} code={cm.parse_fn}")
        json_nums: Dict[int, int] = {}
        json_names: Dict[int, str] = {}
        for row in jm.get("fields", []):
            num = row["number"]
            json_nums.setdefault(num, row["wire_type"])
            if row.get("name"):
                json_names[num] = row["name"]
        code_nums = {f.number: f.wire_type for f in cm.fields}
        # the map-entry `value` (#2) field is an explicit inference in code, not a JSON row
        extra_allowed = {
            f.number for f in cm.fields
            if f.confidence == "inferred_from_map_proto"
        }
        for num, wt in json_nums.items():
            if num not in code_nums:
                diffs.append(f"{name}: field #{num} missing in code")
            elif code_nums[num] != wt:
                diffs.append(
                    f"{name}: field #{num} wire_type json={wt} code={code_nums[num]}")
        for num in code_nums:
            if num not in json_nums and num not in extra_allowed:
                diffs.append(f"{name}: field #{num} present in code but not in schema")
        for num, jname in json_names.items():
            cf = cm.by_number.get(num)
            if cf is not None and cf.name != jname:
                diffs.append(f"{name}: field #{num} name json={jname} code={cf.name}")
    return diffs


# --------------------------------------------------------------------------------------
# deterministic sample values (used by --selftest and scripts/verify_im_longlink.py)
# --------------------------------------------------------------------------------------
def sample_fields(msg_name: str) -> Dict[str, Any]:
    """Deterministic, schema-shaped sample dict for every field of `msg_name`."""
    spec = _get_spec(msg_name)
    out: Dict[str, Any] = {}
    for f in spec.fields:
        if f.kind == "string":
            out[f.name] = f"S:{spec.name}:{f.name}:#{f.number}:中文"
        elif f.kind == "bytes":
            out[f.name] = bytes([f.number & 0xFF, 0x00, 0x01, 0xFE, 0xFF])
        elif f.kind == "message":
            # a tiny generic submessage: #1 varint 42 (#08 2a) + #2 string "x" (#12 01 78)
            out[f.name] = encode_field(1, WIRE_VARINT, 42) + encode_field(2, WIRE_LEN, b"x")
        elif f.kind == "map":
            out[f.name] = {"k1": "v1", "k2": f"v2:{spec.name}:{f.number}", "键": "值"}
        elif f.kind == "int":
            out[f.name] = 1000 * f.number + 7
        elif f.kind == "int64":
            out[f.name] = (1 << 40) + 0x0102030405 + f.number
        elif f.kind == "uint32":
            out[f.name] = 0x80 + f.number
        else:  # pragma: no cover
            raise AssertionError(f"unhandled kind {f.kind}")
    return out


# --------------------------------------------------------------------------------------
# high-level helpers
# --------------------------------------------------------------------------------------
def build_options(*, mid: Optional[str] = None,
                  is_compress: Optional[Union[int, bool]] = None,
                  is_encrypt: Optional[Union[int, bool]] = None,
                  field_2: Optional[int] = None, field_3: Optional[int] = None,
                  client_public_key: Optional[str] = None,
                  server_public_key: Optional[str] = None) -> bytes:
    """`longlink.packet.Options` builder.

    Fields (live capture 2026-12-27): mid (#1) / is_compress (#2) / is_encrypt (#3) /
    clientPublicKey (#4) / serverPublicKey (#5).  The legacy keyword names `field_2` / `field_3`
    remain accepted and mean the same fields; passing both spellings with different values raises
    ValueError.  `is_compress` / `is_encrypt` accept 0/1 or bool.

    TX Options observed: `build_options(mid=..., is_compress=1, is_encrypt=1)` -> 38 bytes.
    RX Options observed: `build_options(mid=..., is_encrypt=1)` -> 36 bytes.

    `client_public_key` / `server_public_key` are the 66-char compressed-point hex strings
    produced by `encode_compressed_pubkey_hex` (strings "longlink.packet.Options.clientPublicKey"
    @0x26bd6 and ".serverPublicKey" @0x1b800).
    """
    def _flag(field: str, canonical: Optional[Union[int, bool]], legacy: Optional[int]) -> Optional[int]:
        a = None if canonical is None else int(canonical)
        b = None if legacy is None else int(legacy)
        if a is not None and b is not None and a != b:
            raise ValueError(
                f"Options.{field}: conflicting values canonical={a} vs legacy={b}")
        return a if a is not None else b

    compress = _flag("is_compress", is_compress, field_2)
    encrypt = _flag("is_encrypt", is_encrypt, field_3)
    fields: Dict[str, Any] = {}
    if mid is not None:
        fields["mid"] = mid
    if compress is not None:
        fields["is_compress"] = compress
    if encrypt is not None:
        fields["is_encrypt"] = encrypt
    if client_public_key is not None:
        fields["clientPublicKey"] = client_public_key
    if server_public_key is not None:
        fields["serverPublicKey"] = server_public_key
    return encode_message("Options", fields)


def build_login_envelope(
    *,
    app_id: str,
    service_tag: Optional[str] = None,
    socket_id: Optional[str] = None,
    ext_info: Optional[Dict[str, str]] = None,
    client_public_key: Optional[str] = None,
    server_public_key: Optional[str] = None,
    options_mid: Optional[str] = None,
    options_field: int = 2,
    options_is_compress: Optional[Union[int, bool]] = None,
    options_is_encrypt: Optional[Union[int, bool]] = None,
    extra_fields: Optional[Dict[Union[str, int], Any]] = None,
) -> bytes:
    """Build a `LoginPacket` carrying an `Options` submessage with the ECDH public keys.

    HONESTY NOTE: the schema proves LoginPacket has four anonymous `message` fields
    (#2, #3, #9, #11) but does NOT statically prove which one carries `Options`.
    `options_field` is therefore a caller-selected parameter (default 2); pass the
    field number observed on the wire.  Pass `options_field=0` to omit Options.
    """
    fields: Dict[Union[str, int], Any] = {"appId": app_id}
    if service_tag is not None:
        fields["serviceTag"] = service_tag
    if socket_id is not None:
        fields["socketId"] = socket_id
    if ext_info:
        fields["extInfo"] = dict(ext_info)
    if options_field and (client_public_key is not None or server_public_key is not None
                          or options_mid is not None or options_is_compress is not None
                          or options_is_encrypt is not None):
        fields[options_field] = build_options(
            mid=options_mid,
            is_compress=options_is_compress,
            is_encrypt=options_is_encrypt,
            client_public_key=client_public_key,
            server_public_key=server_public_key,
        )
    if extra_fields:
        for k, v in extra_fields.items():
            fields[k] = v
    return encode_message("LoginPacket", fields)


def build_first_packet_options(
    mid: str,
    client_pubkey_hex: str,
    server_pubkey_hex: str,
    is_compress: Union[int, bool] = False,
    is_encrypt: Union[int, bool] = True,
) -> bytes:
    """`longlink.packet.Options` for the first-packet ECDH handshake (Wave 8A-2R live shape).

    Observed on the Pixel 5 (`com.xingin.xhs:longlinkNew`) first-packet TX frames:
      * `#1 mid`, `#3 is_encrypt=1`, `#4 clientPublicKey` (66-hex, == getPubKeyECDH()),
        `#5 serverPublicKey` (66-hex, the server key pushed by the first-packet response)
        -> field numbers [1, 3, 4, 5] (172-byte ext);
      * the same plus `#2 is_compress=1` -> [1, 2, 3, 4, 5] (174-byte ext).
    Both public keys are validated as SEC1 compressed secp256r1 points and re-emitted as the
    canonical 66-char uppercase hex string.  Flags are emitted only when set.
    """
    if not isinstance(client_pubkey_hex, str) or not isinstance(server_pubkey_hex, str):
        raise TypeError("client_pubkey_hex / server_pubkey_hex must be str")
    cli_hex = encode_compressed_pubkey_hex(decode_compressed_pubkey_hex(client_pubkey_hex))
    srv_hex = encode_compressed_pubkey_hex(decode_compressed_pubkey_hex(server_pubkey_hex))
    fields: Dict[str, Any] = {"mid": mid}
    if int(bool(is_compress)):
        fields["is_compress"] = 1
    if int(bool(is_encrypt)):
        fields["is_encrypt"] = 1
    fields["clientPublicKey"] = cli_hex
    fields["serverPublicKey"] = srv_hex
    return encode_message("Options", fields)


def encrypt_session_payload(plaintext: bytes, shared_secret: bytes, compress: bool = True) -> bytes:
    """Wire-rule encryptor: `AES-256-CBC(ECDH_raw, DEFAULT_AES_IV)` over (GZIP of) `plaintext`.

    `shared_secret` is the raw 32-byte ECDH secret (zero KDF, == `tunnel+0xb8`); the IV is the
    fixed `.rodata` 0x2f0f0 constant (== `tunnel+0x110`).  With `compress=True` the plaintext is
    GZIP (RFC 1952) first, matching `Options.is_compress == 1`.
    """
    if isinstance(plaintext, bytearray):
        plaintext = bytes(plaintext)
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError(f"plaintext must be bytes, got {type(plaintext).__name__}")
    if isinstance(shared_secret, bytearray):
        shared_secret = bytes(shared_secret)
    if not isinstance(shared_secret, (bytes, bytearray)):
        raise TypeError(f"shared_secret must be bytes, got {type(shared_secret).__name__}")
    if len(shared_secret) != SESSION_KEY_LEN:
        raise ValueError(
            f"ECDH shared secret must be {SESSION_KEY_LEN} bytes, got {len(shared_secret)}")
    body = compress_gzip(bytes(plaintext)) if compress else bytes(plaintext)
    return aes_cbc_encrypt(body, bytes(shared_secret), DEFAULT_AES_IV)


def decrypt_session_payload(ciphertext: bytes, shared_secret: bytes,
                            compressed: bool = True) -> bytes:
    """Inverse of `encrypt_session_payload`: AES-256-CBC decrypt with `DEFAULT_AES_IV`, then
    GZIP inflate when `compressed=True` (the `Options.is_compress` flag)."""
    if isinstance(ciphertext, bytearray):
        ciphertext = bytes(ciphertext)
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError(f"ciphertext must be bytes, got {type(ciphertext).__name__}")
    if isinstance(shared_secret, bytearray):
        shared_secret = bytes(shared_secret)
    if not isinstance(shared_secret, (bytes, bytearray)):
        raise TypeError(f"shared_secret must be bytes, got {type(shared_secret).__name__}")
    if len(shared_secret) != SESSION_KEY_LEN:
        raise ValueError(
            f"ECDH shared secret must be {SESSION_KEY_LEN} bytes, got {len(shared_secret)}")
    plain = aes_cbc_decrypt(bytes(ciphertext), bytes(shared_secret), DEFAULT_AES_IV)
    return decompress_gzip(plain) if compressed else plain


def decode_frame_protobuf(frame_or_bytes: Union[LongLinkFrame, bytes, bytearray],
                          msg_name: str) -> Dict[str, Any]:
    """Decode the body of a longlink frame as `longlink.packet.<msg_name>`.

    Accepts either a LongLinkFrame or raw frame bytes (a single frame; trailing bytes
    are rejected).  The frame's ext bytes are ignored — the schema recovered the ext
    slice but not its content schema.
    """
    if isinstance(frame_or_bytes, LongLinkFrame):
        frame = frame_or_bytes
    else:
        frame, rest = unpack_frame(bytes(frame_or_bytes) if isinstance(frame_or_bytes, bytearray)
                                   else frame_or_bytes)
        if rest:
            raise ValueError(
                f"decode_frame_protobuf expects exactly one frame, {len(rest)} trailing bytes given")
    return decode_message(msg_name, frame.body)


# ======================================================================================
# 6. selftest
# ======================================================================================
def selftest(verbose: bool = True) -> int:
    """Offline smoke test of every layer.  Returns 0 on success, 1 on any failure."""
    checks: List[Tuple[str, bool, str]] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        checks.append((name, bool(cond), detail))
        if verbose:
            print(f"[{'ok' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not cond else ""))

    # 1. frame layer
    try:
        fbytes = pack_frame(b"body-bytes", ext=b"\x01\x02", b0=0xA5, b1=0x5A, u32_field=0xDEADBEEF)
        header = FrameHeader.unpack(fbytes)
        ok = (header.b0 == 0xA5 and header.b1 == 0x5A and header.ext_len == 2
              and header.body_len == 10 and header.u32_field == 0xDEADBEEF
              and header.pack() == fbytes[:10])
        frame, rest = unpack_frame(fbytes)
        ok = ok and frame.body == b"body-bytes" and frame.ext == b"\x01\x02" and rest == b""
        check("frame roundtrip (10B prefix + ext + body)", ok, fbytes[:10].hex())
    except Exception as exc:  # pragma: no cover
        check("frame roundtrip (10B prefix + ext + body)", False, f"{exc}")

    for ext_len, body_len, u32 in ((0, 0, 0), (1, 1, 1), (4095, 0, 0), (0, 65535, 0),
                                   (0, 1048575, 0xFFFFFFFF), (17, 70000, 0xDEADBEEF)):
        try:
            fb = pack_frame(b"\x11" * body_len, ext=b"\x22" * ext_len, b1=7, u32_field=u32)
            fr, rest2 = unpack_frame(fb)
            ok = (len(fb) == 10 + ext_len + body_len and fr.ext_len == ext_len
                  and fr.body_len == body_len and fr.u32_field == u32 and rest2 == b"")
            check(f"frame boundary ext={ext_len} body={body_len} u32={u32:#x}", ok)
        except Exception as exc:
            check(f"frame boundary ext={ext_len} body={body_len} u32={u32:#x}", False, f"{exc}")

    try:
        a = pack_frame(b"AA", u32_field=1)
        b = pack_frame(b"BBBB", ext=b"e", u32_field=2)
        got = [f.body for f in iter_frames(a + b)]
        check("frame stream split (sticky packets)", got == [b"AA", b"BBBB"], repr(got))
    except Exception as exc:
        check("frame stream split (sticky packets)", False, f"{exc}")

    rejected = False
    try:
        unpack_frame(b"\x00" * 9)
    except IncompleteFrameError:
        rejected = True
    check("frame truncated (<10B) rejected", rejected)
    rejected = False
    try:
        unpack_frame(pack_frame(b"12345")[:-1])
    except IncompleteFrameError:
        rejected = True
    check("frame truncated body rejected", rejected)
    rejected = False
    try:
        pack_frame(b"x", ext=b"y" * 4096)
    except ValueError:
        rejected = True
    check("frame overflow ext_len rejected", rejected)
    rejected = False
    try:
        pack_frame(b"x" * 1048576)
    except ValueError:
        rejected = True
    check("frame overflow body_len rejected", rejected)

    # 2. zlib
    try:
        payload = (b"longlink\x00\x01\x02" * 100)
        ok = decompress_payload(compress_payload(payload)) == payload
        check("zlib roundtrip", ok)
    except Exception as exc:
        check("zlib roundtrip", False, f"{exc}")

    # 3. ECDH
    try:
        alice = generate_ecdh_keypair()
        bob = generate_ecdh_keypair()
        a_pub = encode_compressed_pubkey_hex(alice)
        b_pub = encode_compressed_pubkey_hex(bob)
        s1 = derive_ecdh_shared_secret(alice, b_pub)
        s2 = derive_ecdh_shared_secret(bob, a_pub)
        ok = (len(a_pub) == 66 and a_pub == a_pub.upper() and a_pub[:2] in ("02", "03")
              and len(s1) == 32 and s1 == s2)
        check("ECDH secp256r1 compressed-hex + raw 32B secret", ok)
    except Exception as exc:
        check("ECDH secp256r1 compressed-hex + raw 32B secret", False, f"{exc}")

    # 4. AES/CBC/PKCS5Padding
    try:
        key = bytes(range(32))
        iv = bytes(range(16))
        ok = True
        for n in (0, 15, 16, 17, 1024):
            pt = bytes((i * 7) & 0xFF for i in range(n))
            ct = aes_cbc_encrypt(pt, key, iv)
            ok = ok and len(ct) == ((n // 16) + 1) * 16 and aes_cbc_decrypt(ct, key, iv) == pt
        check("AES/CBC/PKCS5Padding roundtrip (0/15/16/17/1024 B)", ok)
    except Exception as exc:
        check("AES/CBC/PKCS5Padding roundtrip (0/15/16/17/1024 B)", False, f"{exc}")

    # 5. all 25 protobuf messages
    msg_ok = 0
    msg_fail: List[str] = []
    for name in MESSAGE_NAMES:
        try:
            sample = sample_fields(name)
            encoded = encode_message(name, sample)
            decoded = decode_message(name, encoded)
            bad = [k for k, v in sample.items() if decoded.get(k) != v]
            if bad or decoded.get("unknown_fields"):
                msg_fail.append(f"{name}: mismatched {bad} unknown={decoded.get('unknown_fields')}")
            else:
                msg_ok += 1
        except Exception as exc:
            msg_fail.append(f"{name}: {exc}")
    check(f"protobuf encode->decode roundtrip for all {len(MESSAGE_NAMES)} messages",
          not msg_fail, "; ".join(msg_fail))
    check("22 message classes + 3 MapEntry classes", len(MESSAGE_CLASS_NAMES) == 22
          and len(MAP_ENTRY_NAMES) == 3, f"{len(MESSAGE_CLASS_NAMES)}/{len(MAP_ENTRY_NAMES)}")

    # 6. schema cross-check
    if SCHEMA_PATH.exists():
        try:
            diffs = cross_check_schema()
            check("built-in table matches analysis/im_longlink_schema.json", not diffs, "; ".join(diffs))
        except Exception as exc:
            check("built-in table matches analysis/im_longlink_schema.json", False, f"{exc}")
    else:
        check("analysis/im_longlink_schema.json present", False, str(SCHEMA_PATH))

    # 7. end-to-end pipeline
    try:
        cli = generate_ecdh_keypair()
        srv = generate_ecdh_keypair()
        cli_pub = encode_compressed_pubkey_hex(cli)
        srv_pub = encode_compressed_pubkey_hex(srv)
        secret = derive_ecdh_shared_secret(cli, srv_pub)
        key = secret[:32]          # AES-256 key material comes from the native/JNI side
        iv = secret[:16]
        login = build_login_envelope(app_id="xhs-app", service_tag="im", socket_id="sock-1",
                                     ext_info={"k": "v"}, client_public_key=cli_pub,
                                     server_public_key=srv_pub)
        frame_body = encode_message(
            "DataFrame",
            {"field_100": encode_message("LoginPacket", decode_message("LoginPacket", login)),
             "field_101": encode_field(1, WIRE_VARINT, 9)},
        )
        wire = pack_frame(aes_cbc_encrypt(compress_payload(frame_body), key, iv), u32_field=0x11223344)
        outer, rest3 = unpack_frame(wire)
        recovered = decompress_payload(aes_cbc_decrypt(outer.body, key, iv))
        dec = decode_message("DataFrame", recovered)
        login_dec = decode_message("LoginPacket", dec["field_100"])
        ok = (rest3 == b"" and recovered == frame_body
              and login_dec["appId"] == "xhs-app" and login_dec["serviceTag"] == "im"
              and login_dec["socketId"] == "sock-1" and login_dec["extInfo"] == {"k": "v"})
        check("end-to-end LoginPacket+Options -> DataFrame -> zlib -> AES -> 10B frame", ok)
    except Exception as exc:
        check("end-to-end LoginPacket+Options -> DataFrame -> zlib -> AES -> 10B frame", False, f"{exc}")

    # 8. live device capture vectors (Pixel 5, 2026-12-27, 4 TX + 4 RX frames)
    try:
        hb_tx = bytes.fromhex("610000000000ffffffff")
        hb_rx = bytes.fromhex("600000000000ffffffff")
        sig_tx = bytes.fromhex("6102026000f000000021")
        sig_rx = bytes.fromhex("60020240002000000021")
        htx, hrx = FrameHeader.unpack(hb_tx), FrameHeader.unpack(hb_rx)
        hst, hsr = FrameHeader.unpack(sig_tx), FrameHeader.unpack(sig_rx)
        ok = (htx.is_client_to_server and htx.is_heartbeat
              and htx.frame_type == FRAME_TYPE_HEARTBEAT
              and htx.u32_field == HEARTBEAT_TASK_ID and htx.task_id is None
              and htx.pack() == hb_tx
              and (not hrx.is_client_to_server) and hrx.is_heartbeat and hrx.pack() == hb_rx
              and hst.is_client_to_server and (not hst.is_heartbeat)
              and hst.frame_type == FRAME_TYPE_SIGNAL
              and (hst.ext_len, hst.body_len, hst.u32_field, hst.total_len) == (38, 240, 33, 288)
              and (not hsr.is_client_to_server) and hsr.frame_type == FRAME_TYPE_SIGNAL
              and (hsr.ext_len, hsr.body_len, hsr.u32_field, hsr.total_len) == (36, 32, 33, 78)
              and hsr.task_id == 33 and hst.pack() == sig_tx and hsr.pack() == sig_rx
              and pack_heartbeat(True) == hb_tx and pack_heartbeat(False) == hb_rx)
        check("live capture: 4 real headers (ping/pong/signal TX/RX) unpack+repack byte-exact", ok)
    except Exception as exc:
        check("live capture: 4 real headers (ping/pong/signal TX/RX) unpack+repack byte-exact",
              False, f"{exc}")

    try:
        mid = "d15c05f2be2cb066031f97b45aaf7c4d"
        tx_ext = bytes.fromhex(
            "0a20643135633035663262653263623036363033316639376234356161663763346410011801")
        rx_ext = bytes.fromhex(
            "0a2064313563303566326265326362303636303331663937623435616166376334641801")
        td = decode_message("Options", tx_ext)
        rd = decode_message("Options", rx_ext)
        ok = (td["mid"] == mid and td["is_compress"] == 1 and td["is_encrypt"] == 1
              and td["field_2"] == 1 and td["field_3"] == 1 and "field_2" in td
              and encode_message("Options", {"mid": mid, "is_compress": 1, "is_encrypt": 1}) == tx_ext
              and encode_message("Options", {"mid": mid, "field_2": 1, "field_3": 1}) == tx_ext
              and rd["mid"] == mid and rd["is_encrypt"] == 1 and "is_compress" not in rd
              and encode_message("Options", {"mid": mid, "is_encrypt": 1}) == rx_ext
              and build_options(mid=mid, is_compress=True, is_encrypt=True) == tx_ext
              and build_options(mid=mid, field_3=1) == rx_ext)
        check("live capture: TX/RX Options ext (mid/is_compress/is_encrypt + legacy field_2/field_3)",
              ok)
    except Exception as exc:
        check("live capture: TX/RX Options ext (mid/is_compress/is_encrypt + legacy field_2/field_3)",
              False, f"{exc}")

    try:
        payload = b"longlink-gzip" * 40
        blob = compress_gzip(payload)
        bad = False
        try:
            decompress_gzip(compress_payload(b"not gzip"))
        except ValueError:
            bad = True
        check("gzip: compress_gzip/decompress_gzip roundtrip + non-gzip rejected",
              blob[:3] == b"\x1f\x8b\x08" and decompress_gzip(blob) == payload and bad)
    except Exception as exc:
        check("gzip: compress_gzip/decompress_gzip roundtrip + non-gzip rejected", False, f"{exc}")

    try:
        key_text = ("02c2f11bb1461fc804134b70189ad0e81b335e48459ff5d823be962eb65841e400\n"
                    "1798195763189449\n"
                    "1209600000\n")
        info = parse_server_key_pub(key_text)
        ok = (info["pubkey_hex_upper"]
              == "02C2F11BB1461FC804134B70189AD0E81B335E48459FF5D823BE962EB65841E400"
              and info["pubkey_chars"] == 66 and info["pubkey_bytes"] == 33
              and info["valid_66_char_compressed"] is True and info["on_curve"] is True
              and info["expiry_raw"] == 1798195763189449
              and info["expiry_iso_utc"] == "2026-12-25T10:49:23Z"
              and info["cache_ttl_ms"] == 1209600000 and info["cache_ttl_days"] == 14.0)
        kp = generate_ecdh_keypair()
        secret = derive_ecdh_shared_secret(kp, info["pubkey_hex"])
        check("defaultserver_key.pub: 3-line parse + real server pubkey ECDH (32B)",
              ok and len(secret) == 32)
    except Exception as exc:
        check("defaultserver_key.pub: 3-line parse + real server pubkey ECDH (32B)", False, f"{exc}")

    # 9. Wave 8 (2026-12-28): static + live-proven key32 / iv16 closed loop
    try:
        ok = (DEFAULT_AES_IV_VA == 0x2F0F0
              and DEFAULT_AES_IV_HEX == "6b1e85a4123f9d7a4bf38c2a6894715f"
              and DEFAULT_AES_IV == bytes.fromhex(DEFAULT_AES_IV_HEX) and len(DEFAULT_AES_IV) == 16
              and hashlib.sha256(DEFAULT_AES_IV).hexdigest()[:8] == DEFAULT_AES_IV_SHA256_8
              and DEFAULT_AES_IV_SHA256_8 == "f4c549db")
        check(".rodata 0x2f0f0 iv16 == 6b1e85a4..715f (sha256_8 f4c549db)", ok)
    except Exception as exc:
        check(".rodata 0x2f0f0 iv16 == 6b1e85a4..715f (sha256_8 f4c549db)", False, f"{exc}")

    try:
        srv_pub = "02c2f11bb1461fc804134b70189ad0e81b335e48459ff5d823be962eb65841e400"
        secret = derive_ecdh_shared_secret(generate_ecdh_keypair(), srv_pub)
        k, v = derive_session_key_iv(secret, LIVE_KEYIV_SCHEME)
        lk, lv = derive_session_key_iv(secret)
        ok = (k == secret and len(k) == 32 and v == DEFAULT_AES_IV and len(v) == 16
              and (lk, lv) == (secret, secret[:16])
              and derive_session_key_iv(secret, "sha256")[1] != DEFAULT_AES_IV)
        check('derive_session_key_iv("xhs-live") == (ECDH raw 32B, .rodata iv16); default unchanged',
              ok)
    except Exception as exc:
        check('derive_session_key_iv("xhs-live") == (ECDH raw 32B, .rodata iv16); default unchanged',
              False, f"{exc}")

    try:
        cli_pub = "021D59B31850E6713BC296A7F86240D48C3E7F309EF3914ED915CD28A52D87A1DB"
        srv_pub = "039c8db0057465076880a14fdbb28dbb1c854b34849d1f0b46673cbf5cc9118be9"
        mid = "d15c38b8ab46f46c0000000000000001"
        ext_plain = build_first_packet_options(mid, cli_pub, srv_pub)
        ext_comp = build_first_packet_options(mid, cli_pub, srv_pub, is_compress=True)
        dp = decode_message("Options", ext_plain)
        dc = decode_message("Options", ext_comp)
        nums_plain = sorted(f.number for f in decode_raw_fields(ext_plain))
        nums_comp = sorted(f.number for f in decode_raw_fields(ext_comp))
        ok = (nums_plain == [1, 3, 4, 5] and nums_comp == [1, 2, 3, 4, 5]
              and dp["mid"] == mid and dp["clientPublicKey"] == cli_pub
              and dp["serverPublicKey"] == srv_pub.upper() and dp["is_encrypt"] == 1
              and "is_compress" not in dp and dc["is_compress"] == 1
              and len(dp["clientPublicKey"]) == 66 and len(dp["serverPublicKey"]) == 66
              and dp["unknown_fields"] == [] and dc["unknown_fields"] == [])
        check("first packet Options {#1,#3,#4,#5} / {#1,#2,#3,#4,#5} with 66HEX pubkeys roundtrip",
              ok)
    except Exception as exc:
        check("first packet Options {#1,#3,#4,#5} / {#1,#2,#3,#4,#5} with 66HEX pubkeys roundtrip",
              False, f"{exc}")

    try:
        srv_pub = "02c2f11bb1461fc804134b70189ad0e81b335e48459ff5d823be962eb65841e400"
        secret = derive_ecdh_shared_secret(generate_ecdh_keypair(), srv_pub)
        login_ack = encode_message("LoginAckPacket",
                                   {"field_1": 1798390766695, "socketId": "socket#synthetic#prod#rtp"})
        ack = encode_message("AckStreamData", {"message": "success", "field_3": login_ack})
        ct_gz = encrypt_session_payload(ack, secret, compress=True)
        ct_raw = encrypt_session_payload(ack, secret, compress=False)
        back = decrypt_session_payload(ct_gz, secret, compressed=True)
        back_raw = decrypt_session_payload(ct_raw, secret, compressed=False)
        ack_dec = decode_message("AckStreamData", back)
        la_dec = decode_message("LoginAckPacket", ack_dec["field_3"])
        inner = aes_cbc_decrypt(ct_gz, secret, DEFAULT_AES_IV)
        ok = (back == ack and back_raw == ack and len(ct_gz) % 16 == 0 and len(ct_raw) % 16 == 0
              and inner[:3] == b"\x1f\x8b\x08" and ct_gz != ct_raw
              and ack_dec["message"] == "success" and ack_dec["unknown_fields"] == []
              and la_dec["field_1"] == 1798390766695
              and la_dec["socketId"] == "socket#synthetic#prod#rtp"
              and la_dec["unknown_fields"] == [])
        check('encrypt/decrypt_session_payload + AckStreamData{"success"} -> LoginAckPacket roundtrip',
              ok)
    except Exception as exc:
        check('encrypt/decrypt_session_payload + AckStreamData{"success"} -> LoginAckPacket roundtrip',
              False, f"{exc}")

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    if verbose:
        print(f"IM LONGLINK SELFTEST: {'PASS' if passed == total else 'FAIL'} ({passed}/{total})")
    return 0 if passed == total else 1


# ======================================================================================
# 7. CLI
# ======================================================================================
def _emit(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=1))


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Pure-Python offline codec for the XHS IM longlink protocol.")
    parser.add_argument("--selftest", action="store_true", help="run the built-in offline self test")
    parser.add_argument("--list-messages", action="store_true", help="list all longlink.packet.* messages")
    parser.add_argument("--describe", metavar="MSG", help="describe one message (fields, kinds, confidence)")
    parser.add_argument("--decode-frame", metavar="HEX", help="unpack a hex frame and dump raw fields")
    parser.add_argument("--msg", metavar="MSG", help="with --decode-frame: decode the body as this message")
    parser.add_argument("--encode-json", nargs=2, metavar=("MSG", "JSON_FILE"),
                        help="encode JSON fields dict from a file into a hex message body")
    parser.add_argument("--check-schema", action="store_true",
                        help="compare the built-in table with analysis/im_longlink_schema.json")
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest(verbose=True)
    if args.list_messages:
        _emit({name: {"class_name": MESSAGES[name].class_name,
                      "fields": [f.number for f in MESSAGES[name].fields],
                      "serialize_fn": MESSAGES[name].serialize_fn,
                      "parse_fn": MESSAGES[name].parse_fn}
               for name in MESSAGE_NAMES})
        print(f"TOTAL MESSAGES: {len(MESSAGE_NAMES)} (message classes={len(MESSAGE_CLASS_NAMES)}, "
              f"map-entry classes={len(MAP_ENTRY_NAMES)})")
        return 0
    if args.describe:
        _emit(describe_message(args.describe))
        return 0
    if args.check_schema:
        diffs = cross_check_schema()
        _emit({"schema": str(SCHEMA_PATH), "diffs": diffs, "match": not diffs})
        return 0 if not diffs else 1
    if args.decode_frame:
        frame, rest = unpack_frame(bytes.fromhex(args.decode_frame.strip()))
        out: Dict[str, Any] = {"frame": frame.to_dict(), "leftover_len": len(rest)}
        out["raw_fields"] = [f.to_dict() for f in decode_raw_fields(frame.body)]
        if args.msg:
            out["message"] = args.msg
            out["decoded"] = {
                k: (v if not isinstance(v, bytes) else v.hex())
                for k, v in decode_message(args.msg, frame.body).items()
                if k != "unknown_fields"
            }
        _emit(out)
        return 0
    if args.encode_json:
        msg_name, json_path = args.encode_json
        with open(json_path, "r", encoding="utf-8") as fh:
            fields = json.load(fh)
        body = encode_message(msg_name, fields)
        print(body.hex().upper())
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
