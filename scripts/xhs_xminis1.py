#!/usr/bin/env python3
"""Pure-Python x-mini-s1 for mode=1 and mode=0 (whitebox block cipher).

Two body representations are implemented:

  mode 1 (fallback, unchanged, verified on 32 consecutive native captures):
      header = 01 || counter:u32 LE || 57 04 00 00
      H      = SHA-256(header)
      n      = (counter & 0xff) XOR 0xab                       (u32 LE)
      body   = 57 04 00 00 || H || n || 00 || H[0::2]          (57 bytes)
      raw    = 01 || counter:u32 LE || body                    (62 bytes)

  mode 0 (on-device 57-byte body, reconstructed from the Unicorn whitebox trace,
          see analysis/t3_xminis1_mode0_report.md):
      The 16-byte block transform is a keyed 10-round AES-like SPN with the
      standard AES S-box / ShiftRows / MixColumns, but with 11 baked-in
      round-key sets (K0..K10) that are applied *inside* the S-box lookup
      (t(x) = AES_S(x ^ k)).  The 48-byte message is processed with the
      CBC-like chaining:
          T1 = P1 ^ IV ;  B1 = E(T1)
          T2 = P2 ^ B1 ;  B2 = E(T2)
          T3 = P3 ^ B2 ;  B3 = E(T3)
      and  body = 01 || B1 || B2 || B3 || tail[8]
      raw  = 00 || counter:u32 LE || body

      Round 2 closed the fields that do not depend on the 32-byte digest:
        P[0:4]   = time_sec (u32 LE)
        P[4:8]   = mode0_w1(time_sec)    (Fisher-Yates digits, glibc rand)
        P[8:10]  = 00 00
        P[10:42] = 32-byte digest
        P[42:44] = mode0_p42(time_sec)  (Fisher-Yates digits, glibc rand)
        tail[0:4] = CRC32(P[0:44])                        big-endian
        tail[4:8] = CRC32(01||B1||B2||B3||tail[0:4])      big-endian

      Round 3 closed the last 32 bytes (P[10:42]):
        src32 = SHA256( method.upper() \n path \n query \n
                        SHA256(body).hex() \n + x-mini-mua + counter:u32le )
        digest32 = mix_src32(src32, p8, p4)     (4x8B nibble-mix network)
      where p8 = Fisher-Yates shuffle of INIT8 (8-element, 1-based) and
      p4 = Fisher-Yates shuffle of INIT4 (4-element, 1-based), both seeded by
      ts with the glibc `random()` stream (or the emulator's constant-12345
      rand stub for the frozen snapshot) -- the same permutations already
      encoded into P[4:8] (w1) and P[42:44] (p42).
      p8 permutes the 8 dwords of src32; each 8-byte block i is transformed
      by variant p4[i] in {1,2,3,4} (see mix_src32 below).

All constants below (IV, K0..K10, nibble map) were extracted from the snap3
whitebox tables; they are constant across request/time/counter for that
process.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import zlib


# ---------------------------------------------------------------------------
# mode 1 (unchanged)
# ---------------------------------------------------------------------------
def build_mode1(counter: int) -> bytes:
    if not 0 <= counter <= 0xFFFFFFFF:
        raise ValueError("counter must be u32")
    counter_le = counter.to_bytes(4, "little")
    h = hashlib.sha256(b"\x01" + counter_le + b"\x57\x04\x00\x00").digest()
    n = ((counter & 0xFF) ^ 0xAB).to_bytes(4, "little")
    body = b"\x57\x04\x00\x00" + h + n + b"\x00" + h[0::2]
    assert len(body) == 57
    return b"\x01" + counter_le + body


def header_mode1(counter: int) -> str:
    return base64.b64encode(build_mode1(counter)).decode("ascii")


# ---------------------------------------------------------------------------
# mode 0: whitebox keyed AES-like block cipher (recovered from snap3)
# ---------------------------------------------------------------------------
AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
INV_SBOX = bytes(
    AES_SBOX.index(i) for i in range(256))

# ShiftRows source index for a row-major 4x4 state (out[i] = in[SHIFT_SRC[i]])
SHIFT_SRC = (0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14)

# 11 round-key sets: 10 folded into the S-box input (t(x) = S(x ^ K_r[i])),
# the last one is the final XOR (t(x) = x ^ K10[i]).
ROUND_KEYS = [bytes.fromhex(x) for x in (
    "786873306f6832697534616e376f6732",  # K0  (ASCII "xhs0oh2iu4an7og2")
    "5a3241711e764471e0d4fb95096b0c3e",  # K1
    "43713041275115398f5bfa6ff3c8c4fa",  # K2
    "1e6f5f1e27766300174cf798864b8f75",  # K3
    "ed82ddc30e781b293c70b32b4539b6c3",  # K4
    "52d00dce760e1578cabaddf62717a162",  # K5
    "2bfbf638faf4e18c2d9711e7789c3d5f",  # K6
    "93689ea6fe0aeb0467f0ad4a819ba6f9",  # K7
    "fa920caa767c97888c7ca1eb61bf19e0",  # K8
    "69fbf75dee92059829554ea58b130aea",  # K9
)]
FINAL_XOR = bytes.fromhex("34cf3865648a181d73d6ffaa5f55bf34")  # K10
# 16-byte CBC whitening value (data buffer offset 0x960 in the VM buffer)
IV_MASK = bytes.fromhex("6e2052fb01f05fd238ad54534bd00831")

MODE0_TABLE_SALT = "snap3"  # process constants above were extracted from snap3

# ---------------------------------------------------------------------------
# mode 0: plaintext field generators (T3 Round 2 whitebox closures)
#
#   P[0:4]   = time_sec (u32 LE) -- time(2) at sign time
#   P[4:8]   = 4 bytes, each = 10*d1 + d2, from the 8-element permutation
#              produced by Fisher-Yates (i = 8..2, j = rand() % i) on
#              MODE0_INIT8, with rand() = glibc random() after srand(time_sec)
#   P[8:10]  = 00 00
#   P[10:42] = 32-byte digest (captured: its generator is not a pure formula)
#   P[42:44] = 2 bytes, each = 10*d1 + d2, from the 4-element permutation
#              produced by the same shuffle on MODE0_INIT4 (fresh srand)
#
#   tail[0:4] = CRC32(P[0:44])                             (big-endian bytes)
#   tail[4:8] = CRC32(01 || B1 || B2 || B3 || tail[0:4])   (big-endian bytes)
#   tail[4:8] verified 11/11 on real-device samples and snap3.
#
#   The device libc rand() is glibc random() TYPE_3; the offline Unicorn
#   snapshot's rand() stub always returns 12345, so the frozen replay matches
#   rand_kind="emulator".
# ---------------------------------------------------------------------------
MODE0_INIT8 = (2, 4, 1, 6, 7, 3, 8, 5)
MODE0_INIT4 = (2, 1, 3, 4)
MODE0_FROZEN_TIME = 1798161212
# Captured P[10:42] of the frozen snap3 replay (scenario "a", ctr 165).
MODE0_FROZEN_DIGEST32 = bytes.fromhex(
    "c0820a2ffd3035bf60665600746d2ea8"
    "599f481446b2fa0afede6a266d5cf649")


def glibc_rand_seq(seed: int, n: int):
    """First ``n`` outputs of glibc rand()/random() after srand(seed)."""
    r = [0] * (344 + n)
    r[0] = seed & 0xFFFFFFFF
    for i in range(1, 31):
        hi = r[i - 1] // 127773
        lo = r[i - 1] % 127773
        w = 16807 * lo - 2836 * hi
        if w < 0:
            w += 2147483647
        r[i] = w & 0xFFFFFFFF
    for i in range(31, 34):
        r[i] = r[i - 31]
    for i in range(34, 344):
        r[i] = (r[i - 31] + r[i - 3]) & 0xFFFFFFFF
    out = []
    for i in range(344, 344 + n):
        r[i] = (r[i - 31] + r[i - 3]) & 0xFFFFFFFF
        out.append(r[i] >> 1)
    return out


def _mode0_rand_seq(time_sec, n, rand_kind):
    if rand_kind == "glibc":
        return glibc_rand_seq(int(time_sec), n)
    if rand_kind == "emulator":
        return [12345] * n
    raise ValueError("rand_kind must be 'glibc' or 'emulator'")


def _mode0_shuffle(init, time_sec, rand_kind="glibc"):
    """Fisher-Yates (i = len..2, j = rand() % i), reseeded with srand(time)."""
    a = list(init)
    rv = _mode0_rand_seq(time_sec, len(a) - 1, rand_kind)
    for k, i in enumerate(range(len(a), 1, -1)):
        j = rv[k] % i
        a[i - 1], a[j] = a[j], a[i - 1]
    return a


def mode0_w1(time_sec, rand_kind="glibc") -> bytes:
    """P[4:8]: four 2-digit decimal numbers from the 1..8 permutation."""
    p = _mode0_shuffle(MODE0_INIT8, time_sec, rand_kind)
    return bytes(10 * p[2 * k] + p[2 * k + 1] for k in range(4))


def mode0_p42(time_sec, rand_kind="glibc") -> bytes:
    """P[42:44]: two 2-digit decimal numbers from the 1..4 permutation."""
    p = _mode0_shuffle(MODE0_INIT4, time_sec, rand_kind)
    return bytes((10 * p[0] + p[1], 10 * p[2] + p[3]))


def mode0_tail8(p44: bytes, ct48: bytes) -> bytes:
    """tail[0:4] = CRC32(P44) BE ; tail[4:8] = CRC32(01||ct||tail[0:4]) BE."""
    if len(p44) != 44:
        raise ValueError("p44 must be 44 bytes")
    if len(ct48) != 48:
        raise ValueError("ct48 must be 48 bytes")
    t0 = (zlib.crc32(bytes(p44)) & 0xFFFFFFFF).to_bytes(4, "big")
    t1 = (zlib.crc32(b"\x01" + bytes(ct48) + t0) & 0xFFFFFFFF).to_bytes(4, "big")
    return t0 + t1


# ---------------------------------------------------------------------------
# mode 0 Round 3: src32 -> digest32 (32B) 4-block nibble mix network
#
#   src32 (32 B)
#     -> dword permutation:  dw_out[i] = dw_src[p8[i]-1]     (p8: 8 x 1-based)
#     -> 4 x 8-byte block transforms, variant = p4[i] in 1..4
#   digest32 = result (32 B)
#
# The four variants were lifted from the snap3 VM trace (see
# analysis/t3_xminis1_mode0_report.md, Round 3):
#
#   1: nibble-substitute each of the 16 nibbles (MODE0_NIB_MAP), CRC32-chain
#      over the 16 mapped nibble bytes (init 0xffffffff, no final xor), K =
#      low byte; out[i] = in[i] ^ K.
#   2: s = swapnib(in); K = (~crc32(s)) & 0xff; out[i] = s[i] ^ K.
#   3: C = low8( ((b0<<4)|(b7>>4)) ^ ((b6<<4)|(b1>>4)) ); out[i] =
#      swapnib(b[i] ^ C) for i not in {3,5}, and b[i] ^ C for i in {3,5}.
#   4: K = b0 ^ swapnib(b0) ^ swapnib(b1); out[i] = b[i] ^ K.
# ---------------------------------------------------------------------------
MODE0_NIB_MAP = bytes([0x0B, 0x02, 0x0F, 0x06, 0x08, 0x09, 0x0E, 0x03,
                       0x01, 0x0D, 0x07, 0x05, 0x0C, 0x0A, 0x00, 0x04])


def _crc32_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        t.append(c)
    return tuple(t)


_CRC32_TABLE = _crc32_table()


def _crc32_raw(data) -> int:
    """CRC32 chain: init 0xffffffff, standard reflected table, no final xor."""
    crc = 0xFFFFFFFF
    for b in data:
        crc = (crc >> 8) ^ _CRC32_TABLE[(crc ^ b) & 0xFF]
    return crc & 0xFFFFFFFF


def _swapnib(x: int) -> int:
    return ((x << 4) | (x >> 4)) & 0xFF


def _mode0_mix_t1(b: bytes) -> bytes:
    nib = bytearray(16)
    for i, x in enumerate(b):
        nib[2 * i] = MODE0_NIB_MAP[x >> 4]
        nib[2 * i + 1] = MODE0_NIB_MAP[x & 0x0F]
    k = _crc32_raw(bytes(nib)) & 0xFF
    return bytes(x ^ k for x in b)


def _mode0_mix_t2(b: bytes) -> bytes:
    s = bytes(_swapnib(x) for x in b)
    k = (~zlib.crc32(s)) & 0xFF
    return bytes(x ^ k for x in s)


def _mode0_mix_t3(b: bytes) -> bytes:
    n = ((b[0] << 4) | (b[7] >> 4)) & 0xFFFF
    m = ((b[6] << 4) | (b[1] >> 4)) & 0xFFFF
    c = (n ^ m) & 0xFF
    return bytes((_swapnib(b[i] ^ c) if i not in (3, 5) else (b[i] ^ c))
                 for i in range(8))


def _mode0_mix_t4(b: bytes) -> bytes:
    k = (b[0] ^ _swapnib(b[0]) ^ _swapnib(b[1])) & 0xFF
    return bytes(x ^ k for x in b)


_MODE0_MIX_VARIANTS = {1: _mode0_mix_t1, 2: _mode0_mix_t2,
                       3: _mode0_mix_t3, 4: _mode0_mix_t4}


def mode0_perms(time_sec, rand_kind="glibc"):
    """(p8, p4): 1-based permutations from the glibc/emulator rand shuffle."""
    p8 = tuple(_mode0_shuffle(MODE0_INIT8, time_sec, rand_kind))
    p4 = tuple(_mode0_shuffle(MODE0_INIT4, time_sec, rand_kind))
    return p8, p4


def mix_src32(src32: bytes, p8, p4) -> bytes:
    """The 4x8B nibble mix network: src32 -> digest32 (= P[10:42])."""
    if len(src32) != 32:
        raise ValueError("src32 must be 32 bytes")
    if len(p8) != 8 or len(p4) != 4:
        raise ValueError("p8 must be 8 elems, p4 must be 4 elems (1-based)")
    dw = [int.from_bytes(src32[4 * i:4 * i + 4], "little") for i in range(8)]
    perm = b"".join(dw[p8[i] - 1].to_bytes(4, "little") for i in range(8))
    out = bytearray()
    for i in range(4):
        blk = perm[8 * i:8 * i + 8]
        out += _MODE0_MIX_VARIANTS[p4[i]](blk)
    return bytes(out)


def _inv_variant_candidates(v: int, out: bytes):
    """All 8-byte preimages of one block variant (may be >1: the mix is not
    injective for variants 1 and 4 -- variant 4 has 256 preimages for every
    image value)."""
    res = []
    if v == 4:
        for k in range(256):
            b = bytes(x ^ k for x in out)
            if (b[0] ^ _swapnib(b[0]) ^ _swapnib(b[1])) & 0xFF == k:
                res.append(b)
    elif v == 3:
        for c in range(256):
            b = bytearray(8)
            for i in range(8):
                b[i] = (out[i] ^ c) if i in (3, 5) else (_swapnib(out[i]) ^ c)
            bb = bytes(b)
            n = ((bb[0] << 4) | (bb[7] >> 4)) & 0xFFFF
            m = ((bb[6] << 4) | (bb[1] >> 4)) & 0xFFFF
            if (n ^ m) & 0xFF == c:
                res.append(bb)
    elif v == 2:
        for k in range(256):
            s = bytes(x ^ k for x in out)
            if (~zlib.crc32(s)) & 0xFF == k:
                res.append(bytes(_swapnib(x) for x in s))
    elif v == 1:
        for k in range(256):
            b = bytes(x ^ k for x in out)
            nib = bytearray(16)
            for i, x in enumerate(b):
                nib[2 * i] = MODE0_NIB_MAP[x >> 4]
                nib[2 * i + 1] = MODE0_NIB_MAP[x & 0x0F]
            if _crc32_raw(bytes(nib)) & 0xFF == k:
                res.append(b)
    return res


def unmix_digest32_candidates(digest32: bytes, p8, p4):
    """Per-block preimage candidates: list of 4 lists of 8-byte blocks.

    NOTE (Round 3 finding): the 4-block mix network is NOT injective.
    Variant 4 maps every 8-byte image to 256 preimages (`b -> b ^ K(b)` with
    `K = b0 ^ swapnib(b0) ^ swapnib(b1)` is invariant under `b ^= K'`), and
    variant 1 typically has 1..5.  So digest32 alone does not determine src32.
    """
    if len(digest32) != 32:
        raise ValueError("digest32 must be 32 bytes")
    return [_inv_variant_candidates(p4[i], digest32[8 * i:8 * i + 8])
            for i in range(4)]


def unmix_digest32(digest32: bytes, p8, p4) -> bytes:
    """Strict inverse of mix_src32 when every block preimage is unique.

    Raises ValueError if any block has != 1 preimage (see
    :func:`unmix_digest32_candidates`; the network is not injective).
    """
    cnd = unmix_digest32_candidates(digest32, p8, p4)
    for i, c in enumerate(cnd):
        if len(c) != 1:
            raise ValueError("block %d has %d preimages (mix not injective)"
                             % (i, len(c)))
    perm = b"".join(c[0] for c in cnd)
    dw = [int.from_bytes(perm[4 * i:4 * i + 4], "little") for i in range(8)]
    src = [0] * 8
    for i in range(8):
        src[p8[i] - 1] = dw[i]
    return b"".join(x.to_bytes(4, "little") for x in src)


def derive_src32(method, path, query, body, mua, counter) -> bytes:
    """src32 = SHA256(method \\n path \\n query \\n sha256(body).hex \\n mua||ctr)."""
    if not 0 <= int(counter) <= 0xFFFFFFFF:
        raise ValueError("counter must be u32")
    if isinstance(body, str):
        body = body.encode()
    msg = ((method or "").upper().encode() + b"\n"
           + (path or "").encode() + b"\n"
           + (query or "").encode() + b"\n"
           + hashlib.sha256(bytes(body or b"")).hexdigest().encode() + b"\n"
           + mua.encode()
           + int(counter).to_bytes(4, "little"))
    return hashlib.sha256(msg).digest()


def mode0_digest32(time_sec, method, path, query, body, mua, counter,
                   rand_kind="glibc") -> bytes:
    """Full pure-Python P[10:42]: derive_src32 -> mix_src32(p8, p4)."""
    src = derive_src32(method, path, query, body, mua, counter)
    p8, p4 = mode0_perms(time_sec, rand_kind)
    return mix_src32(src, p8, p4)


def mode0_plaintext48(time_sec, digest32: bytes, rand_kind="glibc") -> bytes:
    """Build the 48-byte mode-0 plaintext P1||P2||P3 from its fields."""
    if len(digest32) != 32:
        raise ValueError("digest32 must be 32 bytes")
    p44 = (int(time_sec).to_bytes(4, "little")
           + mode0_w1(time_sec, rand_kind)
           + b"\x00\x00" + bytes(digest32)
           + mode0_p42(time_sec, rand_kind))
    return p44 + b"\x04\x04\x04\x04"


def _gmul(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = ((a << 1) & 0xFF) ^ (0x1B if a & 0x80 else 0)
        b >>= 1
    return r


def _mixcolumns(st: bytes) -> bytes:
    out = bytearray(16)
    for c in range(4):
        a = [st[4 * r + c] for r in range(4)]
        out[0 + c] = _gmul(2, a[0]) ^ _gmul(3, a[1]) ^ a[2] ^ a[3]
        out[4 + c] = a[0] ^ _gmul(2, a[1]) ^ _gmul(3, a[2]) ^ a[3]
        out[8 + c] = a[0] ^ a[1] ^ _gmul(2, a[2]) ^ _gmul(3, a[3])
        out[12 + c] = _gmul(3, a[0]) ^ a[1] ^ a[2] ^ _gmul(2, a[3])
    return bytes(out)


def _inv_mixcolumns(st: bytes) -> bytes:
    out = bytearray(16)
    for c in range(4):
        a = [st[4 * r + c] for r in range(4)]
        out[0 + c] = _gmul(0x0E, a[0]) ^ _gmul(0x0B, a[1]) ^ _gmul(0x0D, a[2]) ^ _gmul(0x09, a[3])
        out[4 + c] = _gmul(0x09, a[0]) ^ _gmul(0x0E, a[1]) ^ _gmul(0x0B, a[2]) ^ _gmul(0x0D, a[3])
        out[8 + c] = _gmul(0x0D, a[0]) ^ _gmul(0x09, a[1]) ^ _gmul(0x0E, a[2]) ^ _gmul(0x0B, a[3])
        out[12 + c] = _gmul(0x0B, a[0]) ^ _gmul(0x0D, a[1]) ^ _gmul(0x09, a[2]) ^ _gmul(0x0E, a[3])
    return bytes(out)


def _transpose(st: bytes) -> bytes:
    """row-major <-> column-major"""
    return bytes(st[4 * c + r] for r in range(4) for c in range(4))


def _sbox_round(st: bytes, k: bytes) -> bytes:
    # out[i] = S( st[SHIFT_SRC[i]] ^ k[i] )
    return bytes(AES_SBOX[st[SHIFT_SRC[i]] ^ k[i]] for i in range(16))


def _inv_sbox_round(out: bytes, k: bytes) -> bytes:
    st = bytearray(16)
    for i in range(16):
        st[SHIFT_SRC[i]] = INV_SBOX[out[i]] ^ k[i]
    return bytes(st)


def encrypt_block_mode0(p16: bytes) -> bytes:
    """Encrypt one 16-byte block with the recovered whitebox cipher."""
    if len(p16) != 16:
        raise ValueError("block must be 16 bytes")
    st = _transpose(p16)                      # state[4r+c] = p[4c+r]
    st = _sbox_round(st, ROUND_KEYS[0])
    for r in range(1, 10):
        st = _mixcolumns(st)
        st = _sbox_round(st, ROUND_KEYS[r])
    st = bytes(st[i] ^ FINAL_XOR[i] for i in range(16))
    return _transpose(st)                     # B[4r+c] = st[4c+r]


def decrypt_block_mode0(b16: bytes) -> bytes:
    """Inverse of encrypt_block_mode0 (for verification / round-trip)."""
    if len(b16) != 16:
        raise ValueError("block must be 16 bytes")
    st = _transpose(b16)
    st = bytes(st[i] ^ FINAL_XOR[i] for i in range(16))
    st = _inv_sbox_round(st, ROUND_KEYS[9])
    for r in range(8, -1, -1):
        st = _inv_mixcolumns(st)
        st = _inv_sbox_round(st, ROUND_KEYS[r])
    return _transpose(st)


def mode0_cbc_encrypt(plaintext48: bytes, iv: bytes = IV_MASK) -> bytes:
    """CBC-like chaining used by mode=0: T_i = P_i xor prev ; C_i = E(T_i)."""
    if len(plaintext48) != 48:
        raise ValueError("plaintext must be 48 bytes")
    if len(iv) != 16:
        raise ValueError("iv must be 16 bytes")
    prev = iv
    out = []
    for i in range(3):
        p = plaintext48[16 * i:16 * i + 16]
        t = bytes(a ^ b for a, b in zip(p, prev))
        c = encrypt_block_mode0(t)
        out.append(c)
        prev = c
    return b"".join(out)


def build_mode0_from_plaintext(counter: int, plaintext48: bytes,
                               tail8: bytes = b"", iv: bytes = IV_MASK) -> bytes:
    """Build the mode=0 raw 62-byte value from the 48-byte plaintext.

    If ``tail8`` is empty it is derived with :func:`mode0_tail8`
    (CRC32 of P[0:44], then CRC32 of 01||ct||tail[0:4]).
    """
    if not 0 <= counter <= 0xFFFFFFFF:
        raise ValueError("counter must be u32")
    if len(plaintext48) != 48:
        raise ValueError("plaintext must be 48 bytes")
    ct = mode0_cbc_encrypt(plaintext48, iv)
    if not tail8:
        tail8 = mode0_tail8(plaintext48[:44], ct)
    body = b"\x01" + ct + (tail8 or b"")
    if len(body) != 57:
        raise ValueError("mode=0 body must be 57 bytes (need 8-byte tail)")
    return b"\x00" + counter.to_bytes(4, "little") + body


def build_mode0(counter: int, time_sec=None, digest32: bytes = None,
                plaintext48: bytes = None, tail8: bytes = b"",
                rand_kind: str = "emulator", iv: bytes = IV_MASK,
                method=None, path=None, query=None, body=b"", mua=None,
                ts=None) -> bytes:
    """Build the mode=0 raw 62-byte value.

    Full pure closure (Round 3): pass ``method``/``path``/``query``/``body``,
    ``mua`` (x-mini-mua), ``ts`` (or ``time_sec``) and ``counter`` and the
    32-byte P[10:42] digest is derived with no external input:
        src32    = derive_src32(method, path, query, body, mua, counter)
        digest32 = mix_src32(src32, p8(ts), p4(ts))
    ``rand_kind="glibc"`` matches real-device semantics; the frozen snap3
    replay uses ``rand_kind="emulator"`` (its rand stub returns 12345).

    Backward compatible:
      * no request/mua arguments -> the frozen snap3 profile (digest32 is
        MODE0_FROZEN_DIGEST32 unless given), so ``build_mode0(165) ==
        FROZEN_RAW`` with the default rand_kind="emulator";
      * an explicit ``digest32`` or ``plaintext48`` still short-circuits.
    """
    if not 0 <= counter <= 0xFFFFFFFF:
        raise ValueError("counter must be u32")
    if ts is not None and time_sec is None:
        time_sec = ts
    if plaintext48 is None:
        sec = MODE0_FROZEN_TIME if time_sec is None else int(time_sec)
        if digest32 is None:
            if mua is not None:
                digest32 = mode0_digest32(sec, method, path, query, body,
                                          mua, counter, rand_kind)
            else:
                digest32 = MODE0_FROZEN_DIGEST32
        plaintext48 = mode0_plaintext48(sec, digest32, rand_kind)
    return build_mode0_from_plaintext(counter, plaintext48, tail8, iv)


def header_mode0(counter: int, **kw) -> str:
    """Base64 x-mini-s1 value for a mode=0 raw (duck-typed single-arg call)."""
    return base64.b64encode(build_mode0(counter, **kw)).decode("ascii")


def mode0_plaintext_from_t1(t1a: bytes, t1b: bytes, t1c: bytes,
                            b1: bytes, b2: bytes, iv: bytes = IV_MASK) -> bytes:
    """Recover P1||P2||P3 from the observed cipher inputs T1a/T1b/T1c."""
    p1 = bytes(a ^ b for a, b in zip(t1a, iv))
    p2 = bytes(a ^ b for a, b in zip(t1b, b1))
    p3 = bytes(a ^ b for a, b in zip(t1c, b2))
    return p1 + p2 + p3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--counter", type=int, required=True)
    ap.add_argument("--mode", type=int, default=1)
    ap.add_argument("--plaintext-hex", default=None,
                    help="mode 0: 48-byte plaintext (P1||P2||P3) in hex")
    ap.add_argument("--tail-hex", default="",
                    help="mode 0: 8-byte tail in hex")
    args = ap.parse_args()
    if args.mode == 1:
        raw = build_mode1(args.counter)
    elif args.mode == 0:
        if args.plaintext_hex:
            raw = build_mode0_from_plaintext(
                args.counter, bytes.fromhex(args.plaintext_hex),
                bytes.fromhex(args.tail_hex) if args.tail_hex else b"")
        else:
            # frozen snap3 replay profile (digest32 is still a capture)
            raw = build_mode0(args.counter)
    else:
        raise SystemExit("mode must be 0 or 1")
    print("raw_hex", raw.hex())
    print("x-mini-s1", base64.b64encode(raw).decode("ascii"))


if __name__ == "__main__":
    main()
