#!/usr/bin/env python3
"""Pure-Python reconstruction of x-mini-sig for Xiaohongshu 9.57.0.

Recovered from native execution of libtiny's x-mini signer:

  H0 = SHA-256(body)
  M  = method + "\n" + path + "\n" + query + "\n" + hex(H0) + "\n" + x-mini-mua
  D  = SHA-256(M)                       (called P2 in the probes)
  sig = Affine16(D[0:16]) || D[16:32]

Affine16 is one fixed affine map over GF(2) from 128 input bits to 128
output bits.  It was recovered by snapshotting the emulated signer immediately
before its third stage, querying all 128 single-bit inputs plus zero, and
checking F(x) = c XOR sum(x_i * col_i) on every independent full-sign sample.
The map is independent of the per-process mua k/s values (verified by patching
them before signing), so only its constant table is needed here.

The matrix is stored as 128 GF(2) columns in 16-byte little-endian bit order.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys

AFFINE_C = bytes.fromhex("392d3328926fa41884fc93f7635a6ca4")
AFFINE_COLS = [
    bytes.fromhex("d406bdbff496f09c3be1770bd80c08f0"), bytes.fromhex("b30c6165f337fb2376d9ee16ab1810fb"), bytes.fromhex("7d18c2cafd6eed46eca9c72c4d3020ed"), bytes.fromhex("fa309f8fe1dcc18cc34995589a6040c1"),
    bytes.fromhex("ef602505d9a399039d9231b02fc08099"), bytes.fromhex("c5c04a0aa95d2906213f627b5e9b1b29"), bytes.fromhex("919b941449ba520c427ec4f6bc2d3652"), bytes.fromhex("00000000000000000000000000000000"),
    bytes.fromhex("0c40dd11f05fe391d91f34fcacefae6e"), bytes.fromhex("1880a122fbbedd39a93e68e343c547dc"), bytes.fromhex("301b5944ed67a172497cd0dd86918ea3"), bytes.fromhex("6036b288c1ce59e492f8bba11739075d"),
    bytes.fromhex("c06c7f0b9987b2d33feb6d592e720eba"), bytes.fromhex("9bd8fe1629157fbd7ecddab25ce41c6f"), bytes.fromhex("2dabe72c522afe61fc81af7fb8d338de"), bytes.fromhex("5a4dd558a454e7c2e31945fe6bbd70a7"),
    bytes.fromhex("ba514ba0897f6fa513950c8a7911926d"), bytes.fromhex("6fa2965b09fede512631180ff2223fda"), bytes.fromhex("de5f37b612e7a7a24c62301eff447eaf"), bytes.fromhex("a7be6e7724d5555f98c4603ce588fc45"),
    bytes.fromhex("5567dcee48b1aabe2b93c078d10be38a"), bytes.fromhex("aacea3c790794f67563d9bf0b916dd0f"), bytes.fromhex("4f875d953bf29eceac7a2dfb692ca11e"), bytes.fromhex("9e15ba3176ff278743f45aedd258593c"),
    bytes.fromhex("729e7b1c5c779f866965255dc0680d3a"), bytes.fromhex("e427f638b8ee2517d2ca4aba9bd01a74"), bytes.fromhex("d34ef7706bc74a2ebf8f946f2dbb34e8"), bytes.fromhex("bd9cf5e0d695945c650533de5a6d68cb"),
    bytes.fromhex("6123f1dbb73133b8ca0a66a7b4dad08d"), bytes.fromhex("c246f9ad7562666b8f14cc5573afbb01"), bytes.fromhex("9f8ce941eac4ccd6052883aae6456d02"), bytes.fromhex("2503c982cf9383b70a501d4fd78ada04"),
    bytes.fromhex("de7a5769601ae9abfc030fd54112ee7f"), bytes.fromhex("a7f4aed2c034c94de3061eb18224c7fe"), bytes.fromhex("55f347bf9b68899add0c3c791f4895e7"), bytes.fromhex("aafd8e652dd0092fa11878f23e9031d5"),
    bytes.fromhex("4fe107ca5abb125e5930f0ff7c3b62b1"), bytes.fromhex("9ed90e8fb46d24bcb260fbe5f876c479"), bytes.fromhex("27a91c0573da48637fc0edd1ebec93f2"), bytes.fromhex("4e49380ae6af90c6fe9bc1b9cdc33dff"),
    bytes.fromhex("00226fc15a569c8d26e4ca1c2a2a53ea"), bytes.fromhex("0044de99b4ac23014cd38f385454a6cf"), bytes.fromhex("0088a7297343460298bd0570a8a85785"), bytes.fromhex("000b5552e6868c042b610ae04b4bae11"),
    bytes.fromhex("0016aaa4d717030856c214db96964722"), bytes.fromhex("002c4f53b52e0610ac9f28ad37378e44"), bytes.fromhex("00589ea6715c0c20432550416e6e0788"), bytes.fromhex("00b02757e2b81840864aa082dcdc0e0b"),
    bytes.fromhex("00000d87c1e6450070e98634fa48ddab"), bytes.fromhex("00001a1599d78a00e0c91768ef90a14d"), bytes.fromhex("0000342a29b50f00db892ed0c53b599a"), bytes.fromhex("0000685452711e00ad095cbb9176b22f"),
    bytes.fromhex("0000d0a8a4e23c004112b86d39ec7f5e"), bytes.fromhex("0000bb4b53df780082246bda72c3febc"), bytes.fromhex("00006d96a6a5f0001f48d6afe49de763"), bytes.fromhex("0000da375751fb003e90b745d321d5c6"),
    bytes.fromhex("0000388808347c90787524aac9cf63c7"), bytes.fromhex("0000700b1068f83bf0ea484f8985c695"), bytes.fromhex("0000e01620d0eb76fbcf909e09119731"), bytes.fromhex("0000db2c40bbcdeced853b2712223562"),
    bytes.fromhex("0000ad58806d81c3c111764e24446ac4"), bytes.fromhex("000041b01bda199d9922ec9c4888d493"), bytes.fromhex("0000827b36af32212944c323900bb33d"), bytes.fromhex("00001ff66c45644252889d463b167d7a"),
    bytes.fromhex("670a02bac51928e3c2b88e55d9f90807"), bytes.fromhex("ce14046f913250dd9f6b07aaa9e9100e"), bytes.fromhex("872808de3964a0a125d60e4f49c9201c"), bytes.fromhex("155010a772c85b594ab71c9e92894038"),
    bytes.fromhex("2aa02055e48bb6b2947538273f098070"), bytes.fromhex("545b40aad30d777f33ea704e7e121be0"), bytes.fromhex("a8b6804fbd1aeefe66cfe09cfc2436db"), bytes.fromhex("4b771b9e6134c7e7cc85db23e3486cad"),
    bytes.fromhex("00c1e448087c33b997de2733cbe95542"), bytes.fromhex("0099d39010f8666935a74e668dc9aa84"), bytes.fromhex("0029bd3b20ebccd26a559ccc01894f13"), bytes.fromhex("0052617640cd83bfd4aa238302099e26"),
    bytes.fromhex("00a4c2ec80811d65b34f461d0412274c"), bytes.fromhex("00539fc31b193aca7d9e8c3a08244e98"), bytes.fromhex("00a6259d3632748ffa27037410489c2b"), bytes.fromhex("00574a216c64e805ef4e06e820902356"),
    bytes.fromhex("0000a30b0000fcb1324244ace0db7d98"), bytes.fromhex("00005d160000e37964848843dbadfa2b"), bytes.fromhex("0000ba2c0000ddf2c8130b86ad41ef56"), bytes.fromhex("00006f580000a1ff8b2616174182c5ac"),
    bytes.fromhex("0000deb0000059e50d4c2c2e821f9143"), bytes.fromhex("0000a77b0000b2d11a98585c1f3e3986"), bytes.fromhex("000055f600007fb9342bb0b83e7c7217"), bytes.fromhex("0000aaf70000fe6968567b6b7cf8e42e"),
    bytes.fromhex("000000b600000033d50ba1f255a0820e"), bytes.fromhex("0000007700000066b11659ffaa5b1f1c"), bytes.fromhex("000000ee000000cc792cb2e54fb63e38"), bytes.fromhex("000000c700000083f2587fd19e777c70"),
    bytes.fromhex("000000950000001dffb0feb927eef8e0"), bytes.fromhex("000000310000003ae57be7694ec7ebdb"), bytes.fromhex("0000006200000074d1f6d5d29c95cdad"), bytes.fromhex("000000c4000000e8b9f7b1bf23318141"),
    bytes.fromhex("bc4e4b4ff5f404db538d9401cc047e01"), bytes.fromhex("639c969ef1f308ada60133028308fc02"), bytes.fromhex("c6233727f9fd1041570266041d10e304"), bytes.fromhex("97466e4ee9e12082ae04cc083a20dd08"),
    bytes.fromhex("358cdc9cc9d9401f470883107440a110"), bytes.fromhex("6a03a32389a9803e8e101d20e8805920"), bytes.fromhex("d4065d4609491b7c07203a40cb1bb240"), bytes.fromhex("b30cba8c129236f80e4074808d367f80"),
    bytes.fromhex("0008952db28dfd818118a1cf750511fe"), bytes.fromhex("0010315a7f01e11919305985ea0a22e7"), bytes.fromhex("002062b4fe02d9323260b211cf1444d5"), bytes.fromhex("0040c473e704a96464c07f22852888b1"),
    bytes.fromhex("008093e6d50849c8c89bfe4411500b79"), bytes.fromhex("001b3dd7b110928b8b2de78822a016f2"), bytes.fromhex("00367ab579203f0d0d5ad50b445b2cff"), bytes.fromhex("006cf471f2407e1a1ab4b11688b658e5"),
    bytes.fromhex("0000d59800000b7aaeb026c9381571ed"), bytes.fromhex("0000b12b000016f4477b4c89702ae2c1"), bytes.fromhex("0000795600002cf38ef69809e054df99"), bytes.fromhex("0000f2ac000058fd07f72b12dba8a529"),
    bytes.fromhex("0000ff430000b0e10ef55624ad4b5152"), bytes.fromhex("0000e58600007bd91cf1ac484196a2a4"), bytes.fromhex("0000d1170000f6a938f9439082375f53"), bytes.fromhex("0000b92e0000f74970e9863b1f6ebea6"),
    bytes.fromhex("00000015000000ff000000538461c046"), bytes.fromhex("0000002a000000e5000000a613c29b8c"), bytes.fromhex("00000054000000d100000057269f2d03"), bytes.fromhex("000000a8000000b9000000ae4c255a06"),
    bytes.fromhex("0000004b0000006900000047984ab40c"), bytes.fromhex("00000096000000d20000008e2b947318"), bytes.fromhex("00000037000000bf000000075633e630"), bytes.fromhex("0000006e000000650000000eac66d760"),
]


def affine16(block: bytes) -> bytes:
    """Apply the fixed affine map to one 16-byte block."""
    if len(block) != 16:
        raise ValueError("affine16 needs exactly 16 bytes")
    v = int.from_bytes(block, "little")
    out = bytearray(AFFINE_C)
    while v:
        lsb = v & -v
        col = AFFINE_COLS[lsb.bit_length() - 1]
        for j in range(16):
            out[j] ^= col[j]
        v ^= lsb
    return bytes(out)


def signature_message(method: str, path: str, query: str, body: bytes,
                      mua_header: str) -> bytes:
    """Canonical message hashed by x-mini-sig's second SHA-256 pass."""
    h0 = hashlib.sha256(body).hexdigest()
    return ("%s\n%s\n%s\n%s\n%s" %
            (method, path, query or "", h0, mua_header)).encode("utf-8")


def x_mini_sig(method: str, path: str, query: str, body: bytes,
               mua_header: str) -> str:
    """Return the 64-char lowercase hex x-mini-sig header value."""
    m = signature_message(method, path, query, body, mua_header)
    digest = hashlib.sha256(m).digest()
    raw = affine16(digest[:16]) + digest[16:]
    return raw.hex()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--method", default="GET")
    ap.add_argument("--path", default="/api/sns/v1/system_service/config")
    ap.add_argument("--query", default="launchtimes=1")
    ap.add_argument("--body", default="")
    ap.add_argument("--mua-header", help="x-mini-mua value or path to file with it")
    ap.add_argument("--message-file", help="if set, compute SHA256 of this exact message")
    args = ap.parse_args(argv)
    if args.message_file:
        msg = open(args.message_file, "rb").read()
        d = hashlib.sha256(msg).digest()
    else:
        if not args.mua_header:
            ap.error("--mua-header or --message-file is required")
        mh = args.mua_header
        try:
            if "\n" not in mh and len(mh) < 512 and __import__("os").path.exists(mh):
                mh = open(mh, encoding="utf-8").read().strip()
        except OSError:
            pass
        msg = signature_message(args.method, args.path, args.query,
                                args.body.encode("utf-8"), mh)
        d = hashlib.sha256(msg).digest()
    raw = affine16(d[:16]) + d[16:]
    print(json.dumps({"x-mini-sig": raw.hex(), "message_len": len(msg),
                      "sha256_message": d.hex()}, ensure_ascii=False))


if __name__ == "__main__":
    main()
