import argparse
import zlib


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cipher", required=True, help="encrypted 11-byte frame (hex)")
    ap.add_argument("--op", required=True, help="op byte, e.g. 0x01")
    ap.add_argument("--counter", type=int, required=True)
    ap.add_argument("--challenge", required=True, help="4-byte challenge (hex)")
    a = ap.parse_args()

    cipher = bytes.fromhex(a.cipher)
    op = int(a.op, 0)
    challenge = bytes.fromhex(a.challenge)
    body = bytes([op]) + a.counter.to_bytes(2, "little") + challenge
    crc = zlib.crc32(body) & 0xffffffff
    plain = body + crc.to_bytes(4, "little")
    assert len(cipher) == 11 and len(plain) == 11

    key = bytes(c ^ p for c, p in zip(cipher, plain))
    print(key.hex())


if __name__ == "__main__":
    main()
