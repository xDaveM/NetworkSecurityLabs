
import zlib

COUNTER_ENDIAN = "little"
CRC_ENDIAN = "little"
CHALLENGE_REVERSED = False


def _chal_in_frame(challenge4: bytes) -> bytes:
    return challenge4[::-1] if CHALLENGE_REVERSED else challenge4


def build_plain(opcode: int, counter: int, challenge4: bytes) -> bytes:
    body = (bytes([opcode])
            + counter.to_bytes(2, COUNTER_ENDIAN)
            + _chal_in_frame(challenge4))          
    crc = zlib.crc32(body) & 0xffffffff
    return body + crc.to_bytes(4, CRC_ENDIAN)       


def encrypt(plain11: bytes, key11: bytes) -> bytes:
    return bytes(p ^ k for p, k in zip(plain11, key11))


def build_frame(opcode, counter, challenge4, key11) -> bytes:
    return encrypt(build_plain(opcode, counter, challenge4), key11)


def decrypt(cipher11: bytes, key11: bytes) -> bytes:
    return bytes(c ^ k for c, k in zip(cipher11, key11))


def frame_is_valid(cipher11: bytes, key11: bytes, challenge4: bytes) -> bool:
    pt = decrypt(cipher11, key11)
    chal = pt[3:7][::-1] if CHALLENGE_REVERSED else pt[3:7]
    if chal != challenge4:
        return False
    crc_calc = zlib.crc32(pt[0:7]) & 0xffffffff
    crc_field = int.from_bytes(pt[7:11], CRC_ENDIAN)
    return crc_calc == crc_field


def parse_frame(cipher11: bytes, key11: bytes):
    pt = decrypt(cipher11, key11)
    opcode = pt[0]
    counter = int.from_bytes(pt[1:3], COUNTER_ENDIAN)
    chal = pt[3:7][::-1] if CHALLENGE_REVERSED else pt[3:7]
    return opcode, counter, chal
