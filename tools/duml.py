"""DUML frame encoder for DJI RS 3 Mini, ported 1:1 from reticle/DUML.swift.

Pure logic, no camera involved. Verified against the Swift self-test vector
(a frame that moved a real RS 3). Run this file to check.
"""
import math


def _table(poly, width):
    t = []
    for i in range(256):
        reg = i
        for _ in range(8):
            reg = (reg >> 1) ^ poly if reg & 1 else reg >> 1
        t.append(reg & ((1 << width) - 1))
    return t


CRC8_T = _table(0x8C, 8)
CRC16_T = _table(0x8408, 16)


def crc8(data):
    c = 0x77
    for b in data:
        c = CRC8_T[c ^ b]
    return c


def crc16(data):
    c = 0x3692
    for b in data:
        c = (c >> 8) ^ CRC16_T[(c ^ b) & 0xFF]
    return c


def encode(cmd_set, cmd_id, payload=b"", seq=0, want_reply=True):
    total = 13 + len(payload)
    ver_len = (1 << 10) | total
    head = bytes([0x55, ver_len & 0xFF, ver_len >> 8])
    out = bytearray(head + bytes([crc8(head)]))
    out += bytes([0x02, 0x04, seq & 0xFF, seq >> 8, 0x03 if want_reply else 0x00, cmd_set, cmd_id])
    out += payload
    c = crc16(out)
    out += bytes([c & 0xFF, c >> 8])
    return bytes(out)


def _round_away(v):
    # Swift's .rounded() rounds halves away from zero; Python's round() does not.
    return math.copysign(math.floor(abs(v) + 0.5), v)


def _le16(v):
    i = int(max(-32768, min(32767, _round_away(v))))
    return (i & 0xFFFF).to_bytes(2, "little")


def speed_payload(yaw, roll, pitch, ctrl=0x80):
    """7-byte body for ControlGimbalSpeed (cmd set 0x04, id 0x0C). Raw units, about 0.1 deg/s."""
    return _le16(yaw) + _le16(roll) + _le16(pitch) + bytes([ctrl])


def self_test():
    f = encode(0x04, 0x0C, speed_payload(200, 0, 0), seq=0x400, want_reply=True)
    want = "5514046d0204000403040cc80000000000808794"
    return f.hex() == want


if __name__ == "__main__":
    print("DUML self-test:", "OK" if self_test() else "FAILED")
    print("crc8 check vector :", hex(crc8(b"123456789")))
    print("crc16 check vector:", hex(crc16(b"123456789")))
