import sys
import re
from collections import defaultdict

from scapy.all import rdpcap
try:
    from scapy.layers.bluetooth4LE import BTLE, BTLE_DATA, BTLE_ADV
except Exception:
    BTLE = BTLE_DATA = BTLE_ADV = None
try:
    from scapy.layers.bluetooth import ATT_Hdr, EIR_CompleteLocalName, EIR_ShortenedLocalName
except Exception:
    ATT_Hdr = EIR_CompleteLocalName = EIR_ShortenedLocalName = None

TARGET_NAME = "ENV-MeetingRoom"
LOG_UUID = "6e400001-b5a3-f393-e0a9-e50e24dc4179"
NOTIFY = 0x1b
SEQ_LEN = 2


def access_addr(pkt):
    try:
        if pkt.haslayer(BTLE):
            return int(pkt[BTLE].access_addr)
    except Exception:
        pass
    return None


def att_notification(pkt):
    if not (ATT_Hdr and pkt.haslayer(ATT_Hdr)):
        return None
    raw = bytes(pkt[ATT_Hdr])
    if len(raw) < 3 or raw[0] != NOTIFY:
        return None
    handle = raw[1] | (raw[2] << 8)
    value = raw[3:]
    return handle, value


def reconstruct(notifs):
    frags = {}
    for value in notifs:
        if len(value) <= SEQ_LEN:
            continue
        seq = int.from_bytes(value[:SEQ_LEN], "little")
        frags.setdefault(seq, value[SEQ_LEN:])
    data = b"".join(frags[s] for s in sorted(frags))
    return data, sorted(frags)


def main(path):
    pkts = rdpcap(path)

    groups = defaultdict(list)
    for p in pkts:
        n = att_notification(p)
        if not n:
            continue
        handle, value = n
        aa = access_addr(p)
        groups[(aa, handle)].append(value)

    flag_found = None
    for (aa, handle), values in groups.items():
        text, seqs = reconstruct(values)
        decoded = text.decode("utf-8", errors="replace")
        m = re.search(r"netsec\{[^}]*\}", decoded)
        if m and not flag_found:
            flag_found = m.group(0)

    if flag_found:
        print("FLAG:", flag_found)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(1)
    main(sys.argv[1])
