import sys
from collections import defaultdict
from scapy.all import rdpcap, Dot11, Dot11CCMP

HDR = 48


def load(pcap):
    frames = []
    for i, pk in enumerate(rdpcap(pcap)):
        if not pk.haslayer(Dot11):
            continue
        d = pk[Dot11]
        if d.type != 2 or not (d.FCfield & 0x40) or not pk.haslayer(Dot11CCMP):
            continue
        ccmp = bytes(pk[Dot11CCMP]); hdr = ccmp[:8]; ct = ccmp[8:]
        pn = bytes([hdr[7], hdr[6], hdr[5], hdr[4], hdr[1], hdr[0]]).hex()
        frames.append((i, d.addr2, pn, ct))
    return frames


def show(b):
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def main(pcap, cribfile):
    known = open(cribfile, "rb").read()
    groups = defaultdict(list)
    for f in load(pcap):
        groups[(f[1], f[2])].append(f)

    for (ta, pn), v in groups.items():
        for a in range(len(v)):
            for b in range(a + 1, len(v)):
                c1, c2 = v[a][3][:-8], v[b][3][:-8]
                L = min(len(c1), len(c2))
                if L <= HDR + 16:
                    continue
                x = bytes(c1[k] ^ c2[k] for k in range(L))
                seg = L - HDR
                for s in range(0, len(known) - seg):
                    crib = known[s:s + seg]
                    rec = bytes(x[HDR + k] ^ crib[k] for k in range(seg))
                    if b"password" in rec or b"netsec" in rec:
                        print(show(rec))
                        return
    sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])
