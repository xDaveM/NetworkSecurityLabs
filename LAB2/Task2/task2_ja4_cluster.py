import hashlib
import struct
import sys
from collections import OrderedDict

from scapy.all import IP, Raw, TCP, rdpcap

GREASE = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
          0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}
C2 = "syncbridge.example"


def parse_client_hello(data):
    i = 0
    while i + 5 <= len(data):
        ctype = data[i]
        rlen = struct.unpack(">H", data[i + 3:i + 5])[0]
        body = data[i + 5:i + 5 + rlen]
        i += 5 + rlen
        if ctype != 22 or len(body) < 4 or body[0] != 1:
            continue
        hs = body
        p = 4 + 2 + 32
        p += 1 + hs[p]
        cslen = struct.unpack(">H", hs[p:p + 2])[0]; p += 2
        ciphers = [struct.unpack(">H", hs[p + j:p + j + 2])[0] for j in range(0, cslen, 2)]
        p += cslen
        p += 1 + hs[p]
        if p + 2 > len(hs):
            return ciphers, [], None, None, []
        extlen = struct.unpack(">H", hs[p:p + 2])[0]; p += 2
        end = p + extlen
        exts, sni, alpn, sigalgs = [], None, None, []
        while p + 4 <= end:
            etype = struct.unpack(">H", hs[p:p + 2])[0]
            elen = struct.unpack(">H", hs[p + 2:p + 4])[0]
            ev = hs[p + 4:p + 4 + elen]
            p += 4 + elen
            exts.append(etype)
            if etype == 0:
                try:
                    nlen = struct.unpack(">H", ev[3:5])[0]
                    sni = ev[5:5 + nlen].decode()
                except Exception:
                    pass
            elif etype == 16:
                try:
                    alpn = ev[3:3 + ev[2]].decode()
                except Exception:
                    pass
            elif etype == 13:
                try:
                    ln = struct.unpack(">H", ev[0:2])[0]
                    sigalgs = ["%04x" % struct.unpack(">H", ev[2 + j:4 + j])[0]
                               for j in range(0, ln, 2)]
                except Exception:
                    pass
        return ciphers, exts, sni, alpn, sigalgs
    return None


def ja4(ciphers, exts, sni, alpn, sigalgs):
    ciphers_f = [c for c in ciphers if c not in GREASE]
    exts_f = [e for e in exts if e not in GREASE]
    ver = "13" if 43 in exts else "12"
    sni_flag = "d" if sni is not None else "i"
    a0, a1 = (alpn[0], alpn[-1]) if alpn else ("0", "0")
    a = f"t{ver}{sni_flag}{len(ciphers_f):02d}{len(exts_f):02d}{a0}{a1}"
    cs = sorted("%04x" % c for c in ciphers_f)
    b = hashlib.sha256(",".join(cs).encode()).hexdigest()[:12] if cs else "000000000000"
    ex = sorted("%04x" % e for e in exts_f if e not in (0, 16))
    cstr = ",".join(ex) + ("_" + ",".join(sigalgs) if sigalgs else "")
    c = hashlib.sha256(cstr.encode()).hexdigest()[:12]
    return f"{a}_{b}_{c}"


def main(path):
    pkts = rdpcap(path)
    streams, order = OrderedDict(), []
    for p in pkts:
        if IP in p and TCP in p and Raw in p:
            key = (p[IP].src, p[TCP].sport, p[IP].dst, p[TCP].dport)
            if key not in streams:
                streams[key] = b""; order.append(key)
            streams[key] += bytes(p[Raw].load)

    results = []
    for key in order:
        data = streams[key]
        if not data or data[0] != 22:
            continue
        ch = parse_client_hello(data)
        if ch:
            results.append((key, ch[2], ja4(*ch)))

    c2 = [r for r in results if r[1] and C2 in r[1]]
    if not c2:
        sys.exit(1)
    target = c2[0][2]

    mal = [r for r in results if r[2] == target]
    token = "".join(sni.split(".")[0] for _, sni, _ in mal)
    print(f"netsec{{{token}}}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(1)
    main(sys.argv[1])
