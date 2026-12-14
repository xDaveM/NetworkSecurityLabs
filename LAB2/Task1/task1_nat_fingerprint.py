import re
import subprocess
import sys

FIELDS_SYN = [
    "tcp.stream", "ip.ttl", "tcp.window_size_value",
    "tcp.options.mss_val", "tcp.options.wscale.shift",
    "tcp.options.sack_perm", "tcp.options.timestamp.tsval",
    "tcp.option_kind",
]


def tshark(path, display_filter, fields):
    cmd = ["tshark", "-r", path, "-Y", display_filter, "-T", "fields",
           "-E", "separator=|", "-E", "occurrence=a"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(out.stderr)
    return [line for line in out.stdout.splitlines() if line.strip()]


def ttl_base(ttl):
    try:
        ttl = int(ttl)
    except ValueError:
        return ttl
    for base in (64, 128, 255):
        if ttl <= base:
            return base
    return ttl


def signature(cols):
    _, ttl, win, mss, wscale, sackp, tsval, optkinds = (cols + [""] * 8)[:8]
    return (
        ttl_base(ttl), win, mss, wscale,
        "sack" if sackp else "-",
        "ts" if tsval else "-",
        optkinds,
    )


def main(path):
    stream_sig = {}
    for line in tshark(path, "tcp.flags.syn==1 && tcp.flags.ack==0", FIELDS_SYN):
        cols = line.split("|")
        sid = cols[0]
        if sid and sid not in stream_sig:
            stream_sig[sid] = signature(cols)

    target_sig = None
    for line in tshark(path,
                       'http.request.method=="POST" && http.request.uri contains "/admin/login"',
                       ["tcp.stream"]):
        sid = line.split("|")[0]
        if sid in stream_sig:
            target_sig = stream_sig[sid]
            break
    if target_sig is None:
        sys.exit(1)

    same = [s for s, sig in stream_sig.items() if sig == target_sig]
    pieces = {}
    rx = re.compile(r"X-Trace:\s*(\d+)-([0-9a-fA-F]{6})")
    filt = "http.request && (" + " || ".join(f"tcp.stream=={s}" for s in same) + ")"
    for line in tshark(path, filt, ["tcp.stream", "http.request.line"]):
        for n, h in rx.findall(line):
            pieces[int(n)] = h.lower()

    token = "".join(pieces[n] for n in range(1, 9) if n in pieces)
    print(f"netsec{{{token}}}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(1)
    main(sys.argv[1])
