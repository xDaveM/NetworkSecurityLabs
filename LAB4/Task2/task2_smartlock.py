import argparse
import socketserver

import lock_common as L


class App(socketserver.StreamRequestHandler):
    def handle(self):
        cfg = self.server.cfg
        line = self.rfile.readline().decode(errors="replace").strip()
        parts = line.split()
        if len(parts) < 3 or parts[0].upper() != "NOTIFY":
            return
        challenge = bytes.fromhex(parts[2])

        counter = self.server.next_counter()
        frame = L.build_frame(cfg["opcode"], counter, challenge, cfg["key"])
        out = f"WRITE 0x{cfg['command_handle']:04x} {frame.hex()}"
        self.wfile.write((out + "\n").encode())

        resp = self.rfile.readline().decode(errors="replace").strip()
        if resp and "netsec{" in resp:
            print(resp)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def next_counter(self):
        c = self._counter
        self._counter += 1
        return c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", required=True, help="11-byte key in hex (22 chars)")
    ap.add_argument("--command-handle", type=lambda x: int(x, 0), required=True)
    ap.add_argument("--opcode", type=lambda x: int(x, 0), required=True,
                    help="unlock opcode (see recover_key.py)")
    ap.add_argument("--start-counter", type=int, required=True,
                    help="greater than any counter already seen by the lock")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9101)
    a = ap.parse_args()

    key = bytes.fromhex(a.key)
    assert len(key) == 11, "key must be 11 bytes (22 hex chars)"

    srv = Server((a.host, a.port), App)
    srv.cfg = {"key": key, "command_handle": a.command_handle, "opcode": a.opcode}
    srv._counter = a.start_counter
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
