import socketserver
import threading

HOST, PORT = "0.0.0.0", 9001

STORE = {}
STORE_LOCK = threading.Lock()

def handle_line(line):
    parts = line.split(" ", 1)
    cmd = parts[0]
    rest = parts[1] if len(parts) > 1 else None

    if cmd == "PING":
        return "PONG"

    if cmd == "ECHO":
        return rest if rest is not None else ""

    if cmd == "SET":
        if rest is None:
            return "ERR"
        kv = rest.split(" ", 1)
        if len(kv) < 2 or kv[0] == "":
            return "ERR"            
        key, value = kv[0], kv[1]
        with STORE_LOCK:
            STORE[key] = value
        return "OK"

    if cmd == "GET":
        if rest is None or rest == "":
            return "ERR"            
        key = rest.split(" ", 1)[0]
        with STORE_LOCK:
            return STORE.get(key, "NOT_FOUND")

    return "ERR"

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        buf = b""
        while True:
            data = self.request.recv(4096)
            if not data:
                break                
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                line = raw.rstrip(b"\r").decode("ascii", errors="replace")
                resp = handle_line(line)
                self.request.sendall(resp.encode("ascii") + b"\n")

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

if __name__ == "__main__":
    with Server((HOST, PORT), Handler) as srv:
        srv.serve_forever()
