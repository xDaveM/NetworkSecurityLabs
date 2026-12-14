
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST, PORT = "0.0.0.0", 8090

STATE = {"last_token": ""}
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="text/plain"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "ok\n")
        elif self.path == "/claim":
            with LOCK:
                tok = STATE["last_token"]
            self._send(200, tok)
        else:
            self._send(404)

    def do_POST(self):
        if self.path == "/claim":
            n = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(n) if n else b""
            token = body.decode("utf-8", errors="replace").strip()
            with LOCK:
                STATE["last_token"] = token
            self._send(200, "ok\n")
        else:
            self._send(404)


if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
