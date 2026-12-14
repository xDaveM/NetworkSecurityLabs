
import json
import os
import ssl
import threading
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie

HOST = "0.0.0.0"
PORT_TLS = 8443
PORT_MTLS = 8444

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "server.crt")
KEY = os.path.join(HERE, "server.key")
CA = os.path.join(HERE, "ca.crt")

SESSIONS = {}          
SESS_LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    
    def _send(self, code, body=b"", ctype=None, extra_headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        if ctype:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for h, v in (extra_headers or []):
            self.send_header(h, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, code, obj, extra_headers=None):
        self._send(code, json.dumps(obj), "application/json", extra_headers)

    
    def do_GET(self):
        port = self.server.server_address[1]
        if port == PORT_MTLS:
            if self.path == "/whoami":
                cn = self._client_cn()
                self._send(200, cn, "text/plain")
            else:
                self._send(404)
            return

        
        if self.path == "/":
            self._send(200)
        elif self.path == "/me":
            user = self._session_user()
            if user is None:
                self._send(401)
            else:
                self._json(200, {"user": user})
        else:
            self._send(404)

    
    def do_POST(self):
        if self.server.server_address[1] != PORT_TLS or self.path != "/login":
            self._send(404)
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send(400)
            return
        if not isinstance(data, dict) or data.get("password") != "netsec" \
                or not isinstance(data.get("user"), str):
            self._send(401)          
            return
        token = secrets.token_hex(16)
        with SESS_LOCK:
            SESSIONS[token] = data["user"]
        cookie = f"session={token}; Secure; HttpOnly; Path=/"
        self._json(200, {"user": data["user"]}, extra_headers=[("Set-Cookie", cookie)])

    
    def _session_user(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return None
        if "session" not in jar:
            return None
        with SESS_LOCK:
            return SESSIONS.get(jar["session"].value)

    
    def _client_cn(self):
        cert = self.connection.getpeercert()
        if not cert:
            return ""
        for rdn in cert.get("subject", ()):
            for key, val in rdn:
                if key == "commonName":
                    return val
        return ""


def make_server(port, mtls):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT, keyfile=KEY)
    if mtls:
        ctx.verify_mode = ssl.CERT_REQUIRED      
        ctx.load_verify_locations(cafile=CA)     
    srv = ThreadingHTTPServer((HOST, port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


if __name__ == "__main__":
    for f in (CERT, KEY):
        if not os.path.exists(f):
            raise SystemExit("missing key file")
    if not os.path.exists(CA):
        raise SystemExit("missing ca.crt")

    s1 = make_server(PORT_TLS, mtls=False)
    s2 = make_server(PORT_MTLS, mtls=True)
    threading.Thread(target=s1.serve_forever, daemon=True).start()
    threading.Thread(target=s2.serve_forever, daemon=True).start()
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
