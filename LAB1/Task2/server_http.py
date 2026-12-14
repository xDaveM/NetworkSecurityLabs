
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HOST, PORT = "0.0.0.0", 8080

NOTES = {}            
NEXT_ID = 1
LOCK = threading.Lock()


def is_json_ct(value: str) -> bool:
    if not value:
        return False
    return value.split(";", 1)[0].strip().lower() == "application/json"


class Handler(BaseHTTPRequestHandler):
    
    def send_json(self, code: int, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_empty(self, code: int):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    
    def log_message(self, *a):
        pass

    
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/echo":
            qs = parse_qs(parsed.query, keep_blank_values=True)
            msg = qs.get("msg", [""])[0]
            self.send_json(200, {"msg": msg})
            return

        if path == "/notes":
            self.send_empty(405)
            return

        if path.startswith("/notes/"):
            self.handle_note_get(path)
            return

        self.send_empty(404)

    def do_POST(self):
        path = urlparse(self.path).path

        if path == "/notes":
            self.handle_note_create()
            return

        if path.startswith("/notes/"):
            self.send_empty(405)
            return

        self.send_empty(404)

    
    def do_DELETE(self):
        path = urlparse(self.path).path

        if path == "/notes":
            self.send_empty(405)
            return

        if path.startswith("/notes/"):
            self.handle_note_delete(path)
            return

        self.send_empty(404)

    
    def do_PUT(self):
        self.method_not_allowed()

    def do_PATCH(self):
        self.method_not_allowed()

    def method_not_allowed(self):
        path = urlparse(self.path).path
        if path == "/notes" or path.startswith("/notes/"):
            self.send_empty(405)
        else:
            self.send_empty(404)

    
    def handle_note_create(self):
        if not is_json_ct(self.headers.get("Content-Type", "")):
            self.send_empty(415)
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self.send_empty(400)
            return
        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            self.send_empty(400)
            return
        global NEXT_ID
        with LOCK:
            nid = NEXT_ID
            NEXT_ID += 1
            NOTES[nid] = data["text"]
        self.send_json(201, {"id": nid})

    def parse_id(self, path: str):
        rest = path[len("/notes/"):]
        if "/" in rest or rest == "" or not rest.isdigit():
            return None
        return int(rest)

    def handle_note_get(self, path: str):
        nid = self.parse_id(path)
        if nid is None:
            self.send_empty(404)
            return
        with LOCK:
            text = NOTES.get(nid)
        if text is None:
            self.send_empty(404)
            return
        self.send_json(200, {"id": nid, "text": text})

    def handle_note_delete(self, path: str):
        nid = self.parse_id(path)
        if nid is None:
            self.send_empty(404)
            return
        with LOCK:
            existed = NOTES.pop(nid, None)
        if existed is None:
            self.send_empty(404)
            return
        self.send_empty(204)


if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
