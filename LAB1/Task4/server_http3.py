
import asyncio
import hashlib
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, QuicEvent

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "server.crt")
KEY = os.path.join(HERE, "server.key")

PORT = 4433
ALT_SVC = 'h3=":4433"'


def build_response(method: str, path: str, body: bytes, proto: str):
    if method == "GET" and path == "/":
        return 200, [], b""
    if method == "GET" and path == "/proto":
        return 200, [(b"content-type", b"text/plain")], proto.encode()
    if method == "POST" and path == "/hash":
        digest = hashlib.sha256(body).hexdigest()
        return 200, [(b"content-type", b"text/plain")], digest.encode()
    return 404, [], b""



class H3Protocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = None
        self._streams = {}

    def quic_event_received(self, event: QuicEvent):
        if isinstance(event, ProtocolNegotiated) and self._http is None:
            self._http = H3Connection(self._quic)
        if self._http is not None:
            for h3_event in self._http.handle_event(event):
                self._h3_event(h3_event)

    def _h3_event(self, event):
        if isinstance(event, HeadersReceived):
            headers = {k: v for k, v in event.headers}
            self._streams[event.stream_id] = {
                "method": headers.get(b":method", b"").decode(),
                "path": headers.get(b":path", b"").decode(),
                "body": b"",
            }
            if event.stream_ended:
                self._respond(event.stream_id)
        elif isinstance(event, DataReceived):
            st = self._streams.get(event.stream_id)
            if st is not None:
                st["body"] += event.data
                if event.stream_ended:
                    self._respond(event.stream_id)

    def _respond(self, stream_id: int):
        st = self._streams.pop(stream_id, None)
        if st is None:
            return
        status, extra, body = build_response(st["method"], st["path"], st["body"], "HTTP/3")
        self._http.send_headers(
            stream_id,
            [(b":status", str(status).encode())] + extra,
            end_stream=False,
        )
        self._http.send_data(stream_id, body, end_stream=True)
        self.transmit()


class TcpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _proto_name(self):
        return "HTTP/1.1"

    def _reply(self, status, body=b"", ctype=None, alt_svc=False):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        if alt_svc:
            self.send_header("Alt-Svc", ALT_SVC)
        if ctype:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._reply(200, b"", alt_svc=True)
        elif self.path == "/proto":
            self._reply(200, self._proto_name(), "text/plain")
        else:
            self._reply(404)

    def do_POST(self):
        if self.path == "/hash":
            n = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(n) if n else b""
            self._reply(200, hashlib.sha256(body).hexdigest(), "text/plain")
        else:
            self._reply(404)


def run_tcp():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), TcpHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


async def run_quic():
    config = QuicConfiguration(is_client=False, alpn_protocols=["h3"], max_datagram_frame_size=65536)
    config.load_cert_chain(CERT, KEY)
    await serve("0.0.0.0", PORT, configuration=config, create_protocol=H3Protocol)
    await asyncio.Event().wait()   


def main():
    for f in (CERT, KEY):
        if not os.path.exists(f):
            raise SystemExit("missing server.crt or server.key")
    threading.Thread(target=run_tcp, daemon=True).start()
    try:
        asyncio.run(run_quic())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
