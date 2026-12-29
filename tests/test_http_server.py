#!/usr/bin/env python3
"""Loopback HTTPS responder used by test_http: GET returns a fixed body, POST
echoes the request body with 200. Writes its bound port to argv[3]. Optional
argv[4] also starts a local DNS-over-TLS responder whose port is written there."""
import http.server
import socket
import ssl
import sys
import threading
import time

CERT, KEY, PORTFILE = sys.argv[1], sys.argv[2], sys.argv[3]
DOT_PORTFILE = sys.argv[4] if len(sys.argv) > 4 else None


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/status500":
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/oversize":
            body = b"x" * 4096
        elif self.path == "/slow":
            time.sleep(11)
            body = b"too late"
        elif self.path.startswith("/geo"):
            body = (b'{"country":"DE","region":"Berlin","city":"Berlin",'
                    b'"loc":"52.5200,13.4050",'
                    b'"timezone":"Europe/Berlin"}')
        elif self.path.startswith("/rep"):
            body = b"clean\n"
        else:
            body = b"203.0.113.10\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        if self.path == "/status500":
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/slow":
            time.sleep(11)
            body = b"too late"
        if self.headers.get("Content-Type") != "application/dns-message":
            self.send_response(400)
            self.end_headers()
            return
        if self.path in ("/doh-query", "/doh-wrong-id", "/doh-no-qr",
                         "/doh-bad-opcode") and len(body) >= 12:
            answer = bytearray(body)
            answer[2] |= 0x80
            answer[6] = 0
            answer[7] = 1
            answer.extend(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c"
                          b"\x00\x04\x0a\x09\x00\x02")
            if self.path == "/doh-wrong-id":
                answer[0] ^= 0xff
            elif self.path == "/doh-no-qr":
                answer[2] &= 0x7f
            elif self.path == "/doh-bad-opcode":
                answer[2] |= 0x08
            body = bytes(answer)
        elif self.path == "/doh-short":
            body = b"\x12\x34"
        elif self.path == "/doh-empty":
            body = b""
        elif self.path == "/doh-oversize":
            body = b"x" * 65536
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Server(http.server.HTTPServer):
    def handle_error(self, request, client_address):
        pass


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)


def recv_exact(conn, n):
    data = bytearray()
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


def dot_client(conn):
    try:
        conn.settimeout(5)
        tls = ctx.wrap_socket(conn, server_side=True)
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        return
    try:
        with tls:
            hdr = recv_exact(tls, 2)
            if hdr is None:
                return
            qlen = int.from_bytes(hdr, "big")
            if qlen < 12:
                return
            query = recv_exact(tls, qlen)
            if query is None:
                return
            resp = bytearray(query)
            resp[2] |= 0x80
            resp[6] = 0
            resp[7] = 1
            resp.extend(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04"
                        b"\x0a\x09\x00\x02")
            if b"slows" in query:
                tls.sendall(bytes([len(resp) >> 8]))
                time.sleep(1.9)
                tls.sendall(bytes([len(resp) & 0xff]))
                time.sleep(1.9)
                tls.sendall(bytes(resp))
            else:
                tls.sendall(len(resp).to_bytes(2, "big") + bytes(resp))
    except Exception:
        pass


def dot_loop(sock):
    while True:
        try:
            conn, _ = sock.accept()
        except Exception:
            return
        try:
            dot_client(conn)
        except Exception:
            pass


if DOT_PORTFILE:
    dot_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dot_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    dot_srv.bind(("127.0.0.1", 0))
    dot_srv.listen(16)
    threading.Thread(target=dot_loop, args=(dot_srv,), daemon=True).start()
    with open(DOT_PORTFILE, "w") as f:
        f.write(str(dot_srv.getsockname()[1]) + "\n")

srv = Server(("127.0.0.1", 0), Handler)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
with open(PORTFILE, "w") as f:
    f.write(str(srv.server_address[1]) + "\n")
srv.serve_forever()
