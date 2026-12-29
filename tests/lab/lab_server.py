#!/usr/bin/env python3
"""Test servers for the namespace lab.

Modes:
  dns     - UDP/TCP 53 plain DNS and TLS 853 DoT, answering A with dns_answer
            (default 10.20.0.1).
  web     - HTTP 80 and HTTPS 8443. GET returns ip_answer when present, else
            the observed source address. POST /dns-query is DoH.
  portal  - HTTP 8080 captive-portal style 302 redirect.
"""
import http.server
import os
import socket
import ssl
import struct
import sys
import threading

WORK = sys.argv[2]


def dns_answer():
    try:
        with open(os.path.join(WORK, 'dns_answer')) as f:
            addr = f.read().strip()
        socket.inet_aton(addr)
        return addr
    except (OSError, ValueError):
        return '10.20.0.1'


def dns_reply(data):
    if len(data) < 12:
        return b''
    q = data[12:]
    i = 0
    while i < len(q) and q[i] != 0:
        i += 1 + q[i]
    if i + 5 > len(q):
        return b''
    qtype = struct.unpack('!H', q[i + 1:i + 3])[0]
    question = q[:i + 5]
    ans = b''
    if qtype == 1:
        ans = (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) +
               socket.inet_aton(dns_answer()))
    return (data[:2] + struct.pack('!HHHHH', 0x8180, 1, 1 if ans else 0, 0, 0) +
            question + ans)


def read_exact(conn, size):
    chunks = []
    while size:
        chunk = conn.recv(size)
        if not chunk:
            return None
        chunks.append(chunk)
        size -= len(chunk)
    return b''.join(chunks)


def serve_tcp(port, tls_ctx=None):
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('0.0.0.0', port))
    listener.listen()
    while True:
        conn, _ = listener.accept()
        try:
            conn.settimeout(5)
            if tls_ctx is not None:
                conn = tls_ctx.wrap_socket(conn, server_side=True)
            head = read_exact(conn, 2)
            if head is None:
                continue
            qlen = struct.unpack('!H', head)[0]
            if qlen < 12 or qlen > 512:
                print(f"lab_server: malformed {port} query length {qlen}",
                      file=sys.stderr)
                continue
            query = read_exact(conn, qlen)
            if query is None:
                continue
            out = dns_reply(query)
            if out:
                conn.sendall(struct.pack('!H', len(out)) + out)
        except (OSError, ssl.SSLError, struct.error) as err:
            print(f"lab_server: {port} TCP error: {err}", file=sys.stderr)
        finally:
            try:
                conn.close()
            except OSError:
                pass


def serve_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', 53))
    while True:
        data, addr = s.recvfrom(1500)
        try:
            if len(data) < 12:
                print("lab_server: malformed UDP DNS query", file=sys.stderr)
                continue
            out = dns_reply(data)
            if out:
                s.sendto(out, addr)
        except (OSError, struct.error, IndexError) as err:
            print(f"lab_server: UDP error: {err}", file=sys.stderr)


def run_dns():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(WORK, 'cert.pem'),
                        os.path.join(WORK, 'key.pem'))
    threading.Thread(target=serve_tcp, args=(53,), daemon=True).start()
    threading.Thread(target=serve_tcp, args=(853, ctx), daemon=True).start()
    serve_udp()


class LabHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class LabHTTPSServer(LabHTTPServer):
    """TLS handshake runs in the per-connection thread, not the accept loop.

    A client whose route changes mid-handshake must not stall every later
    connection while the single accept loop blocks on wrap_socket()."""

    def __init__(self, server_address, handler, ssl_ctx):
        self.ssl_ctx = ssl_ctx
        super().__init__(server_address, handler)

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(5)
            tls = self.ssl_ctx.wrap_socket(request, server_side=True)
        except Exception:
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().process_request_thread(tls, client_address)
        except Exception:
            try:
                tls.close()
            except OSError:
                pass


class WebHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != '/dns-query':
            self.send_response(404)
            self.end_headers()
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            length = 0
        data = self.rfile.read(length) if 0 < length < 65536 else b''
        if (self.headers.get('Content-Type') != 'application/dns-message' or
                len(data) < 12):
            self.send_response(400)
            self.end_headers()
            return
        answer = dns_reply(data)
        self.send_response(200)
        self.send_header('Content-Type', 'application/dns-message')
        self.send_header('Content-Length', str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def do_GET(self):
        try:
            with open(os.path.join(WORK, 'ip_answer'), 'rb') as f:
                body = f.read()
        except OSError:
            body = (self.client_address[0] + '\n').encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class PortalHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'captive portal\n'
        self.send_response(302)
        self.send_header('Location', 'http://portal.lab/login')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def run_web():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(WORK, 'cert.pem'),
                        os.path.join(WORK, 'key.pem'))
    plain = LabHTTPServer(('0.0.0.0', 80), WebHandler)
    threading.Thread(target=plain.serve_forever, daemon=True).start()
    srv = LabHTTPSServer(('0.0.0.0', 8443), WebHandler, ctx)
    srv.serve_forever()


def run_portal():
    LabHTTPServer(('0.0.0.0', 8080), PortalHandler).serve_forever()


if sys.argv[1] == 'dns':
    run_dns()
elif sys.argv[1] == 'web':
    run_web()
elif sys.argv[1] == 'portal':
    run_portal()
else:
    sys.exit('unknown mode: ' + sys.argv[1])
