#!/usr/bin/env python3
"""Host-side fixture for win_http: makes temporary CA/server certs, runs the
loopback HTTPS test server and executes the Wine cross test against it."""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


def run(cmd, **kwargs):
    return subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, **kwargs)


def wine_path(host_path):
    return "Z:" + os.path.abspath(host_path).replace("/", "\\")


def make_ca(openssl, workdir, name):
    key = os.path.join(workdir, name + ".key")
    cert = os.path.join(workdir, name + ".pem")
    run([
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key, "-out", cert, "-days", "2",
        "-subj", "/CN=SteadiPieTestCA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    ])
    os.chmod(cert, 0o600)
    return key, cert


def make_server_cert(openssl, workdir, ca_key, ca_cert):
    key = os.path.join(workdir, "srv.key")
    csr = os.path.join(workdir, "srv.csr")
    cert = os.path.join(workdir, "srv.pem")
    ext = os.path.join(workdir, "san.cnf")
    with open(ext, "w", encoding="utf-8") as f:
        f.write("subjectAltName=IP:127.0.0.1\n"
                "extendedKeyUsage=serverAuth\n")
    run([
        openssl, "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key, "-out", csr, "-subj", "/CN=127.0.0.1",
    ])
    run([
        openssl, "x509", "-req", "-in", csr, "-CA", ca_cert,
        "-CAkey", ca_key, "-CAcreateserial", "-out", cert, "-days", "2",
        "-extfile", ext,
    ])
    return key, cert


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--wine", required=True)
    parser.add_argument("--exe", required=True)
    parser.add_argument("--server", required=True)
    parser.add_argument("--openssl", required=True)
    args = parser.parse_args()

    workdir = tempfile.mkdtemp(prefix="steadipie-win-http-")
    server = None
    try:
        ca_key, ca_cert = make_ca(args.openssl, workdir, "ca")
        _, ca2_cert = make_ca(args.openssl, workdir, "ca2")
        srv_key, srv_cert = make_server_cert(
            args.openssl, workdir, ca_key, ca_cert)
        portfile = os.path.join(workdir, "port.txt")
        dotportfile = os.path.join(workdir, "dotport.txt")
        server = subprocess.Popen(
            [sys.executable, args.server, srv_cert, srv_key, portfile,
             dotportfile],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        port = None
        dot_port = None
        for _ in range(200):
            if os.path.exists(portfile):
                text = open(portfile, encoding="utf-8").read().strip()
                if text.isdigit():
                    port = int(text)
            if os.path.exists(dotportfile):
                text = open(dotportfile, encoding="utf-8").read().strip()
                if text.isdigit():
                    dot_port = int(text)
            if port and dot_port:
                break
            if server.poll() is not None:
                break
            time.sleep(0.05)
        if not port or not dot_port:
            print("win_http: test server did not start", file=sys.stderr)
            return 1
        trap = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        trap.bind(("127.0.0.1", 0))
        trap.listen(16)
        trap.settimeout(0.1)
        trap_port = trap.getsockname()[1]
        trap_accepted = []
        trap_stop = threading.Event()

        def trap_loop():
            while not trap_stop.is_set():
                try:
                    conn, _ = trap.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                trap_accepted.append(1)
                conn.close()

        trap_thread = threading.Thread(target=trap_loop, daemon=True)
        trap_thread.start()
        try:
            env = os.environ.copy()
            env["MW_TEST_CA_FILE"] = wine_path(ca_cert)
            env["MW_TEST_CA2_FILE"] = wine_path(ca2_cert)
            env["MW_TEST_HTTP_PORT"] = str(port)
            env["MW_TEST_DOT_PORT"] = str(dot_port)
            env["MW_TEST_TRAP_URL"] = f"https://127.0.0.1:{trap_port}"
            proc = subprocess.run([args.wine, args.exe], env=env)
        finally:
            trap_stop.set()
            trap_thread.join(timeout=2)
            trap.close()
        if trap_accepted:
            print("win_http: invalid CA override still contacted network",
                  file=sys.stderr)
            return 1
        return proc.returncode
    finally:
        if server is not None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
