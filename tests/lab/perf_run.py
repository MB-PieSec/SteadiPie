#!/usr/bin/env python3
"""C9 resource/performance run inside the namespace lab.

Run through the lab (so the host network, DNS and firewall are untouched):
  MW_ALLOW_INTEGRATION=1 MW_BIN_DIR=$PWD/build-pkg \
    tests/lab/lab.sh run -- python3 tests/lab/perf_run.py \
      --bin-dir "$PWD/build-pkg" --out "$PWD/test-results/c9-perf"

Measures daemon/UI startup, idle CPU/wake-ups/RSS, UI CPU on the animated
Dashboard and after switching away, IPC status RTT, DNS forwarder latency
added over the direct upstream, and large-history create/unlock/paging.
Writes perf.json and summary.txt. `--self-check` checks pure helper math.
"""
import argparse
import ctypes
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import time


def now_ms():
    return time.perf_counter() * 1000.0


def percentile(values, pct):
    if not values:
        return 0.0
    xs = sorted(values)
    k = (len(xs) - 1) * pct / 100.0
    lo = int(k)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def summarize(values):
    return {
        "n": len(values),
        "mean": statistics.fmean(values) if values else 0.0,
        "median": statistics.median(values) if values else 0.0,
        "p95": percentile(values, 95),
        "max": max(values) if values else 0.0,
    }


def proc_stats(pid):
    stat = pathlib.Path(f"/proc/{pid}/stat").read_text()
    rest = stat[stat.rfind(")") + 2:].split()
    ticks = int(rest[11]) + int(rest[12])
    info = {}
    for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        if key in ("VmRSS", "VmHWM"):
            info[key] = int(val.split()[0])
        elif key == "Threads":
            info[key] = int(val.strip())
        elif key in ("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"):
            info[key] = int(val.strip())
    return {
        "ticks": ticks,
        "rss_kb": info.get("VmRSS", 0),
        "hwm_kb": info.get("VmHWM", 0),
        "threads": info.get("Threads", 0),
        "fds": len(os.listdir(f"/proc/{pid}/fd")),
        "vol": info.get("voluntary_ctxt_switches", 0),
        "nonvol": info.get("nonvoluntary_ctxt_switches", 0),
    }


def sample_window(pids, seconds):
    before = {name: (pid, proc_stats(pid)) for name, pid in pids.items()}
    t0 = time.monotonic()
    time.sleep(seconds)
    elapsed = time.monotonic() - t0
    hz = os.sysconf("SC_CLK_TCK")
    out = {}
    for name, (pid, first) in before.items():
        last = proc_stats(pid)
        dt = max(0, last["ticks"] - first["ticks"])
        dvol = last["vol"] - first["vol"]
        dw = (last["vol"] + last["nonvol"]) - (first["vol"] + first["nonvol"])
        out[name] = {
            "elapsed_s": round(elapsed, 3),
            "cpu_pct": round(dt / hz / elapsed * 100.0, 3),
            "wakeups_s": round(dw / elapsed, 3),
            "voluntary_s": round(dvol / elapsed, 3),
            "rss_kb": last["rss_kb"],
            "hwm_kb": last["hwm_kb"],
            "threads": last["threads"],
            "fds": last["fds"],
        }
    return out


def ipc_call(sock_path, body, timeout=30.0):
    payload = body.encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sock_path)
        s.sendall(struct.pack("!HI", 1, len(payload)) + payload)
        header = b""
        while len(header) < 6:
            chunk = s.recv(6 - len(header))
            if not chunk:
                raise RuntimeError("IPC closed before header")
            header += chunk
        _ver, length = struct.unpack("!HI", header)
        data = b""
        while len(data) < length:
            chunk = s.recv(length - len(data))
            if not chunk:
                raise RuntimeError("IPC closed mid-body")
            data += chunk
    return json.loads(data.decode("utf-8", "replace"))


class Ipc:
    def __init__(self, sock_path):
        self.sock_path = sock_path
        self.next_id = 100

    def cmd(self, body, timeout=30.0):
        self.next_id += 1
        body["id"] = self.next_id
        reply = ipc_call(self.sock_path, json.dumps(body), timeout)
        if reply.get("ok") != 1:
            raise RuntimeError(f"IPC {body.get('cmd')} rejected: {reply}")
        return reply

    def ok(self, cmd, **fields):
        return self.cmd({"cmd": cmd, **fields})


def ipc_bench(ipc, count=200):
    times = []
    for i in range(count + 10):
        t0 = time.perf_counter_ns()
        reply = ipc.cmd({"cmd": "status"}, timeout=5.0)
        dt = (time.perf_counter_ns() - t0) / 1e6
        if "killswitch" not in reply:
            raise RuntimeError("status reply missing killswitch")
        if i >= 10:
            times.append(dt)
    return summarize(times)


def dns_query(sock, server, qname, qid):
    labels = qname.split(".")
    wire = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in labels:
        raw = label.encode("ascii")
        wire += bytes([len(raw)]) + raw
    wire += b"\x00" + struct.pack("!HH", 1, 1)
    t0 = time.perf_counter_ns()
    sock.sendto(wire, server)
    reply, _ = sock.recvfrom(1500)
    dt = (time.perf_counter_ns() - t0) / 1e6
    if len(reply) < 12 or struct.unpack("!H", reply[:2])[0] != qid:
        raise RuntimeError("bad DNS reply")
    if struct.unpack("!H", reply[6:8])[0] < 1:
        raise RuntimeError("DNS reply has no answer")
    return dt


def dns_bench(server, label, count=200):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        for i in range(50):
            dns_query(sock, server, f"warm{i}.{label}.test", 30000 + i)
        xs = []
        for i in range(count):
            xs.append(dns_query(sock, server, f"q{i}.{label}.test",
                                40000 + i))
        return summarize(xs)
    finally:
        sock.close()


def wait_until(fn, timeout_s, step_s=0.01):
    t0 = now_ms()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            value = fn()
            if value:
                return now_ms() - t0, value
        except Exception:
            pass
        time.sleep(step_s)
    raise TimeoutError("condition not met before timeout")


def wait_daemon(ipc, t0, timeout=20.0):
    wait_until(
        lambda: ipc.cmd({"cmd": "hello", "protocol": 1}, timeout=1.0),
        timeout)
    hello_ms = now_ms() - t0
    wait_until(
        lambda: ipc.cmd({"cmd": "status"}, timeout=1.0).get("killswitch")
        == "armed-ok", timeout)
    return {"spawn_to_hello_ms": round(hello_ms, 1),
            "spawn_to_armed_ms": round(now_ms() - t0, 1)}


def x11_window_id(product):
    # Mutter/XWayland reparents the client under a frame window with the same
    # title; input and screenshots must target the CUI client window itself.
    out = subprocess.check_output(
        ["xwininfo", "-root", "-tree"], text=True, timeout=5)
    matches = []
    for line in out.splitlines():
        if f'"{product}"' in line and '"CUI"' in line:
            match = re.match(r"\s*(0x[0-9a-fA-F]+)", line)
            if match:
                matches.append(int(match.group(1), 16))
    if len(matches) != 1:
        raise RuntimeError(
            f"expected one CUI window for {product}, found {len(matches)}")
    return matches[0]


def xwd_hash(win, path):
    subprocess.run(["xwd", "-silent", "-id", hex(win), "-out", str(path)],
                   check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=5)
    data = pathlib.Path(path).read_bytes()
    pathlib.Path(path).unlink()
    header = struct.unpack(">I", data[:4])[0]
    return hashlib.sha256(data[header:]).hexdigest()


def x11_switch_away(product, win=None):
    if win is None:
        win = x11_window_id(product)
    info = subprocess.check_output(
        ["xwininfo", "-id", hex(win)], text=True, timeout=5)
    width = int(re.search(r"Width:\s*(\d+)", info).group(1))
    height = int(re.search(r"Height:\s*(\d+)", info).group(1))
    if width < 900 or height < 600:
        raise RuntimeError(f"unexpected UI size {width}x{height}")
    scale_x = width / 1100.0
    scale_y = height / 720.0
    x11 = ctypes.CDLL("libX11.so.6")
    xtst = ctypes.CDLL("libXtst.so.6")
    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
    x11.XDefaultRootWindow.restype = ctypes.c_ulong
    x11.XTranslateCoordinates.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_ulong)]
    x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
    xtst.XTestFakeMotionEvent.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ctypes.c_ulong]
    xtst.XTestFakeButtonEvent.argtypes = [
        ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
    dpy = x11.XOpenDisplay(None)
    if not dpy:
        raise RuntimeError("cannot open X display for tab switch")
    try:
        root = x11.XDefaultRootWindow(dpy)
        dx = ctypes.c_int()
        dy = ctypes.c_int()
        child = ctypes.c_ulong()
        x11.XTranslateCoordinates(
            dpy, win, root, 0, 0, ctypes.byref(dx), ctypes.byref(dy),
            ctypes.byref(child))
        # Profiles nav row in the 1100x720 CUI layout (scaled with the window).
        sx = dx.value + int(70 * scale_x)
        sy = dy.value + int(176 * scale_y)
        xtst.XTestFakeMotionEvent(dpy, -1, sx, sy, 0)
        x11.XSync(dpy, 0)
        time.sleep(0.2)
        xtst.XTestFakeButtonEvent(dpy, 1, 1, 0)
        x11.XSync(dpy, 0)
        time.sleep(0.1)
        xtst.XTestFakeButtonEvent(dpy, 1, 0, 0)
        x11.XSync(dpy, 0)
    finally:
        x11.XCloseDisplay(dpy)
    time.sleep(0.3)


def write_text(path, text):
    pathlib.Path(path).write_text(text)


def self_check():
    vals = [1.0, 2.0, 3.0, 4.0]
    assert abs(percentile(vals, 50) - 2.5) < 1e-9
    assert abs(percentile(vals, 100) - 4.0) < 1e-9
    s = summarize(vals)
    assert s["n"] == 4 and abs(s["mean"] - 2.5) < 1e-9
    st = proc_stats(os.getpid())
    assert st["rss_kb"] > 0 and st["fds"] > 0 and st["threads"] > 0
    print("perf_run.py: self-check passed")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin-dir", default=os.environ.get("MW_BIN_DIR", ""))
    ap.add_argument("--out", default="")
    ap.add_argument("--self-check", action="store_true")
    args = ap.parse_args()
    if args.self_check:
        self_check()
        return 0
    state = os.environ.get("MW_LAB_STATE")
    root = os.environ.get("MW_LAB_ROOT")
    if not state or not root:
        print("must run inside tests/lab/lab.sh", file=sys.stderr)
        return 2
    for tool in ("xwininfo", "xwd"):
        if shutil.which(tool) is None:
            print(f"perf_run.py: missing {tool}", file=sys.stderr)
            return 2
    if not os.environ.get("DISPLAY"):
        print("perf_run.py: DISPLAY is not set", file=sys.stderr)
        return 2
    try:
        ctypes.CDLL("libX11.so.6")
        ctypes.CDLL("libXtst.so.6")
    except OSError as exc:
        print(f"perf_run.py: need libX11 and libXtst: {exc}", file=sys.stderr)
        return 2
    bin_dir = pathlib.Path(args.bin_dir or os.path.join(root, "build"))
    out = pathlib.Path(args.out or os.path.join(
        root, "test-results", "c9-perf-" + time.strftime("%Y%m%d-%H%M%S")))
    out.mkdir(parents=True, exist_ok=True)
    cmake = pathlib.Path(root, "CMakeLists.txt").read_text()
    slug = re.search(r'^set\(MW_PRODUCT_SLUG "([^"]+)"\)', cmake, re.M).group(1)
    product = re.search(r'^set\(MW_PRODUCT_NAME "([^"]+)"\)', cmake, re.M).group(1)
    daemon = bin_dir / f"{slug}-daemon"
    ui = bin_dir / slug
    ctl = bin_dir / f"{slug}ctl"
    for path in (daemon, ui, ctl):
        if not path.exists():
            print(f"missing {path}; build Release first", file=sys.stderr)
            return 2
    sock = f"/run/{slug}/daemon.sock"
    os.makedirs(f"/run/{slug}", mode=0o755, exist_ok=True)
    os.chmod(f"/run/{slug}", 0o755)
    for name in ("perf-profiles.conf", "perf-rules.conf", "perf-apps.conf",
                 "perf-settings.conf", "perf-history.bin", "perf-resolv.conf"):
        try:
            os.unlink(os.path.join(state, name))
        except FileNotFoundError:
            pass
    write_text(os.path.join(state, "perf-resolv.conf"),
               "nameserver 10.20.0.1\n")
    write_text(os.path.join(state, "perf-profiles.conf"), "home|||system||\n")
    write_text(os.path.join(state, "perf-rules.conf"), "")
    write_text(os.path.join(state, "perf-apps.conf"), "")
    write_text(os.path.join(state, "perf-tz"), "UTC")
    os.makedirs(os.path.join(state, "perf-cgroup"), exist_ok=True)
    env = dict(os.environ)
    env["MW_TZ_MOCK_FILE"] = os.path.join(state, "perf-tz")
    env["MW_TZ_MOCK_FAIL_FILE"] = os.path.join(state, "perf-tz-fail")
    ipc = Ipc(sock)
    result = {"timestamp": time.strftime("%Y-%m-%d %H:%M:%S %z"),
              "slug": slug, "bin_dir": str(bin_dir)}
    dargs = [
        str(daemon), "--log", str(out / "daemon-events.log"),
        "--endpoint", os.environ["MW_LAB_ENDPOINT"],
        "--fw-backend", "nft", "--kill-switch",
        "--expect-ip", "10.20.0.3", "--pin", "10.30.0.1:51820",
        "--auto-resume", "10", "--dns-takeover",
        "--resolvconf", os.path.join(state, "perf-resolv.conf"),
        "--dns-listen", "127.0.0.1:53", "--dns-upstream", "10.20.0.1:53",
        "--profiles", os.path.join(state, "perf-profiles.conf"),
        "--rules", os.path.join(state, "perf-rules.conf"),
        "--apps", os.path.join(state, "perf-apps.conf"),
        "--history", os.path.join(state, "perf-history.bin"),
        "--config", os.path.join(state, "perf-settings.conf"),
        "--cgroup-root", os.path.join(state, "perf-cgroup"),
        "--tz-backend", "mock",
    ]
    dproc = None
    uproc = None

    def start_daemon():
        nonlocal dproc
        t0 = now_ms()
        with open(out / "daemon.out", "ab") as log:
            dproc = subprocess.Popen(dargs, env=env, stdout=log,
                                     stderr=subprocess.STDOUT)
        return wait_daemon(ipc, t0, 20.0)

    def stop_proc(proc, name):
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if proc is not None:
            if proc.returncode not in (0, -signal.SIGTERM, None):
                raise RuntimeError(f"{name} exited {proc.returncode}")

    try:
        subprocess.run(["labctl", "tunnel", "up", "10.20.0.3"], timeout=10)
        subprocess.run(["labctl", "dns", "up"], timeout=10)
        time.sleep(1.0)
        direct_dns = dns_bench(("10.20.0.1", 53), "direct", 200)
        result["dns_direct_ms"] = direct_dns
        result["daemon_startup"] = start_daemon()
        time.sleep(2.0)
        result["daemon_idle_no_ui"] = sample_window({"daemon": dproc.pid}, 10.0)
        result["ipc_status_rtt_ms"] = ipc_bench(ipc, 200)
        forward_dns = dns_bench(("127.0.0.1", 53), "forward", 200)
        result["dns_forwarder_ms"] = forward_dns
        result["dns_added_ms"] = {
            stat: round(forward_dns[stat] - direct_dns[stat], 3)
            for stat in ("mean", "median", "p95")
        }

        env_ui = dict(env)
        env_ui["DISPLAY"] = os.environ["DISPLAY"]
        with open(out / "ui.out", "wb") as ui_log:
            t0 = now_ms()
            uproc = subprocess.Popen([str(ui)], env=env_ui,
                                     stdout=ui_log, stderr=subprocess.STDOUT)
        map_ms, _ = wait_until(
            lambda: subprocess.run(
                ["xwininfo", "-name", product], capture_output=True,
                text=True, timeout=2).returncode == 0 and
            "Map State: IsViewable" in subprocess.run(
                ["xwininfo", "-name", product], capture_output=True,
                text=True, timeout=2).stdout, 15.0, 0.02)
        result["ui_startup_window_ms"] = round(now_ms() - t0, 1)
        win = x11_window_id(product)
        time.sleep(3.0)
        probe = out / ".ui-probe.xwd"
        d1 = xwd_hash(win, probe)
        time.sleep(0.4)
        d2 = xwd_hash(win, probe)
        if d1 == d2:
            raise RuntimeError("Dashboard did not animate before switch")
        result["ui_dashboard_animating"] = True
        result["dashboard_animated"] = sample_window(
            {"daemon": dproc.pid, "ui": uproc.pid}, 10.0)
        x11_switch_away(product, win)
        time.sleep(2.0)
        h1 = xwd_hash(win, probe)
        time.sleep(0.4)
        h2 = xwd_hash(win, probe)
        if h1 != h2:
            raise RuntimeError(
                "UI did not switch to a stable non-animated page (Profiles)")
        result["ui_away_stable_screen"] = True
        result["dashboard_away"] = sample_window(
            {"daemon": dproc.pid, "ui": uproc.pid}, 10.0)
        stop_proc(uproc, "ui")
        uproc = None

        # Large history: create (Argon2id), fill 1024 unique sites through the
        # real IPC path, page all sites, restart and unlock.
        pass_hex = b"c9-perf-passphrase".hex()
        t0 = now_ms()
        ipc.cmd({"cmd": "create-history", "passphrase_hex": pass_hex},
                timeout=30.0)
        result["history_create_ms"] = round(now_ms() - t0, 1)
        t0 = now_ms()
        for i in range(1024):
            host = f"s{i:04d}.com"
            reply = ipc.cmd({"cmd": "site-visit", "host": host}, timeout=10.0)
            if reply.get("checked") != 1:
                raise RuntimeError(f"site-visit {host} not checked: {reply}")
        result["history_fill_1024_ms"] = round(now_ms() - t0, 1)
        st = ipc.cmd({"cmd": "history-status"})
        if st.get("count") != 1024 or st.get("locked") != 0:
            raise RuntimeError(f"unexpected history status: {st}")
        hpath = pathlib.Path(state, "perf-history.bin")
        result["history_file_bytes"] = hpath.stat().st_size
        result["history_daemon_rss_kb"] = proc_stats(dproc.pid)["rss_kb"]
        t0 = now_ms()
        offset = 0
        pages = 0
        records = 0
        while True:
            reply = ipc.cmd({"cmd": "history-sites", "offset": offset})
            pages += 1
            total = int(reply["total"])
            next_off = int(reply["next"])
            chunk = reply.get("chunk", "")
            records += chunk.count("\n")
            if next_off <= offset or next_off >= total:
                break
            offset = next_off
        result["history_sites_paging"] = {
            "ms": round(now_ms() - t0, 1),
            "pages": pages,
            "records": records,
        }
        if records != 1024:
            raise RuntimeError(f"paged {records} history records, expected 1024")
        stop_proc(dproc, "daemon")
        dproc = None
        time.sleep(0.5)
        result["daemon_restart"] = start_daemon()
        t0 = now_ms()
        ipc.cmd({"cmd": "unlock-history", "passphrase_hex": pass_hex},
                timeout=30.0)
        result["history_unlock_ms"] = round(now_ms() - t0, 1)
        st = ipc.cmd({"cmd": "history-status"})
        if st.get("count") != 1024 or st.get("locked") != 0:
            raise RuntimeError(f"unlock did not load 1024 sites: {st}")
        result["history_unlock_rss_kb"] = proc_stats(dproc.pid)["rss_kb"]
    finally:
        try:
            stop_proc(uproc, "ui")
        except Exception as exc:  # noqa: BLE001
            print(f"cleanup ui: {exc}", file=sys.stderr)
        if dproc is not None:
            try:
                dis = subprocess.run([str(ctl), "disarm"],
                                     capture_output=True, timeout=5)
                if dis.returncode != 0:
                    print(f"cleanup disarm exited {dis.returncode}",
                          file=sys.stderr)
            except Exception as exc:  # noqa: BLE001
                print(f"cleanup disarm: {exc}", file=sys.stderr)
        try:
            stop_proc(dproc, "daemon")
        except Exception as exc:  # noqa: BLE001
            print(f"cleanup daemon: {exc}", file=sys.stderr)
    write_text(out / "perf.json", json.dumps(result, indent=2) + "\n")
    lines = ["C9 performance measurements", f"output: {out}", ""]
    for key in ("daemon_startup", "ui_startup_window_ms",
                "daemon_idle_no_ui", "ui_dashboard_animating",
                "dashboard_animated", "ui_away_stable_screen",
                "dashboard_away",
                "ipc_status_rtt_ms", "dns_direct_ms",
                "dns_forwarder_ms", "dns_added_ms",
                "history_create_ms", "history_fill_1024_ms",
                "history_file_bytes", "history_daemon_rss_kb",
                "history_sites_paging", "daemon_restart",
                "history_unlock_ms", "history_unlock_rss_kb"):
        if key in result:
            lines.append(f"{key}: {json.dumps(result[key], sort_keys=True)}")
    write_text(out / "summary.txt", "\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
