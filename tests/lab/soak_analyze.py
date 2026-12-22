#!/usr/bin/env python3
"""C6 soak sampler and growth analyzer (stdlib only).

Usage:
  soak_analyze.py sample CSV ELAPSED_S PHASE PID...
      Append one row of RSS / fd / thread / CPU-tick metrics for each PID.
  soak_analyze.py analyze CSV OUTDIR
      Fit post-warmup linear trends, FAIL on steady growth, write summary.txt
      and growth.svg, and exit nonzero when growth is found.
  soak_analyze.py --self-check
      Assert flat series pass and RSS/fd/thread leaks fail.
"""
import csv
import os
import sys
import tempfile

FIELDS = [
    "elapsed_s", "phase",
    "daemon_rss_kb", "daemon_fds", "daemon_threads",
    "daemon_ticks", "daemon_cpu_pct",
    "ui_rss_kb", "ui_fds", "ui_threads", "ui_ticks", "ui_cpu_pct",
]
CLK_TCK = os.sysconf("SC_CLK_TCK")


def proc_stats(pid):
    with open(f"/proc/{pid}/status", encoding="ascii") as f:
        status = f.read().splitlines()
    rss = threads = None
    for line in status:
        if line.startswith("VmRSS:"):
            rss = int(line.split()[1])
        elif line.startswith("Threads:"):
            threads = int(line.split()[1])
    with open(f"/proc/{pid}/stat", encoding="ascii") as f:
        stat = f.read()
    # comm may contain spaces/parens; fields after the last ')' start at 3.
    rest = stat[stat.rfind(")") + 2:].split()
    ticks = int(rest[11]) + int(rest[12])  # utime + stime (fields 14,15)
    fds = len(os.listdir(f"/proc/{pid}/fd"))
    return rss, fds, threads, ticks


def read_last_row(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return rows[-1] if rows else None


def cpu_pct(prev, pfx, elapsed, ticks):
    if prev is None or ticks is None or prev.get(f"{pfx}_ticks") in (None, ""):
        return ""
    prev_elapsed = float(prev["elapsed_s"])
    prev_ticks = int(prev[f"{pfx}_ticks"])
    if elapsed <= prev_elapsed or ticks < prev_ticks:
        return ""
    return f"{(ticks - prev_ticks) / CLK_TCK / (elapsed - prev_elapsed) * 100.0:.3f}"


def cmd_sample(argv):
    if len(argv) != 5:
        print("usage: soak_analyze.py sample CSV ELAPSED PHASE DAEMON_PID UI_PID",
              file=sys.stderr)
        return 2
    path, elapsed, phase = argv[0], float(argv[1]), argv[2]
    dpid, upid = argv[3], argv[4]
    prev = read_last_row(path)
    drss, dfds, dthreads, dticks = proc_stats(dpid)
    urss, ufds, uthreads, uticks = proc_stats(upid)
    row = {
        "elapsed_s": f"{elapsed:.1f}", "phase": phase,
        "daemon_rss_kb": drss, "daemon_fds": dfds,
        "daemon_threads": dthreads, "daemon_ticks": dticks,
        "daemon_cpu_pct": cpu_pct(prev, "daemon", elapsed, dticks),
        "ui_rss_kb": urss, "ui_fds": ufds, "ui_threads": uthreads,
        "ui_ticks": uticks,
        "ui_cpu_pct": cpu_pct(prev, "ui", elapsed, uticks),
    }
    write_header = not os.path.exists(path) or os.path.getsize(path) == 0
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if write_header:
            w.writeheader()
        w.writerow(row)
    return 0


def load_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        for k in ("daemon_rss_kb", "daemon_fds", "daemon_threads",
                  "ui_rss_kb", "ui_fds", "ui_threads"):
            if r.get(k) in (None, ""):
                raise ValueError(f"missing {k} in sample at {r.get('elapsed_s')}")
    return rows


def linreg(points):
    """Return slope per minute, r^2, and projected rise over x span."""
    n = len(points)
    if n < 2:
        return 0.0, 1.0, 0.0
    mx = sum(x for x, _ in points) / n
    my = sum(y for _, y in points) / n
    sxx = sum((x - mx) ** 2 for x, _ in points)
    syy = sum((y - my) ** 2 for _, y in points)
    if sxx == 0:
        return 0.0, 1.0, 0.0
    sxy = sum((x - mx) * (y - my) for x, y in points)
    slope = sxy / sxx
    r2 = 1.0 if syy == 0 else (sxy * sxy) / (sxx * syy)
    span = points[-1][0] - points[0][0]
    return slope, r2, slope * span


def analyze_rows(rows):
    """Return (metrics dict, failures list). Times in elapsed seconds."""
    if len(rows) < 4:
        raise ValueError("need at least 4 samples")
    duration = float(rows[-1]["elapsed_s"])
    warmup = min(300.0, max(0.0, duration / 5.0))
    post = [r for r in rows if float(r["elapsed_s"]) >= warmup]
    if len(post) < 3:
        raise ValueError("need at least 3 post-warmup samples")
    series = {
        "daemon_rss_kb": ("RSS (daemon, KB)", 1.0, 128.0, 0.50),
        "ui_rss_kb": ("RSS (UI, KB)", 1.0, 128.0, 0.50),
        "daemon_fds": ("FDs (daemon)", 1.0, 1.5, 0.50),
        "ui_fds": ("FDs (UI)", 1.0, 1.5, 0.50),
        "daemon_threads": ("Threads (daemon)", 1.0, 1.0, 0.50),
        "ui_threads": ("Threads (UI)", 1.0, 1.0, 0.50),
    }
    metrics = {}
    failures = []
    for key, (label, scale, rise_threshold, r2_threshold) in series.items():
        pts = [(float(r["elapsed_s"]) / 60.0, float(r[key]) * scale)
               for r in post]
        slope, r2, projected = linreg(pts)
        # A step at one instant has a flat half; a leak trends upward in both
        # halves. Require positive slopes in each half so a one-time jump is
        # not misreported as steady growth.
        mid = len(pts) // 2
        first_slope = linreg(pts[:mid])[0]
        second_slope = linreg(pts[mid:])[0]
        steady = (slope > 0 and r2 >= r2_threshold and
                  projected >= rise_threshold and
                  first_slope > 0 and second_slope > 0)
        metrics[key] = {
            "label": label,
            "first": pts[0][1], "last": pts[-1][1],
            "min": min(y for _, y in pts), "max": max(y for _, y in pts),
            "slope_per_min": slope, "r2": r2, "projected_rise": projected,
            "first_half_slope": first_slope,
            "second_half_slope": second_slope,
            "pass": not steady,
        }
        if steady:
            failures.append(
                f"{label}: steady growth {slope:+.2f}/min (r2={r2:.2f}, "
                f"projected +{projected:.1f}, halves "
                f"{first_slope:+.2f}/{second_slope:+.2f} per min)")
    return metrics, failures


def svg_plot(rows, path):
    width, height = 960, 640
    panels = [
        ("RSS (KB)", "daemon_rss_kb", "ui_rss_kb"),
        ("Open FDs", "daemon_fds", "ui_fds"),
        ("Threads", "daemon_threads", "ui_threads"),
        ("CPU (% of one core)", "daemon_cpu_pct", "ui_cpu_pct"),
    ]
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{width/2}" y="24" text-anchor="middle" '
        f'font-family="sans-serif" font-size="16">C6 soak growth</text>',
    ]
    for idx, (title, dkey, ukey) in enumerate(panels):
        px = 40 + (idx % 2) * 460
        py = 60 + (idx // 2) * 280
        pw, ph = 410, 220
        out.append(f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" '
                   'fill="none" stroke="#cccccc"/>')
        out.append(f'<text x="{px}" y="{py-8}" font-family="sans-serif" '
                   f'font-size="13">{title}</text>')
        tmax = max(float(r["elapsed_s"]) for r in rows) or 1.0
        all_y = [float(r[dkey] or 0) for r in rows] + \
                [float(r[ukey] or 0) for r in rows]
        ymin, ymax = min(all_y), max(all_y)
        if ymax == ymin:
            ymax = ymin + 1.0
        for key, color in ((dkey, "#1f77b4"), (ukey, "#d62728")):
            pts = []
            last = "-"
            for r in rows:
                if r.get(key) in (None, ""):
                    continue
                x = px + float(r["elapsed_s"]) / tmax * pw
                val = float(r[key])
                y = py + ph - (val - ymin) / (ymax - ymin) * ph
                pts.append(f"{x:.1f},{y:.1f}")
                last = r[key]
            if len(pts) >= 2:
                out.append(f'<polyline fill="none" stroke="{color}" '
                           f'stroke-width="1.5" points="{" ".join(pts)}"/>')
            out.append(f'<text x="{px+8}" y="{py+16 + (0 if key == dkey else 16)}" '
                       f'font-family="sans-serif" font-size="11" '
                       f'fill="{color}">{"daemon" if key == dkey else "UI"}: '
                       f'{last}</text>')
    out.append("</svg>")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")


def cmd_analyze(argv):
    if len(argv) != 2:
        print("usage: soak_analyze.py analyze CSV OUTDIR", file=sys.stderr)
        return 2
    path, outdir = argv
    os.makedirs(outdir, exist_ok=True)
    rows = load_csv(path)
    metrics, failures = analyze_rows(rows)
    svg_plot(rows, os.path.join(outdir, "growth.svg"))
    duration = float(rows[-1]["elapsed_s"])
    lines = [
        f"C6 soak analysis: {len(rows)} samples over {duration:.1f}s "
        f"({duration/60.0:.1f} min)",
        "Metric | first -> last (min..max) | slope/min | r2 | projected rise | result",
    ]
    for m in metrics.values():
        lines.append(
            f"{m['label']} | {m['first']:.0f} -> {m['last']:.0f} "
            f"({m['min']:.0f}..{m['max']:.0f}) | {m['slope_per_min']:+.3f} | "
            f"{m['r2']:.2f} | {m['projected_rise']:+.1f} | "
            f"{'PASS' if m['pass'] else 'FAIL'}")
    for key, label in (("daemon_cpu_pct", "CPU (daemon, %)"),
                       ("ui_cpu_pct", "CPU (UI, %)")):
        vals = [float(r[key]) for r in rows if r.get(key) not in (None, "")]
        if vals:
            lines.append(
                f"{label} | mean {sum(vals)/len(vals):.2f}, "
                f"max {max(vals):.2f}, last {vals[-1]:.2f} | info only")
    if failures:
        lines.append("FAIL: steady growth detected:")
        lines.extend(f"  {f}" for f in failures)
    else:
        lines.append("PASS: no steady growth detected")
    text = "\n".join(lines) + "\n"
    with open(os.path.join(outdir, "summary.txt"), "w", encoding="utf-8") as f:
        f.write(text)
    sys.stdout.write(text)
    return 1 if failures else 0


def make_rows(count, rss0=10000, fds=12, threads=1, rss_step=0,
              fd_step=0, thread_step=0, noise=True):
    rows = []
    for i in range(count):
        rows.append({
            "elapsed_s": str(i * 60),
            "phase": "sample",
            "daemon_rss_kb": str(rss0 + i * rss_step + (i % 2) * 8 if noise else rss0 + i * rss_step),
            "daemon_fds": str(fds + i * fd_step),
            "daemon_threads": str(threads + i * thread_step),
            "daemon_ticks": "100", "daemon_cpu_pct": "1",
            "ui_rss_kb": str(rss0 + 5000 + i * rss_step),
            "ui_fds": str(fds + 2 + i * fd_step),
            "ui_threads": str(threads + i * thread_step),
            "ui_ticks": "100", "ui_cpu_pct": "1",
        })
    return rows


def self_check():
    flat = make_rows(70)
    metrics, failures = analyze_rows(flat)
    assert not failures, failures
    for step in ("rss_step", "fd_step", "thread_step"):
        kwargs = {step: 50 if step == "rss_step" else 1}
        rows = make_rows(70, **kwargs)
        _, failures = analyze_rows(rows)
        assert failures, f"{step} leak not detected"
    # Tightened floors: 3 KB/sample RSS and 0.03 fd/sample steady leaks fail.
    _, failures = analyze_rows(make_rows(70, rss_step=3))
    assert any("RSS (daemon" in f for f in failures), failures
    _, failures = analyze_rows(make_rows(70, fd_step=0.03))
    assert any("FDs (daemon" in f for f in failures), failures
    # A one-time 600 KB step is not steady growth (both halves must trend up).
    stepped = make_rows(70)
    for i in range(35, 70):
        stepped[i]["daemon_rss_kb"] = str(
            int(stepped[i]["daemon_rss_kb"]) + 600)
    _, failures = analyze_rows(stepped)
    assert not failures, failures
    # Sample path: /proc parsing and CPU delta formula, with two live probes.
    def test_cpu_delta():
        prev = {"elapsed_s": "0", "daemon_ticks": "100"}
        got = cpu_pct(prev, "daemon", 10.0, 100 + CLK_TCK)
        assert abs(float(got) - 10.0) < 0.001, got
        assert cpu_pct(None, "daemon", 1.0, 100) == ""

    test_cpu_delta()
    with tempfile.TemporaryDirectory() as td:
        spath = os.path.join(td, "sample.csv")
        me = str(os.getpid())
        assert cmd_sample([spath, "0", "initial", me, me]) == 0
        assert cmd_sample([spath, "1", "sample", me, me]) == 0
        srows = load_csv(spath)
        assert len(srows) == 2 and srows[1]["elapsed_s"] == "1.0"
        for key in ("daemon_rss_kb", "daemon_fds", "daemon_threads",
                    "ui_rss_kb", "ui_fds", "ui_threads"):
            assert int(srows[0][key]) > 0, key
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "metrics.csv")
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(flat)
        os.makedirs(os.path.join(td, "out"), exist_ok=True)
        rc = cmd_analyze([path, os.path.join(td, "out")])
        assert rc == 0
        svg = open(os.path.join(td, "out", "growth.svg"),
                   encoding="utf-8").read()
        assert svg.startswith("<svg") and "</svg>" in svg
        assert os.path.exists(os.path.join(td, "out", "summary.txt"))
    print("soak analyzer self-check passed")
    return 0


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "--self-check":
        return self_check()
    if len(sys.argv) >= 2 and sys.argv[1] == "sample":
        return cmd_sample(sys.argv[2:])
    if len(sys.argv) >= 2 and sys.argv[1] == "analyze":
        return cmd_analyze(sys.argv[2:])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
