# Resource and performance measurements

Measurements use the real Release daemon/UI binaries inside the private namespace
lab (`tests/lab/lab.sh`). The harness is `tests/lab/perf_run.py`; it writes
`perf.json` and `summary.txt` to the chosen output directory and never
touches the host network, firewall, DNS or timezone.

## Reproduce

```bash
cmake -S . -B build-pkg -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build-pkg -j
MW_ALLOW_INTEGRATION=1 MW_BIN_DIR=$PWD/build-pkg \
  tests/lab/lab.sh run -- python3 tests/lab/perf_run.py \
    --bin-dir "$PWD/build-pkg" --out "$PWD/test-results/c9-perf"
```

The lab needs `python3`, `xwininfo`, `xwd`, `libX11`, `libXtst`, `labctl` (in
the lab PATH), an X display with exactly one visible CUI client window for the
product, and permission to create its namespaces/nftables. If your
`XAUTHORITY` file lives under `/run`, the lab's private `/run` tmpfs hides it:
copy it to a readable path (for example `/tmp/steadipie-xauth`) and pass that
as `XAUTHORITY` to the lab command. The script requires the CUI client window
to map, checks that its captured XWD image changes on the animated Dashboard,
then clicks Profiles and checks that the image becomes stable. `--self-check`
checks the helper math and `/proc` sampling without opening a lab.

The measurements below are one Release run (built from commit `1a08299`) on
the shared 4-vCPU Linux host, inside the lab client namespace. The daemon ran
with the real nftables backend, kill switch armed for `10.20.0.3`, pinned
endpoint `10.30.0.1:51820`, default 5 s IP-check interval, DNS takeover on
`127.0.0.1:53` forwarding to `10.20.0.1:53`, and the mock timezone backend.
Samples are 10 s windows after warm-up, read from `/proc/<pid>` (`VmRSS`,
`VmHWM`, fd count, threads, CPU ticks and voluntary/nonvoluntary context
switches). Wake-ups are context switches per second.

## Results (2026-12-22)

| Measurement | Result |
|---|---|
| Daemon spawn to `hello` | 225.9 ms |
| Daemon spawn to `kill-switch: armed-ok` | 271.6 ms |
| UI startup to mapped visible client window | 334.5 ms |
| Daemon idle, no UI (10 s) | 0.1% CPU; 3.1 wake-ups/s (1.6 voluntary); 13,272 KB RSS; 1 thread; 11 fds |
| UI Dashboard animated (10 s; XWD changed, verified) | 10.7% CPU; 149.5 wake-ups/s (66.6 voluntary); 91,808 KB RSS; 5 threads; 8 fds |
| Daemon during animated Dashboard | 0.8% CPU; 47.9 wake-ups/s (36.3 voluntary); 13,312 KB RSS; 1 thread; 14 fds |
| UI after clicking Profiles (10 s; XWD stable, verified) | 0.2% CPU; 18.0 wake-ups/s (14.5 voluntary); 92,644 KB RSS; 5 threads; 8 fds |
| Daemon during non-animated Profiles UI | 0.5% CPU; 26.3 wake-ups/s (16.8 voluntary); 13,328 KB RSS; 1 thread; 11 fds |
| IPC `status` round trip (200 calls) | median 16.961 ms, mean 18.179 ms, p95 25.836 ms, max 79.336 ms |
| DNS direct upstream (200 queries) | median 0.689 ms, mean 1.073 ms, p95 3.283 ms |
| DNS through daemon forwarder (200 queries) | median 1.602 ms, mean 1.943 ms, p95 4.725 ms |
| DNS median latency added by forwarder path | +0.913 ms (mean +0.871 ms, p95 +1.443 ms) |
| Large history: create (Argon2id) | 524.0 ms |
| Large history: fill 1024 sites via `site-visit` | 68,083 ms (~66.5 ms/site, each saves the encrypted file) |
| Large history: encrypted file size | 20,561 bytes |
| Large history: daemon RSS after 1024 sites | 13,920 KB |
| Large history: `history-sites` paging all 1024 records | 1.1 ms over 3 pages |
| Daemon restart (same history file) | `hello` 217.1 ms, armed 235.2 ms |
| Large history: unlock/load after restart | 333.6 ms (Argon2id + decrypt), RSS 13,820 KB |

Raw output from this run is local-only in `test-results/c9-perf/` (gitignored):
`perf.json`, `summary.txt`, `daemon-events.log`, `daemon.out`, `ui.out`.

## What the numbers show

- Idle daemon CPU is effectively zero at this sampling resolution (0.1% is
  the lower edge of one tick over 10 s); wake-ups are dominated by the 5 s
  IP-check timer and the 1 s UI polling while the UI is open.
- The animated Dashboard costs about 11% of one UI process core and ~150
  wake-ups/s on this run. Clicking Profiles brings the UI back to ~0.2% CPU
  and ~18 wake-ups/s. RSS stays in the ~92 MB range across both pages; this
  only measures end-of-window RSS, not per-frame allocation behavior.
- The UI process RSS is ~92 MB and the daemon is ~13 MB. The harness did not
  profile which component accounts for the UI's memory.
- IPC `status` round trip is ~17 ms median through a new Unix socket
  connection per call; this is the observed request latency on this host, not
  a target threshold.
- DNS baseline was taken before daemon start because port 53 is blocked by
  the armed kill switch/takeover rules afterwards. The forwarder measurement
  therefore traverses the armed nftables rules as well as the daemon, so the
  ~0.9 ms added latency is an end-to-end comparison, not an isolated
  userspace-forwarder cost. The forwarder has no cache by design.
- A 1024-site history file stays small (20 KB encrypted), loads in ~0.33 s
  (Argon2id dominates), pages all records through IPC in ~1 ms and adds about
  0.6 MB to daemon RSS. Populating 1024 unique sites takes ~66 ms per new site
  because each new site re-encrypts and fsyncs the whole file; that is the
  measured cost of the current per-save durability contract.

## Limits

- Single snapshot on a shared 4-vCPU host with background desktop load;
  absolute startup, IPC and DNS numbers vary between runs with host load and
  are not pass/fail thresholds.
- Lab network is virtualized (WireGuard namespace veth), so DNS and IPC
  numbers differ on physical hardware; the run measures one serial client,
  not concurrent load.
- The UI was switched from the animated Dashboard to Profiles with a
  synthetic X11 mouse click at the fixed layout position; other pages,
  reduced-motion mode, DoT/DoH upstreams, large profile/rule sets and Windows
  were not measured here.
- CPU ticks have 10 ms resolution on this host, so short windows are rounded;
  10 s windows avoid that.
- Tests requiring root-only network namespace integration remain skipped in
  the normal CTest run.
