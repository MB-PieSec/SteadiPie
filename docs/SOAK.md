# Soak test (C6)

Task C6 (TestPhase.md §6) runs the real daemon and CUI UI together for at
least one hour in the private namespace lab (`tests/lab/lab.sh`) and fails on
steady growth in memory, file descriptors or threads.

## Running it

Build the measured binaries without sanitizers: an ASan Debug build's
allocator quarantine makes RSS climb even with no leak, so `soak_run.sh`
refuses any measured binary containing `__asan_init`/`__tsan_init` (both
daemon and UI are checked).

```
cmake -S . -B build-soak -DCMAKE_BUILD_TYPE=Release
cmake --build build-soak -j --target steadipie steadipie-daemon steadipiectl

MW_BIN_DIR=$PWD/build-soak \
MW_SOAK_OUT=$PWD/test-results/soak-c6-1h \
MW_ALLOW_INTEGRATION=1 tests/lab/lab.sh run -- bash tests/lab/soak_run.sh
```

The default duration is 3600 seconds (1 hour). Shorter runs are refused unless
`MW_SOAK_ALLOW_SHORT=1` is set; that flag is only for sanity checks and does
not satisfy C6. The lab needs an X display for the UI (`DISPLAY`), `xwininfo`
for the UI proof, nftables permission inside its namespace and `python3`; it
exits 77 if skipped.

## Workload

- Daemon: real nftables backend, kill switch pinned to `10.30.0.1:51820` with
  expected IP `10.20.0.3`, 1 s IP checks against the lab HTTPS endpoint,
  auto-resume 10 s, DNS takeover on `127.0.0.1:53` to `10.20.0.1:53`, mock
  timezone backend, temporary profiles/rules/apps/config/history paths.
- UI: the real CUI binary connects through the default daemon socket and
  renders the dashboard. Before launch the script checks the daemon `hello`
  handshake; startup requires `xwininfo` to find the mapped, non-zero-size
  `<product>` window, and writes the window and handshake proof to
  `ui-proof.txt`/`ui-window.txt`.
- Every 10 s a settings command is applied over IPC in a 6-step cycle:
  `set-settings` (interval 1/2 s and endpoint list), `set-rules` (site/domain
  rules), `set-profiles` (1/2 profiles), `set-apps` (one app), `set-appearance`
  (theme/accent/reduced-motion cycling) and `set-dns` (enable/disable the
  forwarder and system DNS takeover). In the complete run this produced 359
  actions.
- Every 60 s the lab exit IP moves to the mismatched `10.20.0.4` for 4 s and
  then back to the expected `10.20.0.3`, inside the 10 s auto-resume window.
  This exercises repeated armed -> blocked-ip-changed -> armed transitions
  (59 complete block/resume cycles in the recorded run). IP flip failures are
  counted like action errors.
- Failures: any IPC action rejection, IP flip failure, daemon/UI exit, sample
  error or early end fails the run; errors are written to `action_errors.log`.

## Sampling and failure criteria

`tests/lab/soak_run.sh` calls `tests/lab/soak_analyze.py` every
`MW_SOAK_SAMPLE_SECONDS` (default 60) and at the end. Each sample records from
`/proc/<pid>`: RSS (`VmRSS`), open fd count, thread count and CPU ticks
(converted to CPU % of one core from the previous sample) for both daemon and
UI. Output goes to `metrics.csv`, `summary.txt` and `growth.svg` (2x2 RSS, fd,
thread and CPU plots; empty initial CPU points are omitted).

The analyzer skips the warmup (`min(300 s, duration/5)`) and fits a linear
regression (per minute) over the post-warmup samples for each growth series.
It fails on sustained growth: positive overall slope, `r2 >= 0.50`, projected
rise over the post-warmup window above the detection floor (**128 KB RSS,
1.5 file descriptors, 1.0 thread**), and positive slopes in both the first and
second halves of the window. The half-slope requirement rejects a one-time
step (a flat-then-flat jump) while still catching mild steady leaks; the floors
document the smallest sustained growth this test claims to catch (~2 KB/min
RSS or ~0.025 fd/min on the 1 h run). CPU is reported as mean/max/last only
(a busy idle CUI loop is expected, not a growth criterion).

`soak_analyze.py --self-check` (CTest `soak_analyze`) checks: flat noisy series
pass; RSS, fd and thread leaks fail; mild steady leaks (3 KB/sample RSS,
0.03 fd/sample) fail under the tightened floors; a one-time 600 KB step passes;
`cpu_pct` delta math; and `sample` writes/parses a two-row `/proc` CSV.

## Result of the 2026-12-22 C6 run

`test-results/soak-c6-1h` (ignored local output): 61 samples over 3601 s,
359 settings actions, 59 blocked -> auto-resumed kill-switch cycles, 0 action
errors, 0 sample errors, daemon/UI alive throughout. `ui-proof.txt` records
the compatible hello reply and mapped `SteadiPie` window.

| Series | First -> last | Min..max | Slope/min | r2 | Result |
| --- | --- | --- | --- | --- | --- |
| Daemon RSS (KB) | 13460 -> 13464 | 13460..13464 | +0.052 | 0.37 | PASS |
| UI RSS (KB) | 101024 -> 101024 | 101024..101024 | 0 | 1.00 | PASS |
| Daemon FDs | 9 -> 9 | 9..11 | -0.002 | 0.00 | PASS |
| UI FDs | 5 -> 5 | 5..5 | 0 | 1.00 | PASS |
| Daemon threads | 1 -> 1 | 1..1 | 0 | 1.00 | PASS |
| UI threads | 10 -> 10 | 10..10 | 0 | 1.00 | PASS |
| Daemon CPU (%) | mean 0.72, max 0.98 | | | | info |
| UI CPU (%) | mean 18.64, max 41.28 | | | | info |

The daemon warnings were the lab's missing systemd-resolved/NetworkManager
(`resolvectl` warning, logged once), one intended exit-IP mismatch warning per
cycle, and the simulated environment's clean-stop fail-closed note when the
systemd job type cannot be determined. Outputs: `metrics.csv`, `summary.txt`,
`growth.svg`, `daemon-events.log`, `daemon.out`, `ui.out`, `ui-proof.txt`,
`ui-window.txt`.

## Limits

The soak runs in the lab namespaces against lab servers, not on the owner's
host network; the lab has no systemd-resolved/NetworkManager. The UI stayed on
the dashboard (status/events/history polls and appearance theme updates every
second); navigating every page during the soak is not covered. Earlier
incomplete runs (one aborted by a harness server restart at 43 minutes, one
whose IP-change window exceeded auto-resume and was corrected) are not
counted; only the complete uninterrupted 3601-second run above is C6 evidence.
