# Security policy

SteadiPie is a security and privacy tool, so we welcome private reports of
vulnerabilities and other security issues. Please do **not** open a public
GitHub issue for a suspected vulnerability.

## Supported versions

| Version | Supported |
|---|---|
| `0.4.x` Beta (current `main` and latest beta package) | Yes |
| Older releases, test snapshots and unmerged forks | No |

Security fixes target the current `main` branch and the latest beta packages.

## Reporting a vulnerability

**Preferred:** use GitHub's private vulnerability reporting from the
repository's **Security** tab, or open a draft advisory here:

<https://github.com/MB-PieSec/SteadiPie/security/advisories/new>

**Alternative:** email **MB-PieSec@gmail.com** with `SteadiPie security` in
the subject.

Please include:

- **Version**: for example `0.4.5 Beta`, and the commit hash if building from
  source.
- **Environment**: distribution and version, CPU architecture, and how
  SteadiPie was installed (source build, DEB, RPM, Arch package or Windows ZIP installer).
- **Area**: daemon, UI, CLI, launcher, native messaging host, browser
  extension, packaging or documentation.
- **Reproduction**: clear steps, a minimal proof of concept, or the affected
  code path. Describe the observed impact and what an attacker could do.
- **Evidence**: relevant log lines or a sanitized `steadipiectl doctor`
  report. Redact hostnames/IPs if they are sensitive to you.

Do **not** include:

- site-history passphrases or decrypted history, private keys, tokens,
  passwords or other secrets;
- full browsing URLs, history databases or unrelated personal data;
- third-party data you are not authorized to share.

If you need to send something sensitive, first establish a private channel by
email or advisory and we can coordinate a safer transfer.

## What to expect

SteadiPie is a volunteer open-source project, so response times vary. We will
acknowledge the report, investigate it privately, and coordinate a disclosure
timeline with you before any public write-up. Please allow time for a fix and
package rebuild before public disclosure. Credit can be included with the
advisory if you want it.

No bug bounty is offered.

## Scope and safe testing

In scope:

- daemon privilege handling, IPC authentication/validation and capability use;
- nftables ruleset generation, atomic apply, fail-closed boot/crash behavior
  and rollback;
- DNS resolver/forwarder, system takeover/restore and DNS/leak protection;
- timezone capture/restore and shutdown/removal cleanup;
- encrypted site-history storage, passphrase handling, lock/wipe behavior;
- native messaging host allow-list, browser-extension permissions and
  overrides, and launcher cgroup/network-namespace handling;
- packaging maintainer-script safety and installed file permissions.

Explicitly out of scope:

- IP spoofing or forging, or making SteadiPie act as a VPN;
- anonymity guarantees, or defeating an adversary already outside the
  documented threat model;
- detection of documented script-level browser overrides by advanced
  fingerprinting;
- missing platform features or gaps already documented in
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and
  [`docs/WINDOWS.md`](docs/WINDOWS.md), unless the report shows impact beyond
  what is documented;
- vulnerabilities in the operating system, kernel, browser, VPN client or a
  third-party dependency that are not caused or exposed by SteadiPie itself
  (report those upstream; tell us if SteadiPie's use makes the impact worse).

Safe testing rules:

- Test only machines, networks and accounts you own or have explicit
  permission to test.
- Firewall/DNS/timezone changes can lock you out of a machine. Use a
  disposable VM or network namespace, or follow the `--dev-revert-after`
  rules in [`docs/INSTALL_TEST.md`](docs/INSTALL_TEST.md). Never test
  destructive rules on someone else's host or a shared production machine.
- Never access other users' data, run denial-of-service tests against public
  infrastructure, or use social engineering.

Thank you for helping keep SteadiPie and its users safe.
