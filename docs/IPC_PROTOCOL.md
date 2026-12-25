# IPC protocol contract (D1)

`include/mw/ipc_proto.h` is the single source of truth for the daemon's
IPC contract:

- **Framing version:** `MW_IPC_FRAME_VERSION` for the 2-byte frame header. It
  stays fixed independently of the contract version so peers on different
  contract versions can still parse each other's `hello`.
- **Protocol version:** `MW_IPC_PROTO_VERSION`, carried by the `hello`
  handshake.
- **Commands:** every command name (`MW_IPC_CMD_*`) and the complete
  `MW_IPC_COMMAND_LIST` enumeration. The daemon dispatches and the contract
  test enumerates from these definitions.
- **Fields:** every request/reply JSON key (`MW_IPC_F_*`) plus the indexed
  prefixes (`endpoint`, `pin`, `exempt`, `arg`, `url`) used for repeated
  fields.
- **Limits:** body size, flat-JSON limits, string/error/version buffer sizes
  and per-command field limits (`MW_IPC_*_MAX`). Feature headers keep their
  existing names as aliases to these values, so there is one definition.
- **Error codes:** stable `"code"` values (`MW_IPC_CODE_*`) and canonical
  protocol error messages (`MW_IPC_ERR_*`).

The daemon, UI client, CLI, native host, launcher, hotkey and Windows
client/service all include this header. Wire JSON in tests stays literal so a
contract change fails the test instead of silently changing both sides.

## Framing and envelopes

The frame is still `version (2 bytes, big-endian) + body length (4 bytes,
big-endian) + flat JSON body`, with `MW_IPC_MAX_BODY` = 64 KiB.

- Request: `{"id":<uint>,"cmd":"<command>", ...}`
- Success reply: `{"id":<uint>,"ok":1, ...}`
- Error reply: `{"id":<uint>,"ok":0,"code":"<code>","error":"<text>"}`

Handler validation failures use `code` `"failed"` with their descriptive
`error` text. Envelope errors use the specific codes:

| Condition | `code` | `error` |
| --- | --- | --- |
| Malformed JSON | `bad_request` | `bad request` |
| Missing `cmd` | `missing_cmd` | `missing cmd` |
| Unknown `cmd` | `unknown_command` | `unknown command` |
| Subscriber slot exhausted | `too_many_subscribers` | `too many subscribers` |
| Protocol mismatch on `hello` | `version_mismatch` | `version mismatch` |

## Version handshake

Request:

```json
{"id":51,"cmd":"hello","protocol":1}
```

Compatible reply:

```json
{"id":51,"ok":1,"protocol":1,"version":"0.3.2"}
```

If the client's `protocol` is missing or differs, the daemon replies `ok:0`
with `code:"version_mismatch"` and still reports its `protocol` and `version`.
The Linux UI's `read_hello()` and the Windows client's `check_hello()` also
compare the reported product version with `mw_version()`; either mismatch puts
the UI into the clear "Restart the app or the service: versions differ" state
instead of showing a generic unreachable-daemon message. A daemon that predates
`hello` answers `unknown command`, which the clients also treat as a version
mismatch. `MW_IPC_FRAME_VERSION` is separate and fixed, so peers on different
contract versions can still exchange the `hello` reply.

## Settings override visibility (D4)

`status` includes `flag_overrides`: a comma-separated list of CLI flags
currently overriding persisted settings at startup (for example
`--interval,--endpoint,--allow-lan`). The UI uses it to warn under the affected
Settings controls; see `docs/SETTINGS_MATRIX.md` for precedence and the full
settings table.

## Background service stop

`{"id":50,"cmd":"service-stop"}` asks the daemon to stop. Accepted only from
an authorized peer uid (the same check as every command) and not exposed by
the browser native host's allow-list. The daemon queues `{"id":50,"ok":1}`,
flushes it (bounded by a 500 ms reply deadline), then exits through the normal
clean-stop cleanup: DNS/timezone takeover is restored and the kill-switch
rules are cleared unless `ks_block_on_stop` is enabled, exactly like
`systemctl stop` (`docs/SHUTDOWN.md`). `systemd` `Restart=on-failure` does not
restart a clean exit. A second request before exit is rejected with
`"service stop already requested"`.

## Contract test

`tests/test_ipc_contract.c` (CTest `ipc_contract`) starts a real daemon with
mock firewall/timezone backends and temporary state, then:

1. checks that the test table covers every command in
   `MW_IPC_COMMAND_LIST` exactly once, with no duplicate names; the terminal
   `service-stop` command is sent after the error-reply cases and must return
   `ok:1` before the daemon exits cleanly;
2. sends a request for every command and verifies the echoed `id`, `ok`, the
   expected reply field, and `hello` protocol/version values;
3. verifies error replies (missing/malformed command, unknown command,
   protocol mismatch, validation failure) carry both `code` and `error`;
4. pins the frame/protocol versions, body size, flat-JSON limits and
   command/error/version buffer caps.

`tests/test_ui_readers.c` covers the client handshake states (match, protocol
mismatch, product-version mismatch, pre-hello daemon, malformed reply), and
`tests/test_dashboard_ui.c` pins the version-mismatch hero state/wording.
