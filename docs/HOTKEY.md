# Global panic shortcut (F21, M11.5)

**Super+Shift+P** anywhere (even when SteadiPie is not focused) does the
same thing as the Panic button: blocks all traffic immediately and reverts
the timezone. Release with the kill switch Resume action, as usual.

## Running the helper

Settings → Kill switch has a **Global panic shortcut** section with
**Start helper** / **Stop helper**. The helper is a tiny separate program
(`steadipie-hotkey`) that grabs the combo on the X11 root window and, when
pressed, sends the daemon the panic command. It runs as your normal user,
talks only to the daemon socket, and keeps running after the SteadiPie
window closes. You can also run it by hand — it stays in the foreground
until Ctrl+C or SIGTERM:

```
steadipie-hotkey [--socket PATH] [--combo TEXT]
```

A different combo is accepted in the form `Modifier+Key`, for example
`Ctrl+Alt+Escape` or run it as `steadipie-hotkey --combo Ctrl+Alt+P`.
At least one modifier is required, so a plain letter is never swallowed
system-wide. The Settings screen always shows and starts the default
Super+Shift+P.

Holding the combo sends one panic request, not one per auto-repeat; release
and press again for another. Panic is idempotent, so extra requests would only
re-sync the firewall and add log noise.

## Wayland

There is no X11 grab under Wayland: the helper detects `WAYLAND_DISPLAY`,
warns, and its grab only ever sees X11 windows. For a true global shortcut
on Wayland, bind your desktop environment's custom-shortcut feature to:

```
steadipiectl panic
```

## From the terminal

`steadipiectl panic` does the same thing without any helper:

```
steadipiectl panic
```

It prints `panic sent: all traffic blocked until you resume` on success.

## Honest limits

- The helper must be running; nothing autostarts it. The package installs the
  `steadipie-hotkey` binary, but you still start it from Settings or by hand.
  If another program already owns Super+Shift+P, the helper reports the
  combo as taken and exits.
- The grab fires for the combo itself; CapsLock/NumLock states do not
  block it.
- Panic still needs the kill switch enabled in the daemon, exactly like
  the Panic button; otherwise the daemon refuses and the helper says so.


## Windows helper (`steadipie-win-hotkey.exe`, WP16)

The Windows build uses **Ctrl+Alt+P** as the default global panic shortcut
(the Settings screen shows and starts this combo). The helper is
`steadipie-win-hotkey.exe`:

```
steadipie-win-hotkey.exe [--socket PATH] [--combo TEXT]
```

- `--combo` accepts modifiers plus one key; modifiers are `Ctrl`/`Control`,
  `Alt`, `Shift` and `Win`/`Windows`/`Super` (at least one is required). Keys
  are `A`-`Z`, `0`-`9`, `F1`-`F24`, `Escape`/`Esc`, `Space`, `Tab`,
  `Enter`/`Return`, `Backspace`, `Delete`/`Del`, `Insert`/`Ins`, `Home`,
  `End`, `PageUp`/`PgUp`, `PageDown`/`PgDn`, arrow names (`Up`, `Down`,
  `Left`, `Right`/`Arrow*`), `Pause`, `PrintScreen`/`PrtSc`, `CapsLock`, and
  common punctuation names (`Minus`, `Plus`/`Equal`, `Comma`, `Period`,
  `Slash`, `Backslash`, `Semicolon`, `Quote`, `Backtick`, `LeftBracket`,
  `RightBracket`). Invalid combos exit 2.
- It registers the combo with `RegisterHotKey(NULL, ..., mods | MOD_NOREPEAT,
  vk)` on the thread message queue. `MOD_NOREPEAT` gives one panic request per
  physical press (no auto-repeat spam). If another program already owns the
  combo, `RegisterHotKey` fails and the helper reports the combo as taken and
  exits 1.
- On `WM_HOTKEY` it sends the same `panic` command as the UI button over the
  service named pipe (request id 38), printing whether panic was sent,
  refused (kill switch off), or the service was unreachable. `--help` exits 0;
  unknown options or missing values exit 2. Ctrl+C/Ctrl+Break posts `WM_QUIT`,
  unregisters the hotkey and exits 0.
- Settings → Kill switch → **Global panic shortcut** starts/stops the sibling
  `steadipie-win-hotkey.exe` through `ui_process_start`/`ui_process_terminate`
  (no shell; `CREATE_NO_WINDOW` so the helper does not open a console window
  while running). The helper runs as the normal user and keeps running after
  the UI closes; Stop terminates it and releases the hotkey.
- Windows has no X11/Wayland path; the helper uses the Win32 hotkey API and
  works only in an interactive desktop session. If the helper exits because
  of a conflict, run `steadipie-win-hotkey.exe --combo Ctrl+Alt+P` from a
  terminal to see the exact stderr message or choose a different combo.

Tests: `win_hotkey` under Wine covers combo parsing/invalid combos, CLI
errors, helper registration and conflict (second helper exits nonzero),
`WM_HOTKEY` -> fake named-pipe `panic` request, and `WM_QUIT` clean shutdown.
Real Windows interactive hotkey delivery/conflict behavior and Settings Start/
Stop with a real session remain VM checks.
