# Daemon error catalog

Every daemon wire error code maps to plain-language UI text and a suggested fix. Handler validation failures use the `failed` code plus a detail message; the UI shows the daemon detail (or the mapped message below) together with the fix, and never shows a bare "operation failed". Daemon-side failures are also written to the event log by `log_line()` (stderr + event log), visible in the UI Event log screen.

## Wire error codes (`include/mw/ipc_proto.h`)

| Code | Plain-language UI text | Suggested fix |
|---|---|---|
| `failed` | The daemon rejected the request with a detail reason (below). | Correct the highlighted field or check the event log, then try again. |
| `bad_request` | The daemon could not understand the app's request. | Restart the app; update app and daemon to matching versions if it repeats. |
| `missing_cmd` | The daemon could not understand the app's request (missing command). | Restart the app; update app and daemon to matching versions if it repeats. |
| `unknown_command` | The app and daemon versions do not match (unknown command). | Restart both, or update them to the same version. |
| `too_many_subscribers` | The daemon has too many open clients. | Close extra app windows or restart the daemon. |
| `version_mismatch` | The app and daemon versions do not match. | Restart both, or update them to the same version. |
| `daemon_unreachable` | The daemon is not running or its socket is unreachable. | Start the daemon service and check the socket permissions. |
| `daemon_no_answer` | The daemon did not answer in time. | Check the event log for a busy or hung daemon, then retry. |
| `bad_reply` | The daemon sent a reply the app could not read. | Restart app and daemon; update them to matching versions. |
| `invalid_message` | The daemon could not understand the app's request. | Restart the app; update app and daemon to matching versions if it repeats. |
| `command_not_allowed` | The browser native host is not allowed to send that command. | Use the desktop UI or CLI for that action. |

## Local transport/error codes (`include/mw/err.h`)

| Code | Plain-language UI text | Suggested fix |
|---|---|---|
| `MW_ERR_INVALID` | The app sent invalid input to a daemon helper. | Check the highlighted field and retry. |
| `MW_ERR_NOMEM` | The app or daemon ran out of memory. | Close other applications or free memory, then retry. |
| `MW_ERR_IO` | The daemon connection or file operation failed. | Check that the daemon is running and the data directory is writable, then retry. |
| `MW_ERR_PARSE` | A daemon reply or file could not be read. | Restart app/daemon or check the file; update mismatched versions. |
| `MW_ERR_RANGE` | A value is outside the allowed range. | Enter a value within the hinted range and retry. |
| `MW_ERR_NOTFOUND` | The daemon socket/endpoint or requested entry was not found. | Start the daemon service or refresh the list and choose an existing entry. |
| `MW_ERR_TIMEOUT` | The daemon did not answer in time. | Wait a moment, check the event log, and retry; restart a hung daemon. |
| `MW_ERR_HTTP` | An HTTP check or geo/reputation request failed. | Check the configured URL/network and the event log, then retry. |
| `MW_ERR_BUSY` | A required resource is busy (for example a lock or pending write). | Wait for the current operation to finish, then retry. |
| `MW_ERR_UNSUPPORTED` | This app/daemon version does not support that operation. | Update app and daemon to matching versions. |
| `MW_ERR_DURABILITY` | The change was saved but could not be confirmed durable. | Check disk health/free space; verify the setting after a restart. |
| `MW_ERR_PERM` | Permission was denied for the socket or file. | Check socket/file permissions and the daemon user allow-list, then retry. |
| `MW_ERR_INUSE` | The address or port is already in use. | Stop the program using that port or choose another address/port, then retry. |

## Daemon `failed` handler detail messages

Every literal `reply_error()` message in `src/daemon/main.c` is mapped here. `src/ui/daemon_client.c` applies the same reason/fix lookup (longest matching entry) before falling back to the raw detail message. Each notice is formatted into the page state's own buffer so later errors cannot overwrite it.

| Daemon detail message | Plain-language UI text | Suggested fix |
|---|---|---|
| `app match rules are not supported` | App match rules are not supported. | Use a cgroup rule or the per-app launcher instead. |
| `app names an unknown profile` | The request names a profile that does not exist. | Choose an existing profile in the rule or app. |
| `appearance settings reply too large` | The settings reply was too large. | Update app and daemon to matching versions. |
| `apps reply too large` | The apps reply was too large. | Update app and daemon to matching versions. |
| `bad app list` | The app list is malformed. | Check the app fields and save again. |
| `bad endpoint count` | The number of IP endpoints is invalid. | Remove extra endpoint rows and use at most 4. |
| `bad exempt interface count` | The interface exemption count is invalid. | Use at most 16 interface names. |
| `bad host` | The site hostname is invalid. | Use a normal hostname without spaces or quotes. |
| `bad passphrase encoding` | The passphrase contains an unsupported character. | Use printable characters and try again. |
| `bad pinned endpoint count` | The pinned endpoint count is invalid. | Use at most 4 IP:port endpoints. |
| `bad profile list` | The profile list is malformed. | Check the profile fields and save again. |
| `bad rule list` | The rule list is malformed. | Check the rule fields and save again. |
| `browser context too large` | The browser-context reply was too large. | Update app and daemon to matching versions. |
| `browser status too large` | The browser-status reply was too large. | Update app and daemon to matching versions. |
| `cannot apply profiles` | The profile change could not be applied. | Check the event log and firewall permissions, then retry. |
| `cannot apply rules` | The rule change could not be applied. | Check the event log and firewall permissions, then retry. |
| `cannot apply site action` | The site action could not be applied. | Check the event log and firewall permissions, then retry. |
| `cannot apply the block rule` | The block rule could not be applied. | Check the event log and firewall permissions, then retry. |
| `cannot arm kill switch` | The kill switch could not be armed. | Check the event log and firewall permissions, then retry. |
| `cannot change geo source` | The location source could not be changed. | Check the online URL or offline database path and retry. |
| `cannot create history` | The history file could not be created. | Check the daemon's data directory permissions and the event log. |
| `cannot unlock history` | The saved history key could not unlock the history file. | Unlock with your passphrase to save a new key, or check the daemon log. |
| `cannot disable kill switch` | The kill switch could not be disabled safely. | Check the event log; disarm locally with `steadipiectl disarm` if needed. |
| `cannot forget site` | The daemon could not remove that remembered site. | Unlock the history, check the event log, then retry. |
| `cannot format apps` | The daemon could not format the stored list. | Check the saved file and the event log for corrupt data. |
| `cannot format profiles` | The daemon could not format the stored list. | Check the saved file and the event log for corrupt data. |
| `cannot format rules` | The daemon could not format the stored list. | Check the saved file and the event log for corrupt data. |
| `cannot prepare cgroup` | The launcher could not prepare the cgroup. | Check cgroup v2 is mounted and the daemon can write the cgroup root. |
| `cannot read event log` | The daemon could not read its event log. | Check the log file permissions and path in the event log. |
| `cannot remember site` | The daemon could not remember that site. | Unlock the history and check the event log before retrying. |
| `cannot restore timezone` | The original timezone could not be restored. | Check the timezone service and restore it manually if needed. |
| `cannot save apps` | The daemon could not save the change. | Check disk space, file permissions and the event log, then retry. |
| `cannot save profiles` | The daemon could not save the change. | Check disk space, file permissions and the event log, then retry. |
| `cannot save rules` | The daemon could not save the change. | Check disk space, file permissions and the event log, then retry. |
| `cannot save settings` | The daemon could not save the change. | Check disk space, file permissions and the event log, then retry. |
| `cannot save the block rule` | The daemon could not save the change. | Check disk space, file permissions and the event log, then retry. |
| `cannot set timezone` | The timezone change failed. | Check that the timezone service is available and retry. |
| `cannot update kill switch` | The kill switch firewall update failed. | Check the event log and firewall permissions, then retry. |
| `cannot wipe history` | The daemon could not wipe the history file. | Check disk permissions and the event log, then retry. |
| `cgroup path too long` | The cgroup path is too long. | Use a shorter cgroup path relative to the cgroup root. |
| `dns settings reply too large` | The DNS settings reply was too large. | Update app and daemon to matching versions. |
| `endpoint must be an https:// URL` | An IP endpoint is not an https:// URL. | Use an https:// URL without spaces or quotes. |
| `event log reply too large` | The event log reply was too large. | Update app and daemon to matching versions. |
| `geo settings reply too large` | The location reply was too large. | Update app and daemon to matching versions. |
| `hello reply too large` | The version handshake reply was too large. | Restart app and daemon; update them to matching versions. |
| `history locked` | The site history list or store is locked. | Unlock the history list with your passphrase or saved key first. |
| `history reply too large` | The history reply was too large. | Update app and daemon to matching versions. |
| `interval out of range` | The check interval is outside the allowed range. | Enter a whole number of seconds between 1 and 3600. |
| `invalid IPv6 setting` | The allow-IPv6 setting is invalid. | Toggle allow-IPv6 in tunnel again and save. |
| `invalid LAN setting` | The allow-LAN setting is invalid. | Toggle allow-LAN again and save. |
| `invalid appearance settings` | The appearance settings are invalid. | Choose a valid theme, accent and motion option and save again. |
| `invalid browser mode` | The browser protection mode is invalid. | Choose Off, Extension, Hardened or Both and save again. |
| `invalid dns settings` | The DNS settings are invalid. | Check the listen address, mode, upstream/DoH/DoT fields and save again. |
| `invalid exempt interface` | An exempt interface name is invalid. | Use an interface name from the list on the Kill switch tab. |
| `invalid expected IP` | The expected IP address is invalid. | Enter one IPv4 or IPv6 address, or leave it empty while disarmed. |
| `invalid firewall pin` | A firewall pinned endpoint is invalid. | Re-enter each pinned IP address and port. |
| `invalid geo settings` | The location source settings are invalid. | Check the https:// template (with {ip}) or database path. |
| `invalid kill switch settings` | The kill-switch settings are invalid. | Recheck the expected IP, pins, limits and save again. |
| `invalid pinned endpoint` | A pinned VPN endpoint is invalid. | Enter an IP address and port, for example 203.0.113.5:51820. |
| `invalid reconnect command` | The reconnect command is invalid. | Save 1 to 8 command lines, each under 128 characters. |
| `invalid reconnect settings` | The reconnect settings are invalid. | Check the enable switch, command lines and save again. |
| `invalid reputation settings` | The reputation settings are invalid. | Check the enable switch and service list, then save again. |
| `invalid reputation source` | A reputation service address is invalid. | Use an https:// address containing {ip}, one per line. |
| `invalid site action` | The site action is invalid. | Refresh the warning and choose Allow once, Remember or Block. |
| `invalid stop setting` | The block-on-stop setting is invalid. | Toggle block-on-stop again and save. |
| `invalid startup setting` | The arm-at-startup setting is invalid. | Toggle arm-at-startup again and save. |
| `invalid timezone setting` | The timezone setting was rejected. | Check the timezone options and retry. |
| `kill switch action failed` | The kill switch action failed. | Check the event log and kill-switch state, then retry. |
| `kill switch is not enabled` | The kill switch is not armed. | Arm the kill switch in Settings before using pause/resume. |
| `local disarm in progress` | A local disarm was detected while applying the change. | The kill switch was disabled locally; check the event log and re-arm it when ready. |
| `launch-prep reply too large` | The launch preparation reply was too large. | Update app and daemon to matching versions. |
| `mismatch reply too large` | The site-mismatch reply was too large. | Update app and daemon to matching versions. |
| `missing apps` | The app list is missing from the request. | Retry saving; restart the app if the error repeats. |
| `missing export offset` | The event-log export request had no position. | Retry the export; restart the app if it persists. |
| `missing profile` | No profile was chosen. | Choose a profile before saving or launching. |
| `missing profiles` | The profile list is missing from the request. | Retry saving; restart the app if the error repeats. |
| `missing reconnect argument` | A reconnect argument is missing. | Save 1 to 8 command lines again. |
| `missing rules` | The rule list is missing from the request. | Retry saving; restart the app if the error repeats. |
| `missing zone` | No timezone was entered. | Enter an IANA timezone such as Europe/Berlin. |
| `no public IP known yet` | No public IP is known yet. | Configure an IP-check endpoint and wait for a successful check. |
| `no reconnect command is set` | No reconnect command is configured. | Enter and save a reconnect command first. |
| `no such check` | The requested self-test check does not exist. | Run the self-test again from the Leak test screen. |
| `no such mismatch` | The site mismatch is no longer pending. | Refresh the site list; the warning was already handled. |
| `no such profile` | That profile does not exist. | Refresh the list and choose an existing profile. |
| `pause seconds must be 1..86400` | The pause length is out of range. | Choose a pause from 1 second to 24 hours. |
| `profile cannot have a cgroup` | A profile cannot use a cgroup path. | Remove the cgroup path or use a cgroup rule/app instead. |
| `profile is still used by a rule or app` | That profile is still used by a rule or an app. | Change or delete that rule or app first, then remove or rename the profile. |
| `profiles reply too large` | The profiles reply was too large. | Update app and daemon to matching versions. |
| `reconnect command is disabled` | The reconnect command is disabled. | Enable it in Settings -> Reconnect and save a command first. |
| `reconnect reply too large` | The reconnect reply was too large. | Update app and daemon to matching versions. |
| `reconnect settings reply too large` | The reconnect settings reply was too large. | Update app and daemon to matching versions. |
| `reply too large` | The daemon reply was too large. | Update app and daemon to matching versions. |
| `no IP check endpoints` | No IP-check endpoint is configured. | Add an https:// endpoint and apply before checking. |
| `reputation check is off` | The reputation check is disabled. | Enable the reputation check and save its service list first. |
| `reputation reply too large` | The reputation reply was too large. | Update app and daemon to matching versions. |
| `reputation settings reply too large` | The reputation settings reply was too large. | Update app and daemon to matching versions. |
| `rule list is full` | The rule list has reached its limit. | Remove an unused rule, then add the new one. |
| `rule names an unknown profile` | The request names a profile that does not exist. | Choose an existing profile in the rule or app. |
| `rules reply too large` | The rules reply was too large. | Update app and daemon to matching versions. |
| `self-test reply too large` | The self-test reply was too large. | Update app and daemon to matching versions. |
| `service stop already requested` | The background service is already stopping. | Wait for it to finish, then use Start service if needed. |
| `settings reply too large` | The settings reply was too large. | Update app and daemon to matching versions. |
| `site visit reply too large` | The site-visit reply was too large. | Update app and daemon to matching versions. |
| `sites reply too large` | The history sites reply was too large. | Update app and daemon to matching versions. |
| `status reply too large` | The status reply was too large. | Update app and daemon to matching versions. |
| `subscribe reply too large` | The subscription reply was too large. | Update app and daemon to matching versions. |
| `timezone reply too large` | The timezone reply was too large. | Update app and daemon to matching versions. |
| `too many allowed sites` | The allow-once list is full. | Choose Remember or Block for this site, or restart the daemon. |
| `unsafe periods reply too large` | The unsafe-periods reply was too large. | Update app and daemon to matching versions. |
| `wrong passphrase` | The history passphrase is wrong. | Re-enter the passphrase and try again. |
| `cannot unlock history` | The saved history key could not unlock the history file. | Unlock with your passphrase to save a new key, or check the daemon log. |
