/* Interstitial page logic (M10.4). Shows the descriptive mismatch
 * warning and offers the four daemon actions. All values come from the
 * daemon via URL parameters set by the background script, and are only
 * ever inserted as textContent. The original page URL is not in this
 * page's URL/history: the background keeps it in memory keyed by tab and
 * sequence, and this page asks the background to resume navigation after
 * Allow/Remember. The daemon itself only ever receives the hostname. When
 * the URL carries a mismatch sequence, the page also polls the daemon's
 * newest-mismatch state through the background so a resolution made in
 * the desktop app updates or clears this tab instead of leaving it stale. */
"use strict";

const api = globalThis.browser || globalThis.chrome;
const params = new URLSearchParams(location.search);

function param(name) {
  const v = params.get(name);
  return v === null ? "" : v;
}

const site = param("site");
const seq = param("seq");
const seqNum = Number(seq);
const POLL_MS = 700;
const STALE_STATUS =
  "This warning is out of date because another site or connection " +
  "replaced it. Go back and reload.";

let resolved = false;
let stopped = false;
let acting = false;
let pollTimer = null;
let pollInFlight = false;

function setStatus(text) {
  document.getElementById("mz-status").textContent = text;
}

function describe(ip, where) {
  const whereText = where ? " (" + where + ")" : "";
  return ip ? ip + whereText : "an unknown address" + whereText;
}

document.getElementById("mz-site").textContent = site || "This site";
document.getElementById("mz-seen").textContent =
  describe(param("seen_ip"), param("seen_where"));
document.getElementById("mz-now").textContent =
  describe(param("now_ip"), param("now_where"));

function stopPolling() {
  if (pollTimer !== null && typeof clearTimeout === "function")
    clearTimeout(pollTimer);
  pollTimer = null;
}

function schedulePoll() {
  if (resolved || stopped || acting || pollInFlight || seq === "" ||
      typeof setTimeout !== "function" || pollTimer !== null)
    return;
  pollTimer = setTimeout(() => {
    pollTimer = null;
    pollMismatch();
  }, POLL_MS);
}

/* Delivers one reply once across callback-style and promise-style browser
 * messaging APIs (some browsers fire both). */
function sendOnce(msg, onReply) {
  let finished = false;
  const doneOnce = (reply) => {
    if (finished) return;
    finished = true;
    onReply(reply);
  };
  let attempt;
  try {
    attempt = api.runtime.sendMessage(msg, doneOnce);
  } catch (err) {
    doneOnce(null);
    return;
  }
  if (attempt && typeof attempt.then === "function") {
    attempt.then(doneOnce, () => doneOnce(null));
  }
}

function resolveStale() {
  resolved = true;
  stopped = true;
  stopPolling();
  setStatus(STALE_STATUS);
}

function resolveCleared() {
  resolved = true;
  stopped = true;
  stopPolling();
  setStatus("This warning was cleared in the desktop app. " +
            "Go back and reload the site.");
}

function pollMismatch() {
  if (resolved || stopped || acting || pollInFlight || seq === "") return;
  pollInFlight = true;
  sendOnce({ mz: "mismatch-state" }, (reply) => {
    pollInFlight = false;
    if (resolved || stopped || acting) return;
    if (!reply || reply.ok !== 1) {
      schedulePoll();
      return;
    }
    const curSeq = Number(reply.seq);
    if (curSeq !== seqNum) {
      resolveStale();
      return;
    }
    const curSite = typeof reply.site === "string" ? reply.site : "";
    if (curSite !== "") {
      if (curSite !== site)
        resolveStale();
      else
        schedulePoll();
      return;
    }
    const outcome = typeof reply.outcome === "string" ? reply.outcome : "";
    if (outcome === "allow-once" || outcome === "remember" ||
        outcome === "resolved") {
      resolved = true;
      stopped = true;
      stopPolling();
      if (seq === "") {
        setStatus("Allowed in the desktop app. " +
                  "Go back to return to the site.");
      } else {
        setStatus("Allowed in the desktop app. Loading the site...");
        sendOnce({ mz: "interstitial-resume", site, seq }, (res) => {
          if (!res || res.ok !== 1) {
            setStatus("Allowed in the desktop app. " +
                      "Go back to return to the site.");
          }
        });
      }
    } else if (outcome === "block") {
      resolved = true;
      stopped = true;
      stopPolling();
      setStatus("Blocked in the desktop app.");
      location.href = "about:blank";
    } else {
      resolveCleared();
    }
  });
}

function sendAction(mode) {
  if (resolved || acting) return;
  const msg = { mz: "site-action", site, mode };
  acting = true;
  stopPolling();
  sendOnce(msg, (reply) => {
    acting = false;
    if (reply && reply.ok === 1) {
      stopped = true;
      stopPolling();
      if (mode === 2) {
        location.href = "about:blank";
      } else if (seq === "") {
        setStatus("Allowed. Go back to return to the site.");
      } else {
        setStatus("Allowed. Returning to the site...");
        sendOnce({ mz: "interstitial-resume", site, seq }, (res) => {
          if (!res || res.ok !== 1) {
            setStatus("Allowed. Go back to return to the site.");
          }
        });
      }
      return;
    }
    const reason = reply && typeof reply.error === "string"
      ? reply.error : "";
    if (reason === "no such mismatch") {
      setStatus(
        "The daemon refused that action: this warning is out of date. " +
        "The site was already allowed or remembered, or your connection " +
        "changed. Go back and reload the site.");
    } else if (reason === "history locked") {
      setStatus(
        "The daemon refused that action: site history is locked. " +
        "Unlock it in the desktop app and try again.");
    } else if (reason === "too many allowed sites") {
      setStatus(
        "The daemon refused that action: too many sites are allowed for " +
        "this visit. Choose Allow and remember or Block instead.");
    } else if (reason === "rule list is full" ||
               reason === "cannot save the block rule") {
      setStatus(
        "The daemon refused that action: the block rule could not be " +
        "saved. Check the Rules screen and try again.");
    } else {
      setStatus(
        "The daemon refused that action" +
        (reason ? " (" + reason + ")" : "") + ". " +
        "It may have expired; go back and reload the site.");
    }
    schedulePoll();
  });
}

document.getElementById("mz-back")
  .addEventListener("click", () => { history.back(); });
document.getElementById("mz-allow")
  .addEventListener("click", () => { sendAction(0); });
document.getElementById("mz-remember")
  .addEventListener("click", () => { sendAction(1); });
document.getElementById("mz-block")
  .addEventListener("click", () => { sendAction(2); });

if (seq !== "" && typeof setTimeout === "function")
  schedulePoll();
