/* Interstitial page logic (M10.4). Shows the descriptive mismatch
 * warning and offers the four daemon actions. All values come from the
 * daemon via URL parameters set by the background script, and are only
 * ever inserted as textContent. The original page URL is transient (tab
 * URL only); the daemon itself only ever receives the hostname. */
"use strict";

const api = globalThis.browser || globalThis.chrome;
const params = new URLSearchParams(location.search);

function param(name) {
  const v = params.get(name);
  return v === null ? "" : v;
}

const site = param("site");
const targetUrl = param("url");

function describe(ip, where) {
  const whereText = where ? " (" + where + ")" : "";
  return ip ? ip + whereText : "an unknown address" + whereText;
}

document.getElementById("mz-site").textContent = site || "This site";
document.getElementById("mz-seen").textContent =
  describe(param("seen_ip"), param("seen_where"));
document.getElementById("mz-now").textContent =
  describe(param("now_ip"), param("now_where"));

function sendAction(mode) {
  const status = document.getElementById("mz-status");
  const msg = { mz: "site-action", site, mode };
  const done = (reply) => {
    if (reply && reply.ok === 1) {
      if (mode === 2) {
        location.href = "about:blank";
      } else if (targetUrl) {
        location.href = targetUrl;
      } else {
        status.textContent = "Allowed. Go back to return to the site.";
      }
    } else {
      const reason = reply && typeof reply.error === "string"
        ? reply.error : "";
      if (reason === "no such mismatch") {
        status.textContent =
          "The daemon refused that action: this warning is out of date. " +
          "The site was already allowed or remembered, or your connection " +
          "changed. Go back and reload the site.";
      } else if (reason === "history locked") {
        status.textContent =
          "The daemon refused that action: site history is locked. " +
          "Unlock it in the desktop app and try again.";
      } else if (reason === "too many allowed sites") {
        status.textContent =
          "The daemon refused that action: too many sites are allowed for " +
          "this visit. Choose Allow and remember or Block instead.";
      } else if (reason === "rule list is full" ||
                 reason === "cannot save the block rule") {
        status.textContent =
          "The daemon refused that action: the block rule could not be " +
          "saved. Check the Rules screen and try again.";
      } else {
        status.textContent =
          "The daemon refused that action" +
          (reason ? " (" + reason + ")" : "") + ". " +
          "It may have expired; go back and reload the site.";
      }
    }
  };
  let finished = false;
  const doneOnce = (reply) => {
    if (finished) return;
    finished = true;
    done(reply);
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

document.getElementById("mz-back")
  .addEventListener("click", () => { history.back(); });
document.getElementById("mz-allow")
  .addEventListener("click", () => { sendAction(0); });
document.getElementById("mz-remember")
  .addEventListener("click", () => { sendAction(1); });
document.getElementById("mz-block")
  .addEventListener("click", () => { sendAction(2); });
