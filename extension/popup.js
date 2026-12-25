/* Toolbar popup: reads the daemon's browser status and read-only site rules
 * through the background script. It never talks to the daemon directly and
 * never changes protection mode or rules. */
"use strict";

const api = globalThis.browser || globalThis.chrome;
const STATUS_TIMEOUT_MS = 6500;
const $ = (id) => document.getElementById(id);

const el = {
  app: $("app"),
  headerState: $("header-state"),
  tabMain: $("tab-main"),
  tabSites: $("tab-sites"),
  tabDetails: $("tab-details"),
  panelMain: $("panel-main"),
  panelSites: $("panel-sites"),
  panelDetails: $("panel-details"),
  state: $("state"),
  stateTitle: $("state-title"),
  stateDetail: $("state-detail"),
  mMode: $("m-mode"),
  mWebrtc: $("m-webrtc"),
  mLocation: $("m-location"),
  mIp: $("m-ip"),
  mProfile: $("m-profile"),
  rulesCount: $("rules-count"),
  ruleList: $("rule-list"),
  rulesEmpty: $("rules-empty"),
  warningCard: $("warning-card"),
  warningEmpty: $("warning-empty"),
  wSite: $("w-site"),
  wDetail: $("w-detail"),
  wSeen: $("w-seen"),
  wNow: $("w-now"),
  lastSeen: $("last-seen"),
  contexts: $("contexts"),
  visits: $("visits"),
  dIp: $("d-ip"),
  dFamily: $("d-family"),
  dTunnel: $("d-tunnel"),
  dProfile: $("d-profile"),
  dLocation: $("d-location"),
  dCoords: $("d-coords"),
  dTz: $("d-tz"),
  dTzMode: $("d-tz-mode"),
  dLocale: $("d-locale"),
  dWebrtc: $("d-webrtc"),
  dWebrtcDetail: $("d-webrtc-detail"),
  dApis: $("d-apis"),
  dApisDetail: $("d-apis-detail"),
  dExtVersion: $("d-ext-version"),
  dDaemonVersion: $("d-daemon-version"),
  refresh: $("refresh"),
};

const tabOrder = ["main", "sites", "details"];
const tabButtons = { main: el.tabMain, sites: el.tabSites, details: el.tabDetails };
const tabPanels = {
  main: el.panelMain,
  sites: el.panelSites,
  details: el.panelDetails,
};

let activeTab = "main";
let statusInFlight = false;
let sitesInFlight = false;
let sitesLoaded = false;

function viewFor(reply) {
  if (!reply || reply.ok !== 1) {
    return {
      tone: "danger",
      chip: "Unreachable",
      title: "Daemon unreachable",
      detail: "Start the desktop app or check that its daemon is running, then refresh",
    };
  }
  switch (reply.mode) {
    case 0:
      return {
        tone: "warn",
        chip: "Off",
        title: "Protection off",
        detail: "Open the desktop app, go to Browser, and choose Extension or Both to turn it on",
      };
    case 1:
      return {
        tone: "ok",
        chip: "Active",
        title: "Extension active",
        detail: "Page overrides and site reporting are on; hardened launches are off",
      };
    case 2:
      return {
        tone: "neutral",
        chip: "Hardened",
        title: "Hardened only",
        detail: "Extension overrides are suppressed; hardened launches carry the profile",
      };
    case 3:
      return {
        tone: "ok",
        chip: "Active",
        title: "Extension and hardened",
        detail: "Page overrides, site reporting and hardened browser launches are all on",
      };
    default:
      return {
        tone: "neutral",
        chip: "Unknown",
        title: "Status unknown",
        detail: "The daemon returned a browser mode this extension does not recognize",
      };
  }
}

function modeLabel(mode) {
  switch (mode) {
    case 0: return "Off";
    case 1: return "Extension";
    case 2: return "Hardened only";
    case 3: return "Extension + hardened";
    default: return "Unknown";
  }
}

function webrtcView(reply) {
  const w = reply && reply.webrtc;
  if (!w || w.available !== true) {
    return {
      short: "Unavailable",
      detail: "Privacy API not available in this browser",
    };
  }
  const control = typeof w.control === "string" ? w.control : "";
  const controlled = control === "controllable_by_this_extension" ||
    control === "controlled_by_this_extension";
  if (!controlled) {
    return {
      short: "Not controllable",
      detail: "Controlled outside the extension",
    };
  }
  if (reply.mode === 0) {
    return { short: "Not applied", detail: "Browser protection is off" };
  }
  if (w.value === "disable_non_proxied_udp") {
    return { short: "On", detail: "Non-proxied UDP disabled" };
  }
  const value = typeof w.value === "string" && w.value ? w.value : "default";
  return { short: "Off", detail: "Current policy: " + value };
}

function locationText(reply) {
  const parts = [];
  for (const key of ["city", "region", "country"]) {
    const value = reply && typeof reply[key] === "string"
      ? reply[key].trim() : "";
    if (value && !parts.includes(value)) parts.push(value);
  }
  return parts.join(", ");
}

function tzView(reply) {
  const mode = typeof reply.tz_mode === "string" ? reply.tz_mode : "";
  const tz = typeof reply.tz === "string" ? reply.tz : "";
  if (mode === "system") {
    return { value: "System timezone", detail: "Profile mode: system" };
  }
  if (tz) {
    const detail = mode === "custom" ? "Custom profile zone"
      : mode === "follow-ip" ? "Follows current IP"
      : "Resolved override";
    return { value: tz, detail };
  }
  if (mode === "follow-ip") {
    return { value: "Follow IP zone", detail: "No geo timezone available" };
  }
  return { value: "System timezone", detail: "No profile override" };
}

function apisView(mode) {
  if (mode === 0) {
    return { value: "None", detail: "Browser protection is off" };
  }
  if (mode === 2) {
    return {
      value: "None in extension",
      detail: "Hardened-only mode suppresses extension overrides",
    };
  }
  if (mode === 1 || mode === 3) {
    return {
      value: "Enabled",
      detail: "Geolocation, time, language, screen, canvas/audio, Accept-Language",
    };
  }
  return { value: "Unknown", detail: "Browser mode not recognized" };
}

function formatCount(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return "—";
  return String(Math.floor(n));
}

function formatLastSeen(value, nowSec) {
  const seen = Number(value);
  if (!Number.isFinite(seen) || seen <= 0) return "No contact yet";
  const diff = Math.max(0, Math.floor(nowSec - seen));
  if (diff < 5) return "Last contact just now";
  if (diff < 60) return "Last contact " + diff + " s ago";
  const mins = Math.floor(diff / 60);
  if (mins < 60) return "Last contact " + mins + " min ago";
  const hours = Math.floor(mins / 60);
  if (hours < 24) return "Last contact " + hours + " h ago";
  return "Last contact " + Math.floor(hours / 24) + " d ago";
}

function describeAddress(ip, where) {
  const host = typeof ip === "string" ? ip : "";
  const place = typeof where === "string" && where ? " (" + where + ")" : "";
  return (host || "Unknown address") + place;
}

function parseRules(text) {
  if (typeof text !== "string") return [];
  const items = [];
  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const parts = line.split("|");
    if (parts.length < 3) continue;
    const match = parts[0];
    const pattern = parts[1];
    const action = parts[2];
    const target = parts[3] || "";
    const kind = match === "domain" ? "Domain"
      : match === "cgroup" ? "Cgroup" : "Site";
    let actionText = action;
    if (action === "profile") actionText = "Profile " + (target || "—");
    else if (action === "ip") actionText = "IP " + (target || "—");
    else if (action === "block") actionText = "Block";
    else if (action === "direct") actionText = "Direct";
    items.push({ pattern, kind, actionText });
  }
  return items;
}

function updateBusy() {
  const busy = statusInFlight || sitesInFlight;
  el.app.setAttribute("aria-busy", busy ? "true" : "false");
  el.refresh.disabled = busy;
  el.refresh.textContent = busy ? "Checking" : "Refresh";
}

function renderLoading() {
  el.headerState.textContent = "Checking";
  el.headerState.dataset.tone = "muted";
  el.state.dataset.tone = "muted";
  el.stateTitle.textContent = "Checking connection";
  el.stateDetail.textContent =
    "Contacting the local daemon through the native host";
  el.mMode.textContent = "—";
  el.mWebrtc.textContent = "—";
  el.mLocation.textContent = "—";
  el.mIp.textContent = "—";
  el.mProfile.textContent = "—";
  el.lastSeen.textContent = "Contact pending";
  el.contexts.textContent = "—";
  el.visits.textContent = "—";
  el.dIp.textContent = "—";
  el.dFamily.textContent = "—";
  el.dTunnel.textContent = "—";
  el.dProfile.textContent = "—";
  el.dLocation.textContent = "—";
  el.dCoords.textContent = "—";
  el.dTz.textContent = "—";
  el.dTzMode.textContent = "—";
  el.dLocale.textContent = "—";
  el.dWebrtc.textContent = "—";
  el.dWebrtcDetail.textContent = "";
  el.dApis.textContent = "—";
  el.dApisDetail.textContent = "";
  el.dDaemonVersion.textContent = "—";
}

function renderUnreachable() {
  el.mMode.textContent = "—";
  el.mWebrtc.textContent = "—";
  el.mLocation.textContent = "—";
  el.mIp.textContent = "—";
  el.mProfile.textContent = "—";
  el.lastSeen.textContent = "Last contact unavailable";
  el.contexts.textContent = "—";
  el.visits.textContent = "—";
  el.dIp.textContent = "—";
  el.dFamily.textContent = "—";
  el.dTunnel.textContent = "—";
  el.dProfile.textContent = "—";
  el.dLocation.textContent = "—";
  el.dCoords.textContent = "—";
  el.dTz.textContent = "—";
  el.dTzMode.textContent = "—";
  el.dLocale.textContent = "—";
  el.dWebrtc.textContent = "—";
  el.dWebrtcDetail.textContent = "";
  el.dApis.textContent = "—";
  el.dApisDetail.textContent = "";
  el.dDaemonVersion.textContent = "Unreachable";
}

function renderStatus(reply) {
  const view = viewFor(reply);
  el.headerState.textContent = view.chip;
  el.headerState.dataset.tone = view.tone;
  el.state.dataset.tone = view.tone;
  el.stateTitle.textContent = view.title;
  el.stateDetail.textContent = view.detail;

  if (!reply || reply.ok !== 1) {
    renderUnreachable();
    return;
  }

  const w = webrtcView(reply);
  const location = locationText(reply) || "Not available";
  const ip = reply.ip || "No public IP yet";
  const profile = reply.profile || "None";
  const tz = tzView(reply);
  const apis = apisView(reply.mode);

  el.mMode.textContent = modeLabel(reply.mode);
  el.mWebrtc.textContent = w.short;
  el.mLocation.textContent = location;
  el.mIp.textContent = ip;
  el.mProfile.textContent = profile;

  el.lastSeen.textContent = formatLastSeen(
    reply.last_seen, Math.floor(Date.now() / 1000));
  el.contexts.textContent = formatCount(reply.contexts);
  el.visits.textContent = formatCount(reply.visits);

  el.dIp.textContent = ip;
  el.dFamily.textContent = reply.family === 4 ? "IPv4"
    : reply.family === 6 ? "IPv6" : "Unknown";
  el.dTunnel.textContent = reply.tunnel ? "Present" : "None";
  el.dProfile.textContent = profile;
  el.dLocation.textContent = location;
  el.dCoords.textContent = reply.lat && reply.lon
    ? reply.lat + ", " + reply.lon : "Not available";
  el.dTz.textContent = tz.value;
  el.dTzMode.textContent = tz.detail;
  el.dLocale.textContent = reply.locale || "System language";
  el.dWebrtc.textContent = w.short;
  el.dWebrtcDetail.textContent = w.detail;
  el.dApis.textContent = apis.value;
  el.dApisDetail.textContent = apis.detail;
  el.dDaemonVersion.textContent = reply.version || "Unknown";
}

function renderSitesLoading() {
  el.rulesCount.textContent = "";
  el.ruleList.replaceChildren();
  el.rulesEmpty.textContent = "Loading site rules";
  el.rulesEmpty.hidden = false;
  el.warningCard.hidden = true;
  el.warningEmpty.textContent = "Checking pending warnings";
  el.warningEmpty.hidden = false;
}

function renderSites(rulesReply, mismatchReply) {
  el.ruleList.replaceChildren();
  let items = null;
  if (rulesReply && rulesReply.ok === 1) {
    items = parseRules(rulesReply.rules);
    const count = Number(rulesReply.count);
    if (Number.isFinite(count) && count >= 0) {
      el.rulesCount.textContent =
        count + (count === 1 ? " rule" : " rules");
    } else {
      el.rulesCount.textContent =
        items.length + (items.length === 1 ? " rule" : " rules");
    }
  } else {
    el.rulesCount.textContent = "";
  }

  if (!items) {
    el.rulesEmpty.textContent = "Could not read site rules from the daemon";
    el.rulesEmpty.hidden = false;
  } else if (items.length === 0) {
    el.rulesEmpty.textContent =
      "No rules configured. Rules are edited in the desktop app.";
    el.rulesEmpty.hidden = false;
  } else {
    el.rulesEmpty.hidden = true;
    for (const item of items) {
      const li = document.createElement("li");
      li.className = "rule";
      const main = document.createElement("div");
      main.className = "rule-main";
      const pattern = document.createElement("span");
      pattern.className = "rule-pattern";
      pattern.textContent = item.pattern;
      const meta = document.createElement("span");
      meta.className = "rule-meta";
      meta.textContent = item.kind;
      main.appendChild(pattern);
      main.appendChild(meta);
      const action = document.createElement("span");
      action.className = "rule-action";
      action.textContent = item.actionText;
      li.appendChild(main);
      li.appendChild(action);
      el.ruleList.appendChild(li);
    }
  }

  if (mismatchReply && mismatchReply.ok === 1 &&
      typeof mismatchReply.site === "string" && mismatchReply.site) {
    el.warningCard.hidden = false;
    el.warningEmpty.hidden = true;
    el.wSite.textContent = mismatchReply.site;
    el.wDetail.textContent =
      "Remembered address differs from the current one";
    el.wSeen.textContent =
      describeAddress(mismatchReply.seen_ip, mismatchReply.seen_where);
    el.wNow.textContent =
      describeAddress(mismatchReply.now_ip, mismatchReply.now_where);
  } else if (!mismatchReply || mismatchReply.ok !== 1) {
    el.warningCard.hidden = true;
    el.warningEmpty.hidden = false;
    el.warningEmpty.textContent =
      "Could not read pending site warnings";
  } else {
    el.warningCard.hidden = true;
    el.warningEmpty.hidden = false;
    el.warningEmpty.textContent = "No pending site warnings";
  }
}

function requestMessage(msg) {
  return new Promise((resolve) => {
    let settled = false;
    let timer = null;
    const finish = (reply) => {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      resolve(reply);
    };
    timer = setTimeout(() => finish(null), STATUS_TIMEOUT_MS);
    let attempt;
    try {
      attempt = api.runtime.sendMessage(msg, finish);
    } catch (err) {
      finish(null);
      return;
    }
    if (attempt && typeof attempt.then === "function") {
      attempt.then(finish, () => finish(null));
    }
  });
}

function loadStatus(initial) {
  if (statusInFlight) return;
  statusInFlight = true;
  updateBusy();
  if (initial) renderLoading();
  requestMessage({ mz: "popup-status" }).then((reply) => {
    renderStatus(reply);
    statusInFlight = false;
    updateBusy();
  });
}

function loadSites() {
  if (sitesInFlight) return;
  sitesInFlight = true;
  updateBusy();
  renderSitesLoading();
  Promise.all([
    requestMessage({ mz: "popup-rules" }),
    requestMessage({ mz: "mismatch-state" }),
  ]).then(([rulesReply, mismatchReply]) => {
    renderSites(rulesReply, mismatchReply);
    sitesLoaded = true;
    sitesInFlight = false;
    updateBusy();
  });
}

function selectTab(key, focus) {
  activeTab = key;
  for (const name of tabOrder) {
    const selected = name === key;
    const button = tabButtons[name];
    button.setAttribute("aria-selected", selected ? "true" : "false");
    button.tabIndex = selected ? 0 : -1;
    tabPanels[name].hidden = !selected;
    if (selected && focus && typeof button.focus === "function")
      button.focus();
  }
  if (key === "sites" && !sitesLoaded && !sitesInFlight)
    loadSites();
}

function refreshCurrent() {
  if (statusInFlight) return;
  loadStatus(false);
  if (activeTab === "sites")
    loadSites();
}

function initVersion() {
  try {
    const manifest = api.runtime.getManifest();
    if (manifest && typeof manifest.version === "string" && manifest.version)
      el.dExtVersion.textContent = manifest.version;
  } catch (err) {
    /* version is optional chrome; the popup still works without it */
  }
}

for (const name of tabOrder) {
  tabButtons[name].addEventListener("click", () => selectTab(name, false));
  tabButtons[name].addEventListener("keydown", (event) => {
    const key = event && event.key;
    if (key !== "ArrowLeft" && key !== "ArrowRight" &&
        key !== "Home" && key !== "End") return;
    if (typeof event.preventDefault === "function") event.preventDefault();
    let index = tabOrder.indexOf(activeTab);
    if (key === "ArrowLeft")
      index = (index + tabOrder.length - 1) % tabOrder.length;
    else if (key === "ArrowRight")
      index = (index + 1) % tabOrder.length;
    else if (key === "Home")
      index = 0;
    else
      index = tabOrder.length - 1;
    selectTab(tabOrder[index], true);
  });
}

initVersion();
el.refresh.addEventListener("click", refreshCurrent);
loadStatus(true);
