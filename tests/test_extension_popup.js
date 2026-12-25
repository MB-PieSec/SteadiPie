/* Toolbar popup and background status relay: runs the real popup.js and
 * background.js.in in Node vm sandboxes with stubbed DOM/browser APIs and
 * checks the three-tab UI, refresh flow, native relay and badge updates. */
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

let failures = 0;
function check(cond, label) {
  if (!cond) {
    failures++;
    console.error(`FAIL: ${label}`);
  }
}

const root = path.join(__dirname, "..", "extension");
const extFile = (name) => fs.readFileSync(path.join(root, name), "utf8");
const tick = () => new Promise((resolve) => setTimeout(resolve, 20));

function makeElement(id, initial) {
  const opts = initial || {};
  const listeners = {};
  return {
    id,
    textContent: "",
    className: "",
    disabled: false,
    hidden: !!opts.hidden,
    tabIndex: opts.tabIndex === undefined ? 0 : opts.tabIndex,
    dataset: {},
    attrs: Object.assign({}, opts.attrs || {}),
    children: [],
    listeners,
    setAttribute(name, value) { this.attrs[name] = String(value); },
    addEventListener(type, fn) {
      if (!listeners[type]) listeners[type] = [];
      listeners[type].push(fn);
    },
    dispatch(type, event) {
      for (const fn of listeners[type] || []) fn(event || {});
    },
    click() { this.dispatch("click", {}); },
    appendChild(child) { this.children.push(child); return child; },
    replaceChildren(...nodes) { this.children = nodes.slice(); },
    focus() { this.focused = true; },
  };
}

const POPUP_IDS = [
  "app", "header-state",
  "tab-main", "tab-sites", "tab-details",
  "panel-main", "panel-sites", "panel-details",
  "state", "state-title", "state-detail",
  "m-mode", "m-webrtc", "m-location", "m-ip", "m-profile",
  "rules-count", "rule-list", "rules-empty",
  "warning-card", "warning-empty", "w-site", "w-detail", "w-seen", "w-now",
  "last-seen", "contexts", "visits",
  "d-ip", "d-family", "d-tunnel", "d-profile",
  "d-location", "d-coords", "d-tz", "d-tz-mode", "d-locale",
  "d-webrtc", "d-webrtc-detail", "d-apis", "d-apis-detail",
  "d-ext-version", "d-daemon-version", "refresh",
];

function makePopupHarness(options) {
  const opts = options || {};
  const elements = {};
  for (const id of POPUP_IDS) {
    let initial = {};
    if (id === "tab-sites" || id === "tab-details") {
      initial = { tabIndex: -1, attrs: { "aria-selected": "false" } };
    } else if (id === "tab-main") {
      initial = { tabIndex: 0, attrs: { "aria-selected": "true" } };
    } else if (id === "panel-sites" || id === "panel-details" ||
               id === "warning-card") {
      initial = { hidden: true };
    }
    elements[id] = makeElement(id, initial);
  }
  const sent = [];
  const warnings = [];
  const pending = [];
  const sandbox = {
    setTimeout, clearTimeout,
    console: {
      warn: (...args) => warnings.push(args.join(" ")),
      log: () => {},
      error: (...args) => warnings.push(args.join(" ")),
    },
    document: {
      getElementById: (id) => elements[id] || null,
      createElement: (tag) => makeElement(tag),
    },
    chrome: {
      runtime: {
        getManifest: () => ({ name: "SteadiPie", version: "0.2.7" }),
        sendMessage: (msg, cb) => {
          sent.push(msg);
          if (opts.promiseStyle) {
            const reply = opts.respond ? opts.respond(msg) : null;
            return Promise.resolve(reply);
          }
          pending.push({ msg, cb });
          return undefined;
        },
      },
    },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("popup.js"), sandbox, { filename: "popup.js" });
  return {
    elements, sent, warnings,
    pendingCount: () => pending.length,
    reply: (mz, value) => {
      const matching = pending.filter((p) => p.msg.mz === mz);
      let count = 0;
      for (const p of matching) {
        pending.splice(pending.indexOf(p), 1);
        p.cb(value);
        count++;
      }
      return count;
    },
  };
}

function statusReply(overrides) {
  return Object.assign({
    id: 34, ok: 1, mode: 3,
    last_seen: Math.floor(Date.now() / 1000) - 125,
    contexts: 42, visits: 17,
    version: "0.2.7",
    ip: "203.0.113.7", family: 4, tunnel: 1,
    country: "DE", region: "Berlin", city: "Berlin",
    timezone: "Europe/Berlin", lat: "52.5200", lon: "13.4050",
    profile: "home", tz: "Europe/Berlin", tz_mode: "follow-ip",
    locale: "de_DE.UTF-8",
    webrtc: {
      available: true,
      value: "disable_non_proxied_udp",
      control: "controlled_by_this_extension",
    },
  }, overrides || {});
}

function makeBackgroundHarness() {
  const actionCalls = [];
  const warnings = [];
  const posted = [];
  let messageListener = null;
  let statusReplyValue = {
    id: 34, ok: 1, mode: 3, last_seen: 0, contexts: 0, visits: 0,
    version: "0.2.7", ip: "203.0.113.7", family: 4, tunnel: 1,
    country: "DE", region: "Berlin", city: "Berlin",
    timezone: "Europe/Berlin", lat: "52.5200", lon: "13.4050",
    profile: "home", tz: "Europe/Berlin", tz_mode: "follow-ip",
    locale: "de_DE.UTF-8",
  };
  let rulesReplyValue = {
    id: 12, ok: 1, count: 1, rules: "site|bank.example|profile|home\n",
  };
  let webrtcState = {
    value: "disable_non_proxied_udp",
    levelOfControl: "controlled_by_this_extension",
  };
  const runtime = {
    onInstalled: { addListener: () => {} },
    onStartup: { addListener: () => {} },
    onMessage: { addListener: (fn) => { messageListener = fn; } },
    getManifest: () => ({ name: "SteadiPie", version: "0.2.7" }),
    connectNative: () => {
      const p = {
        postMessage: (msg) => {
          posted.push(msg);
          setTimeout(() => {
            if (!p.onMsg) return;
            let reply;
            if (msg.cmd === "rules") {
              reply = Object.assign({ id: msg.id }, rulesReplyValue,
                                    { id: msg.id });
            } else {
              reply = Object.assign({ id: msg.id }, statusReplyValue,
                                    { id: msg.id });
            }
            p.onMsg(reply);
          }, 0);
        },
        disconnect: () => {},
        onMessage: { addListener: (fn) => { p.onMsg = fn; } },
        onDisconnect: { addListener: (fn) => { p.onDisc = fn; } },
      };
      return p;
    },
  };
  const action = {
    setBadgeText: (arg) => actionCalls.push(["text", arg.text]),
    setBadgeBackgroundColor: (arg) => actionCalls.push(["color", arg.color]),
    setTitle: (arg) => actionCalls.push(["title", arg.title]),
  };
  const sandbox = {
    setTimeout, clearTimeout,
    console: {
      warn: (...args) => warnings.push(args.join(" ")),
      log: () => {},
      error: (...args) => warnings.push(args.join(" ")),
    },
    chrome: {
      privacy: { network: { webRTCIPHandlingPolicy: {
        get: async () => webrtcState,
        set: async () => {},
      } } },
      action,
      runtime,
    },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("background.js.in"), sandbox,
                  { filename: "background.js" });
  return {
    actionCalls, warnings, posted,
    setStatus: (reply) => { statusReplyValue = reply; },
    setRules: (reply) => { rulesReplyValue = reply; },
    setWebrtc: (state) => { webrtcState = state; },
    listener: () => messageListener,
  };
}

(async () => {
  // Initial loading state, then a rich active status across the tabs.
  {
    const popup = makePopupHarness();
    check(popup.sent.length === 1 &&
          popup.sent[0].mz === "popup-status",
          `popup: initial message wrong: ${JSON.stringify(popup.sent)}`);
    check(popup.elements.app.attrs["aria-busy"] === "true",
          "popup: initial aria-busy not set");
    check(popup.elements.refresh.disabled,
          "popup: refresh not disabled while loading");
    check(popup.elements["header-state"].textContent === "Checking" &&
          popup.elements["header-state"].dataset.tone === "muted",
          "popup: loading header chip wrong");
    check(popup.elements["state-title"].textContent === "Checking connection",
          `popup: loading title wrong: ` +
          `${popup.elements["state-title"].textContent}`);
    popup.reply("popup-status", statusReply());
    await tick();

    check(popup.elements["header-state"].textContent === "Active" &&
          popup.elements["header-state"].dataset.tone === "ok",
          `popup: active header chip wrong: ` +
          `${popup.elements["header-state"].textContent}`);
    check(popup.elements["state-title"].textContent ===
          "Extension and hardened",
          `popup: mode 3 title wrong: ` +
          `${popup.elements["state-title"].textContent}`);
    check(popup.elements.state.dataset.tone === "ok",
          `popup: mode 3 tone wrong: ${popup.elements.state.dataset.tone}`);
    check(popup.elements["m-mode"].textContent === "Extension + hardened",
          `popup: mode label wrong: ${popup.elements["m-mode"].textContent}`);
    check(popup.elements["m-webrtc"].textContent === "On",
          `popup: webrtc row wrong: ${popup.elements["m-webrtc"].textContent}`);
    check(popup.elements["m-location"].textContent === "Berlin, DE",
          `popup: location wrong: ${popup.elements["m-location"].textContent}`);
    check(popup.elements["m-ip"].textContent === "203.0.113.7" &&
          popup.elements["m-profile"].textContent === "home",
          "popup: identity rows wrong");
    check(popup.elements["d-family"].textContent === "IPv4" &&
          popup.elements["d-tunnel"].textContent === "Present",
          "popup: detail connection rows wrong");
    check(popup.elements["d-tz"].textContent === "Europe/Berlin" &&
          popup.elements["d-tz-mode"].textContent === "Follows current IP" &&
          popup.elements["d-locale"].textContent === "de_DE.UTF-8",
          "popup: detail time/locale rows wrong");
    check(popup.elements["d-coords"].textContent === "52.5200, 13.4050",
          `popup: coords wrong: ${popup.elements["d-coords"].textContent}`);
    check(popup.elements["d-webrtc"].textContent === "On" &&
          popup.elements["d-webrtc-detail"].textContent ===
          "Non-proxied UDP disabled",
          "popup: detail webrtc rows wrong");
    check(popup.elements["d-apis"].textContent === "Enabled" &&
          popup.elements["d-apis-detail"].textContent.includes("Geolocation"),
          "popup: detail overridden APIs wrong");
    check(popup.elements["d-ext-version"].textContent === "0.2.7" &&
          popup.elements["d-daemon-version"].textContent === "0.2.7",
          "popup: versions wrong");
    check(popup.elements.contexts.textContent === "42" &&
          popup.elements.visits.textContent === "17" &&
          popup.elements["last-seen"].textContent.includes("2 min ago"),
          "popup: activity rows wrong");
    check(popup.elements.refresh.disabled === false &&
          popup.elements.refresh.textContent === "Refresh" &&
          popup.elements.app.attrs["aria-busy"] === "false",
          "popup: not reset after reply");
    check(popup.elements["panel-main"].hidden === false &&
          popup.elements["panel-sites"].hidden === true &&
          popup.elements["panel-details"].hidden === true,
          "popup: initial tab panels wrong");

    // Sites tab fetches rules + mismatch state and renders them safely.
    popup.elements["tab-sites"].click();
    check(popup.elements["panel-main"].hidden === true &&
          popup.elements["panel-sites"].hidden === false &&
          popup.elements["tab-sites"].attrs["aria-selected"] === "true" &&
          popup.elements["tab-main"].attrs["aria-selected"] === "false",
          "popup: Sites tab switch did not update tabs");
    check(popup.sent.some((m) => m.mz === "popup-rules") &&
          popup.sent.some((m) => m.mz === "mismatch-state"),
          `popup: Sites tab did not request data: ${JSON.stringify(popup.sent)}`);
    check(popup.elements["rules-empty"].textContent === "Loading site rules" &&
          popup.elements["warning-empty"].textContent ===
          "Checking pending warnings",
          "popup: Sites loading state wrong");
    popup.reply("popup-rules", {
      id: 12, ok: 1, count: 2,
      rules: "site|bank.example|profile|home\n" +
             "domain|*.example.org|block|\n",
    });
    popup.reply("mismatch-state", {
      id: 17, ok: 1, seq: 1, site: "bank.example",
      seen_ip: "203.0.113.7", seen_where: "Berlin, DE",
      now_ip: "198.51.100.4", now_where: "Paris, FR",
    });
    await tick();
    check(popup.elements["rules-count"].textContent === "2 rules",
          `popup: rules count wrong: ` +
          `${popup.elements["rules-count"].textContent}`);
    check(popup.elements["rule-list"].children.length === 2,
          `popup: rules list length wrong: ` +
          `${popup.elements["rule-list"].children.length}`);
    const firstRule = popup.elements["rule-list"].children[0];
    check(firstRule.children[0].children[0].textContent === "bank.example" &&
          firstRule.children[0].children[1].textContent === "Site" &&
          firstRule.children[1].textContent === "Profile home",
          "popup: first rule row wrong");
    const secondRule = popup.elements["rule-list"].children[1];
    check(secondRule.children[0].children[0].textContent === "*.example.org" &&
          secondRule.children[0].children[1].textContent === "Domain" &&
          secondRule.children[1].textContent === "Block",
          "popup: second rule row wrong");
    check(popup.elements["rules-empty"].hidden === true,
          "popup: rules empty still visible");
    check(popup.elements["warning-card"].hidden === false &&
          popup.elements["warning-empty"].hidden === true,
          "popup: pending warning card not shown");
    check(popup.elements["w-site"].textContent === "bank.example" &&
          popup.elements["w-seen"].textContent ===
          "203.0.113.7 (Berlin, DE)" &&
          popup.elements["w-now"].textContent ===
          "198.51.100.4 (Paris, FR)",
          "popup: warning fields wrong");

    // Refresh from a non-Sites tab refreshes only status.
    popup.elements["tab-details"].click();
    const before = popup.sent.length;
    popup.elements.refresh.click();
    check(popup.sent.length === before + 1 &&
          popup.sent[before].mz === "popup-status",
          "popup: details-tab refresh request wrong");
    check(popup.elements["panel-details"].hidden === false &&
          popup.elements["panel-sites"].hidden === true,
          "popup: Details tab switch wrong");
    popup.reply("popup-status", statusReply({ mode: 0 }));
    await tick();
    check(popup.elements["header-state"].textContent === "Off" &&
          popup.elements["state-title"].textContent === "Protection off",
          "popup: refresh did not update status");
  }

  // Mode, WebRTC, unreachable, unknown and promise-style states.
  for (const entry of [
    { mode: 0, chip: "Off", chipTone: "warn", title: "Protection off",
      tone: "warn", modeLabel: "Off", webrtc: "Not applied",
      apis: "None", apisDetail: "Browser protection is off" },
    { mode: 1, chip: "Active", chipTone: "ok", title: "Extension active",
      tone: "ok", modeLabel: "Extension", webrtc: "On",
      apis: "Enabled", apisDetail: "Geolocation" },
    { mode: 2, chip: "Hardened", chipTone: "neutral",
      title: "Hardened only", tone: "neutral",
      modeLabel: "Hardened only", webrtc: "On",
      apis: "None in extension",
      apisDetail: "Hardened-only mode suppresses extension overrides" },
    { mode: 9, chip: "Unknown", chipTone: "neutral",
      title: "Status unknown", tone: "neutral",
      modeLabel: "Unknown", webrtc: "On",
      apis: "Unknown", apisDetail: "Browser mode not recognized" },
  ]) {
    const popup = makePopupHarness();
    popup.reply("popup-status", statusReply({ mode: entry.mode }));
    await tick();
    check(popup.elements["header-state"].textContent === entry.chip,
          `popup: mode ${entry.mode} chip wrong: ` +
          `${popup.elements["header-state"].textContent}`);
    check(popup.elements["header-state"].dataset.tone === entry.chipTone,
          `popup: mode ${entry.mode} chip tone wrong`);
    check(popup.elements["state-title"].textContent === entry.title,
          `popup: mode ${entry.mode} title wrong: ` +
          `${popup.elements["state-title"].textContent}`);
    check(popup.elements.state.dataset.tone === entry.tone,
          `popup: mode ${entry.mode} tone wrong`);
    check(popup.elements["m-mode"].textContent === entry.modeLabel,
          `popup: mode ${entry.mode} label wrong: ` +
          `${popup.elements["m-mode"].textContent}`);
    check(popup.elements["m-webrtc"].textContent === entry.webrtc,
          `popup: mode ${entry.mode} webrtc wrong: ` +
          `${popup.elements["m-webrtc"].textContent}`);
    check(popup.elements["d-apis"].textContent === entry.apis &&
          popup.elements["d-apis-detail"].textContent.includes(entry.apisDetail),
          `popup: mode ${entry.mode} APIs wrong`);
  }
  {
    const popup = makePopupHarness();
    popup.reply("popup-status", { id: 34, ok: 0 });
    await tick();
    check(popup.elements["header-state"].textContent === "Unreachable" &&
          popup.elements["header-state"].dataset.tone === "danger",
          "popup: unreachable header wrong");
    check(popup.elements["state-title"].textContent ===
          "Daemon unreachable" &&
          popup.elements.state.dataset.tone === "danger",
          "popup: unreachable state wrong");
    check(popup.elements.contexts.textContent === "—" &&
          popup.elements.visits.textContent === "—" &&
          popup.elements["last-seen"].textContent ===
          "Last contact unavailable" &&
          popup.elements["d-daemon-version"].textContent === "Unreachable",
          "popup: unreachable placeholders wrong");
    check(popup.elements.refresh.disabled === false,
          "popup: refresh disabled after unreachable");
  }
  {
    const popup = makePopupHarness();
    popup.reply("popup-status", statusReply({
      webrtc: {
        available: true, value: "default",
        control: "controlled_by_other_extensions",
      },
    }));
    await tick();
    check(popup.elements["m-webrtc"].textContent === "Not controllable" &&
          popup.elements["d-webrtc-detail"].textContent ===
          "Controlled outside the extension",
          "popup: non-controllable WebRTC mapping wrong");
  }
  {
    const popup = makePopupHarness();
    popup.reply("popup-status", statusReply({
      webrtc: { available: false, value: "", control: "" },
    }));
    await tick();
    check(popup.elements["m-webrtc"].textContent === "Unavailable",
          "popup: unavailable WebRTC mapping wrong");
  }
  {
    const popup = makePopupHarness({
      promiseStyle: true,
      respond: (msg) => msg.mz === "popup-status"
        ? statusReply({ last_seen: 0, contexts: 0, visits: 0 })
        : null,
    });
    await tick();
    check(popup.elements["state-title"].textContent ===
          "Extension and hardened",
          "popup: promise-style sendMessage did not render");
    check(popup.elements["last-seen"].textContent === "No contact yet",
          "popup: promise-style last-seen wrong");
  }

  // Sites empty and error states.
  {
    const popup = makePopupHarness();
    popup.reply("popup-status", statusReply());
    await tick();
    popup.elements["tab-sites"].click();
    popup.reply("popup-rules", { id: 12, ok: 1, count: 0, rules: "" });
    popup.reply("mismatch-state", { id: 17, ok: 1, seq: 0, site: "" });
    await tick();
    check(popup.elements["rules-empty"].textContent.includes("No rules") &&
          popup.elements["rules-empty"].hidden === false &&
          popup.elements["rule-list"].children.length === 0,
          "popup: empty rules state wrong");
    check(popup.elements["warning-card"].hidden === true &&
          popup.elements["warning-empty"].textContent ===
          "No pending site warnings",
          "popup: no-warning state wrong");
  }
  {
    const popup = makePopupHarness();
    popup.reply("popup-status", statusReply());
    await tick();
    popup.elements["tab-sites"].click();
    popup.reply("popup-rules", { id: 12, ok: 0 });
    popup.reply("mismatch-state", { id: 17, ok: 0 });
    await tick();
    check(popup.elements["rules-empty"].textContent ===
          "Could not read site rules from the daemon" &&
          popup.elements["warning-empty"].textContent ===
          "Could not read pending site warnings",
          "popup: sites error state wrong");
  }
  {
    const popup = makePopupHarness();
    popup.reply("popup-status", statusReply());
    await tick();
    popup.elements["tab-main"].dispatch("keydown", {
      key: "ArrowRight",
      preventDefault: () => {},
    });
    await tick();
    check(popup.elements["tab-sites"].attrs["aria-selected"] === "true" &&
          popup.elements["panel-sites"].hidden === false &&
          popup.elements["tab-sites"].focused === true,
          "popup: keyboard tab navigation wrong");
    popup.reply("popup-rules", { id: 12, ok: 1, count: 0, rules: "" });
    popup.reply("mismatch-state", { id: 17, ok: 1, seq: 0, site: "" });
    await tick();
  }

  // Background relay: popup-status carries WebRTC state, popup-rules uses
  // the read-only rules command (id 12), and the badge follows status.
  {
    const bg = makeBackgroundHarness();
    await tick();
    bg.actionCalls.length = 0;
    bg.setStatus({
      id: 34, ok: 1, mode: 0, last_seen: 0, contexts: 0, visits: 0,
      version: "0.2.7", ip: "203.0.113.7", family: 4, tunnel: 0,
      country: "DE", region: "Berlin", city: "Berlin",
      timezone: "Europe/Berlin", lat: "52.5200", lon: "13.4050",
      profile: "home", tz: "Europe/Berlin", tz_mode: "follow-ip",
      locale: "de_DE.UTF-8",
    });
    const offReply = await bg.listener()(
      { mz: "popup-status" }, {}, () => {});
    check(offReply && offReply.ok === 1 && offReply.mode === 0 &&
          offReply.ip === "203.0.113.7" &&
          offReply.webrtc && offReply.webrtc.available === true &&
          offReply.webrtc.value === "disable_non_proxied_udp" &&
          offReply.webrtc.control === "controlled_by_this_extension",
          `background: popup-status reply wrong: ${JSON.stringify(offReply)}`);
    check(bg.actionCalls.some((c) => c[0] === "text" && c[1] === "OFF"),
          `background: off badge missing: ${JSON.stringify(bg.actionCalls)}`);
    check(bg.actionCalls.some((c) => c[0] === "title" &&
          c[1] === "SteadiPie — Browser protection off"),
          `background: off title wrong: ${JSON.stringify(bg.actionCalls)}`);

    const rules = await bg.listener()({ mz: "popup-rules" }, {}, () => {});
    check(rules && rules.ok === 1 && rules.id === 12 &&
          rules.rules.includes("bank.example"),
          `background: popup-rules reply wrong: ${JSON.stringify(rules)}`);
    check(bg.posted.some((m) => m.cmd === "rules" && m.id === 12),
          `background: rules command/id wrong: ${JSON.stringify(bg.posted)}`);
    check(bg.posted.every((m) => {
      const allowed = ["browser-context", "site-visit", "site-action",
                       "browser-status", "site-mismatches", "rules"];
      return allowed.includes(m.cmd);
    }), "background: unexpected native command posted");

    bg.actionCalls.length = 0;
    bg.setStatus({ id: 34, ok: 0 });
    const downReply = await bg.listener()(
      { mz: "popup-status" }, {}, () => {});
    check(downReply && downReply.ok === 0,
          `background: unreachable reply wrong: ${JSON.stringify(downReply)}`);
    check(bg.actionCalls.some((c) => c[0] === "text" && c[1] === "!"),
          `background: unreachable badge missing: ` +
          `${JSON.stringify(bg.actionCalls)}`);

    bg.actionCalls.length = 0;
    bg.setWebrtc({
      value: "disable_non_proxied_udp",
      levelOfControl: "controlled_by_this_extension",
    });
    bg.setStatus({
      id: 34, ok: 1, mode: 3, last_seen: 0, contexts: 0, visits: 0,
      version: "0.2.7", ip: "", family: 0, tunnel: 0,
      country: "", region: "", city: "", timezone: "", lat: "", lon: "",
      profile: "", tz: "", tz_mode: "", locale: "",
    });
    await bg.listener()({ mz: "popup-status" }, {}, () => {});
    check(bg.actionCalls.some((c) => c[0] === "text" && c[1] === ""),
          `background: active badge not cleared: ` +
          `${JSON.stringify(bg.actionCalls)}`);
    check(bg.actionCalls.some((c) => c[0] === "title" &&
          c[1] === "SteadiPie — Extension and hardened active"),
          `background: active title wrong: ${JSON.stringify(bg.actionCalls)}`);
  }

  // Manifests declare icons and the popup action for both browsers.
  for (const browser of ["chromium", "firefox"]) {
    const manifest = JSON.parse(extFile(`manifest.${browser}.json.in`));
    const action = manifest.action || {};
    check(action.default_popup === "popup.html",
          `${browser}: popup action missing`);
    for (const size of ["16", "32", "48", "128"]) {
      const rel = `icons/icon${size}.png`;
      check(manifest.icons && manifest.icons[size] === rel,
            `${browser}: manifest icons[${size}] wrong`);
      check(action.default_icon && action.default_icon[size] === rel,
            `${browser}: action.default_icon[${size}] wrong`);
    }
  }

  if (failures > 0) {
    console.error(`extension popup: ${failures} check(s) failed`);
    process.exit(1);
  }
  console.log("extension popup: all checks passed");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
