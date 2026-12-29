/* Hostname reporting + interstitial (M10.4): background visit relay and
 * tab redirect, site-action relay, content-script short-circuit on a
 * blocked visit, and the interstitial page's buttons. All with stubbed
 * browser APIs under Node vm. */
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
const tick = () => new Promise((resolve) => setTimeout(resolve, 30));
const extFile = (name) =>
  fs.readFileSync(path.join(__dirname, "..", "extension", name), "utf8");

let nativeReply = null;
let nativePosted = [];

function loadBackground(opts = {}) {
  const manifest = JSON.parse(extFile("manifest.chromium.json.in"));
  const hasHostAccess = Array.isArray(manifest.permissions) &&
    manifest.permissions.includes("declarativeNetRequestWithHostAccess");
  function openPort() {
    const p = {
      postMessage: (msg) => {
        nativePosted.push(msg);
        // Reply asynchronously like the real host would. Startup status
        // gets its own reply so its timeout timer always clears.
        const reply = msg.cmd === "browser-status"
          ? { id: 34, ok: 1, mode: 1 } : nativeReply;
        setTimeout(() => { if (p.onMsg) p.onMsg(reply); }, 0);
      },
      disconnect: () => {},
      onMessage: { addListener: (fn) => { p.onMsg = fn; } },
      onDisconnect: { addListener: (fn) => { p.onDisconnectFn = fn; } },
    };
    return p;
  }
  const updates = [];
  const dnrUpdates = [];
  let dnrRules = [];
  let messageListener = null;
  const sandbox = {
    setTimeout, clearTimeout,
    console: { warn: () => {}, log: () => {}, error: () => {} },
    chrome: {
      privacy: { network: { webRTCIPHandlingPolicy: {
        get: async () => ({ value: "disable_non_proxied_udp",
                            levelOfControl: "controlled_by_this_extension" }),
        set: async () => {},
      } } },
      tabs: { update: (tabId, update) => {
        updates.push([tabId, update]);
        if (opts.tabReject)
          return Promise.reject(new Error("tab closed during redirect"));
        return Promise.resolve();
      } },
      declarativeNetRequest: {
        getDynamicRules: async () => dnrRules,
        updateDynamicRules: async (arg) => {
          dnrUpdates.push(arg);
          let working = dnrRules.slice();
          for (const id of arg.removeRuleIds || []) {
            working = working.filter((r) => r.id !== id);
          }
          for (const r of arg.addRules || []) {
            if (working.some((x) => x.id === r.id))
              throw new Error(`duplicate rule id ${r.id}`);
            // Modelled on Brave/Chromium: modifyHeaders rules are silently
            // dropped unless the manifest has WithHostAccess.
            if (!hasHostAccess && r.action &&
                r.action.type === "modifyHeaders") {
              continue;
            }
            working.push(r);
          }
          dnrRules = working;
        },
      },
      runtime: {
        getURL: (p) => "chrome-extension://testext/" + p,
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: { addListener: (fn) => { messageListener = fn; } },
        connectNative: () => openPort(),
      },
    },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("background.js.in"), sandbox);
  return { messageListener: () => messageListener, updates, dnrUpdates,
           getDnrRules: () => dnrRules };
}

async function testBackground() {
  const { messageListener, updates, dnrUpdates, getDnrRules } =
    loadBackground();
  const listener = messageListener();
  check(typeof listener === "function", "bg: onMessage registered");

  // Blocked visit redirects the sender tab to the interstitial without
  // putting the original URL into the interstitial URL/history (VF-015).
  nativePosted = [];
  const originalUrl = "https://bank.example/login?token=secret&x=1";
  nativeReply = { id: 33, ok: 1, blocked: 1, checked: 1, site: "bank.example",
                  seq: 42,
                  seen_ip: "203.0.113.7", now_ip: "198.51.100.9",
                  seen_where: "Berlin, DE", now_where: "" };
  const responses = [];
  const ret = listener(
    { mz: "visit", host: "bank.example", url: originalUrl },
    { tab: { id: 7 } },
    (r) => responses.push(r));
  check(nativePosted.length === 1 && nativePosted[0].cmd === "site-visit" &&
        nativePosted[0].host === "bank.example" && nativePosted[0].id === 33,
        `bg: visit not forwarded: ${JSON.stringify(nativePosted)}`);
  await ret;
  await tick();
  const interstitial = updates[0] && updates[0][1] ? updates[0][1].url : "";
  check(updates.length === 1 && updates[0][0] === 7 &&
        interstitial.includes("interstitial.html?") &&
        interstitial.includes("site=bank.example") &&
        interstitial.includes("seq=42") &&
        interstitial.includes("seen_ip=203.0.113.7") &&
        !interstitial.includes("url=") &&
        !interstitial.includes("token=secret") &&
        !interstitial.includes("login") &&
        !interstitial.includes(encodeURIComponent(originalUrl)),
        `bg: interstitial URL leaked original URL: ${JSON.stringify(updates)}`);
  check(responses.length === 1 && responses[0].blocked === 1,
        "bg: visit reply not passed to content script");

  // Resume is only allowed for the matching tab + site + sequence, and
  // consumes the pending URL from background memory.
  {
    const before = updates.length;
    const wrongTab = await listener(
      { mz: "interstitial-resume", site: "bank.example", seq: 42 },
      { tab: { id: 8 } }, () => {});
    const wrongSite = await listener(
      { mz: "interstitial-resume", site: "other.example", seq: 42 },
      { tab: { id: 7 } }, () => {});
    const wrongSeq = await listener(
      { mz: "interstitial-resume", site: "bank.example", seq: 43 },
      { tab: { id: 7 } }, () => {});
    const noTab = await listener(
      { mz: "interstitial-resume", site: "bank.example", seq: 42 },
      {}, () => {});
    check(wrongTab.ok === 0 && wrongSite.ok === 0 && wrongSeq.ok === 0 &&
          noTab.ok === 0 && updates.length === before,
          `bg: bad resume was not refused: ${JSON.stringify(updates)}`);
    const resumed = await listener(
      { mz: "interstitial-resume", site: "bank.example", seq: 42 },
      { tab: { id: 7 } }, () => {});
    check(resumed.ok === 1 && updates.length === before + 1 &&
          updates[before][0] === 7 &&
          updates[before][1].url === originalUrl,
          `bg: resume did not restore original URL: ${JSON.stringify(updates)}`);
    const again = await listener(
      { mz: "interstitial-resume", site: "bank.example", seq: 42 },
      { tab: { id: 7 } }, () => {});
    check(again.ok === 0 && updates.length === before + 1,
          "bg: pending URL not consumed after resume");
  }

  // A second tab keeps its own pending URL keyed by tab id/sequence.
  {
    updates.length = 0;
    nativeReply = { id: 33, ok: 1, blocked: 1, checked: 1, site: "two.example",
                    seq: 9, seen_ip: "203.0.113.7", now_ip: "198.51.100.9" };
    await listener({ mz: "visit", host: "two.example",
                     url: "https://two.example/path?q=2" },
                   { tab: { id: 11 } }, () => {});
    updates.length = 0;
    const r = await listener(
      { mz: "interstitial-resume", site: "two.example", seq: 9 },
      { tab: { id: 11 } }, () => {});
    check(r.ok === 1 && updates.length === 1 &&
          updates[0][0] === 11 &&
          updates[0][1].url === "https://two.example/path?q=2",
          `bg: per-tab pending URL wrong: ${JSON.stringify(updates)}`);
  }

  // Unblocked visit: no redirect.
  updates.length = 0;
  nativeReply = { id: 33, ok: 1, blocked: 0, checked: 1 };
  await listener({ mz: "visit", host: "ok.example", url: "https://ok.example/" },
                 { tab: { id: 7 } }, () => {});
  await tick();
  check(updates.length === 0, "bg: unblocked visit redirected anyway");

  // Blocked but no sender tab (should not crash or redirect).
  nativeReply = { id: 33, ok: 1, blocked: 1, checked: 1, site: "x.example" };
  await listener({ mz: "visit", host: "x.example", url: "https://x.example/" },
                 {}, () => {});
  await tick();
  check(updates.length === 0, "bg: redirected without a tab");

  // Accept-Language header rule (M10.6): a context reply with a locale
  // installs one modifyHeaders dynamic rule for the host. Seed two stale
  // duplicates first (revision 4): reconciliation must remove ALL of
  // them and add back exactly one.
  getDnrRules().push(
    { id: 9001, priority: 1,
      action: { type: "modifyHeaders", requestHeaders: [
        { header: "Accept-Language", operation: "set", value: "fr-FR" }] },
      condition: { requestDomains: ["bank.example"] } },
    { id: 1, priority: 1,
      action: { type: "modifyHeaders", requestHeaders: [
        { header: "Accept-Language", operation: "set",
          value: "de-DE,de;q=0.9,en;q=0.8" }] },
      condition: { requestDomains: ["bank.example"] } });
  nativeReply = { id: 32, ok: 1, tz: "", locale: "de_DE.UTF-8" };
  await listener({ mz: "context", host: "bank.example" }, {}, () => {});
  await tick();
  check(dnrUpdates.length === 1 &&
        JSON.stringify([...dnrUpdates[0].removeRuleIds].sort((a, b) => a - b)) ===
          JSON.stringify([1, 9001]) &&
        dnrUpdates[0].addRules.length === 1 &&
        dnrUpdates[0].addRules[0].action.requestHeaders[0].value ===
          "de-DE,de;q=0.9,en;q=0.8" &&
        dnrUpdates[0].addRules[0].condition.requestDomains[0] ===
          "bank.example",
        `bg: Accept-Language rule wrong: ${JSON.stringify(dnrUpdates)}`);
  await listener({ mz: "context", host: "bank.example" }, {}, () => {});
  await tick();
  // Reinstall (remove+add, same id) on every context fetch: a rule
  // installed under a weaker permission must be re-added to take effect.
  check(dnrUpdates.length === 2 &&
        dnrUpdates[1].removeRuleIds.length === 1 &&
        dnrUpdates[1].addRules.length === 1 &&
        dnrUpdates[1].addRules[0].id === dnrUpdates[0].addRules[0].id,
        `bg: rule not reinstalled atomically: ${JSON.stringify(dnrUpdates)}`);
  check(getDnrRules().length === 1 &&
        getDnrRules()[0].action.requestHeaders[0].value ===
          "de-DE,de;q=0.9,en;q=0.8",
        `bg: stale duplicates survived: ${JSON.stringify(getDnrRules())}`);

  // BUG-066: browser mode off/hardened-only removes a seeded header rule
  // and installs nothing; extension/both modes install as before.
  {
    const dnrRuleFor = (id, host) => ({
      id, priority: 1,
      action: { type: "modifyHeaders", requestHeaders: [
        { header: "Accept-Language", operation: "set", value: "fr-FR" }] },
      condition: { requestDomains: [host] },
    });
    for (const [mode, host, id] of [[0, "off.example", 7101],
                                    [2, "hard.example", 7102]]) {
      getDnrRules().push(dnrRuleFor(id, host));
      const before = dnrUpdates.length;
      nativeReply = { id: 32, ok: 1, tz: "", locale: "de_DE.UTF-8", mode };
      await listener({ mz: "context", host }, {}, () => {});
      await tick();
      check(dnrUpdates.length === before + 1 &&
            JSON.stringify(dnrUpdates[before].removeRuleIds) ===
              JSON.stringify([id]) &&
            !dnrUpdates[before].addRules,
            `bg: mode ${mode} did not remove seeded rule: ` +
            JSON.stringify(dnrUpdates.slice(before)));
      check(!getDnrRules().some((r) =>
              r.condition.requestDomains.includes(host)),
            `bg: mode ${mode} left rule for ${host}`);
    }
    {
      const before = dnrUpdates.length;
      nativeReply = { id: 32, ok: 1, tz: "", locale: "de_DE.UTF-8", mode: 0 };
      await listener({ mz: "context", host: "off-new.example" }, {}, () => {});
      await tick();
      check(dnrUpdates.length === before,
            `bg: mode off installed rule for new host: ` +
            JSON.stringify(dnrUpdates.slice(before)));
    }
    for (const [mode, host] of [[1, "ext.example"], [3, "both.example"]]) {
      const before = dnrUpdates.length;
      nativeReply = { id: 32, ok: 1, tz: "", locale: "de_DE.UTF-8", mode };
      await listener({ mz: "context", host }, {}, () => {});
      await tick();
      check(dnrUpdates.length === before + 1 &&
            dnrUpdates[before].addRules &&
            dnrUpdates[before].addRules.length === 1 &&
            dnrUpdates[before].addRules[0].condition.requestDomains[0] ===
              host &&
            dnrUpdates[before].addRules[0].action.requestHeaders[0].value ===
              "de-DE,de;q=0.9,en;q=0.8",
            `bg: mode ${mode} did not install rule: ` +
            JSON.stringify(dnrUpdates.slice(before)));
    }
  }

  // Site-action relay (interstitial buttons).
  nativePosted = [];
  nativeReply = { id: 21, ok: 1 };
  const actionResponses = [];
  await listener({ mz: "site-action", site: "bank.example", mode: 1 }, {},
                 (r) => actionResponses.push(r));
  check(nativePosted.length === 1 && nativePosted[0].cmd === "site-action" &&
        nativePosted[0].site === "bank.example" && nativePosted[0].mode === 1 &&
        nativePosted[0].id === 21,
        `bg: site-action not forwarded: ${JSON.stringify(nativePosted)}`);
  check(actionResponses.length === 1 && actionResponses[0].ok === 1,
        "bg: site-action reply not passed through");

  // Interstitial state poll (two-way sync): site-mismatches is relayed
  // through the native host with its reply passed back.
  nativePosted = [];
  nativeReply = { id: 17, ok: 1, seq: 42, site: "", outcome: "allow-once" };
  const stateResponses = [];
  await listener({ mz: "mismatch-state" }, {},
                 (r) => stateResponses.push(r));
  check(nativePosted.length === 1 &&
        nativePosted[0].cmd === "site-mismatches" &&
        nativePosted[0].id === 17,
        `bg: mismatch-state not forwarded: ${JSON.stringify(nativePosted)}`);
  check(stateResponses.length === 1 && stateResponses[0].seq === 42 &&
        stateResponses[0].outcome === "allow-once",
        `bg: mismatch-state reply not passed through: ` +
        JSON.stringify(stateResponses));

  // Mode off must stop forwarding top-level visits (and therefore site
  // history reporting) after the background has learned mode 0.
  nativeReply = { id: 32, ok: 1, tz: "", locale: "de_DE.UTF-8", mode: 0 };
  await listener({ mz: "context", host: "off-visit.example" }, {}, () => {});
  await tick();
  nativePosted = [];
  const offVisit = await listener(
    { mz: "visit", host: "off-visit.example",
      url: "https://off-visit.example/" },
    { tab: { id: 12 } }, () => {});
  check(offVisit && offVisit.ok === 1 && offVisit.blocked === 0 &&
        nativePosted.length === 0,
        `bg: mode off forwarded visit: ${JSON.stringify(nativePosted)}`);
}

async function testContentBlocked() {
  const sent = [];
  const sandbox = {
    console: { warn: () => {}, log: () => {}, error: () => {} },
    setTimeout,
    location: { hostname: "bank.example",
                href: "https://bank.example/login" },
    document: {
      createElement: () => ({ textContent: "", remove: () => {} }),
      documentElement: { appendChild: () => {}, getAttribute: () => null },
      head: { appendChild: () => {} },
    },
    fetch: async () => { throw new Error("must not fetch when blocked"); },
    chrome: {
      runtime: {
        getURL: (p) => "chrome-extension://x/" + p,
        sendMessage: (msg, cb) => {
          sent.push(msg.mz);
          const reply = msg.mz === "visit"
            ? { id: 33, ok: 1, blocked: 1, checked: 1 }
            : { id: 32, ok: 1, tz: "Europe/Berlin" };
          if (cb) { cb(reply); return; }
          return Promise.resolve(reply); // MV3 promise style
        },
      },
    },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("content.js.in"), sandbox);
  await tick();
  check(JSON.stringify(sent) === JSON.stringify(["visit"]),
        `content: blocked visit should stop after visit, got ${JSON.stringify(sent)}`);
}

async function testContentAllowed() {
  const sent = [];
  const sandbox = {
    console: { warn: () => {}, log: () => {}, error: () => {} },
    setTimeout,
    location: { hostname: "bank.example",
                href: "https://bank.example/" },
    document: {
      createElement: () => ({ textContent: "", remove: () => {} }),
      documentElement: { appendChild: () => {}, getAttribute: () => "1" },
      head: { appendChild: () => {} },
    },
    fetch: async () => { throw new Error("MAIN path must not fetch"); },
    CustomEvent: class {
      constructor(type, init) { this.type = type; this.detail = init.detail; }
    },
    chrome: {
      runtime: {
        getURL: (p) => "chrome-extension://x/" + p,
        sendMessage: (msg, cb) => {
          sent.push(msg.mz);
          const reply = msg.mz === "visit"
            ? { id: 33, ok: 1, blocked: 0, checked: 1 }
            : { id: 32, ok: 1, tz: "Europe/Berlin", locale: "",
                lat: "", lon: "" };
          if (cb) { cb(reply); return; }
          return Promise.resolve(reply);
        },
      },
    },
  };
  sandbox.window = sandbox;
  sandbox.dispatchEvent = () => true;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("content.js.in"), sandbox);
  await tick();
  check(JSON.stringify(sent) === JSON.stringify(["visit", "context"]),
        `content: visit should precede context, got ${JSON.stringify(sent)}`);
}

async function testInterstitial() {
  const elements = {};
  const mkEl = (id) => {
    const el = {
      textContent: "",
      _click: null,
      addEventListener: (type, fn) => { el._click = fn; },
    };
    elements[id] = el;
    return el;
  };
  ["mz-site", "mz-seen", "mz-now", "mz-status",
   "mz-back", "mz-allow", "mz-remember", "mz-block"].forEach(mkEl);

  const sent = [];
  let navigated = null;
  const sandbox = {
    URLSearchParams,
    console: { warn: () => {}, log: () => {}, error: () => {} },
    document: { getElementById: (id) => elements[id] },
    history: { back: () => { navigated = "<back>"; } },
    chrome: {
      runtime: {
        sendMessage: (msg, cb) => {
          sent.push(msg);
          if (cb) cb({ id: 21, ok: 1 });
          return undefined;
        },
      },
    },
  };
  sandbox.location = {
    search: "?site=bank.example&seq=42" +
            "&seen_ip=203.0.113.7&now_ip=198.51.100.9" +
            "&seen_where=Berlin%2C%20DE&now_where=",
  };
  Object.defineProperty(sandbox.location, "href", {
    set: (v) => { navigated = v; },
    get: () => navigated,
  });
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("interstitial.js"), sandbox);

  check(elements["mz-site"].textContent === "bank.example",
        `interstitial: site not shown: ${elements["mz-site"].textContent}`);
  check(elements["mz-seen"].textContent.includes("203.0.113.7") &&
        elements["mz-seen"].textContent.includes("Berlin, DE"),
        `interstitial: seen text=${elements["mz-seen"].textContent}`);
  check(elements["mz-now"].textContent.includes("198.51.100.9"),
        `interstitial: now text=${elements["mz-now"].textContent}`);

  elements["mz-allow"]._click();
  await tick();
  check(sent.length === 2 && sent[0].mz === "site-action" &&
        sent[0].site === "bank.example" && sent[0].mode === 0 &&
        sent[1].mz === "interstitial-resume" &&
        sent[1].site === "bank.example" && sent[1].seq === "42",
        `interstitial: allow-once msgs=${JSON.stringify(sent)}`);
  check(navigated === null,
        `interstitial: allow-once navigated itself: ${navigated}`);

  sent.length = 0;
  navigated = null;
  elements["mz-remember"]._click();
  await tick();
  check(sent.length === 2 && sent[0].mode === 1 &&
        sent[1].mz === "interstitial-resume" &&
        sent[1].seq === "42",
        `interstitial: remember msgs=${JSON.stringify(sent)}`);
  check(navigated === null,
        `interstitial: remember navigated itself: ${navigated}`);

  sent.length = 0;
  navigated = null;
  elements["mz-block"]._click();
  await tick();
  check(sent.length === 1 && sent[0].mode === 2,
        `interstitial: block msg=${JSON.stringify(sent)}`);
  check(navigated === "about:blank",
        `interstitial: block did not blank the tab: ${navigated}`);

  navigated = null;
  elements["mz-back"]._click();
  check(navigated === "<back>", "interstitial: back button broken");
}

async function testInterstitialPromiseStyle() {
  const elements = {};
  const mkEl = (id) => {
    const el = { textContent: "", _click: null,
                 addEventListener: (type, fn) => { el._click = fn; } };
    elements[id] = el;
    return el;
  };
  ["mz-site", "mz-seen", "mz-now", "mz-status",
   "mz-back", "mz-allow", "mz-remember", "mz-block"].forEach(mkEl);
  const sent = [];
  let navigated = null;
  const sandbox = {
    URLSearchParams,
    console: { warn: () => {}, log: () => {}, error: () => {} },
    document: { getElementById: (id) => elements[id] },
    history: { back: () => {} },
    chrome: { runtime: { sendMessage: (msg) => {
      sent.push(msg);
      return Promise.resolve({ id: 21, ok: 1 });
    } } },
  };
  sandbox.location = {
    search: "?site=bank.example&seq=7",
  };
  Object.defineProperty(sandbox.location, "href", {
    set: (v) => { navigated = v; },
    get: () => navigated,
  });
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("interstitial.js"), sandbox);
  elements["mz-allow"]._click();
  await tick();
  check(sent.length === 2 && sent[0].mz === "site-action" &&
        sent[1].mz === "interstitial-resume" && navigated === null,
        `interstitial promise style: msgs=${JSON.stringify(sent)} nav=${navigated}`);
}

async function testInterstitialRefusalAndEmptyUrl() {
  for (const [label, reply, seq, expectedStatus, expectedSent] of [
    ["refused", { id: 21, ok: 0 }, "7", "refused", 1],
    ["refused-expired", { id: 21, ok: 0, error: "no such mismatch" },
     "7", "out of date", 1],
    ["refused-locked", { id: 21, ok: 0, error: "history locked" },
     "7", "locked", 1],
    ["refused-many", { id: 21, ok: 0, error: "too many allowed sites" },
     "7", "too many sites", 1],
    ["refused-rules", { id: 21, ok: 0, error: "rule list is full" },
     "7", "block rule", 1],
    ["no-seq", { id: 21, ok: 1 }, "", "Allowed", 1],
  ]) {
    const elements = {};
    const mkEl = (id) => {
      const el = { textContent: "", _click: null,
                   addEventListener: (type, fn) => { el._click = fn; } };
      elements[id] = el;
      return el;
    };
    ["mz-site", "mz-seen", "mz-now", "mz-status",
     "mz-back", "mz-allow", "mz-remember", "mz-block"].forEach(mkEl);
    let sent = 0;
    let navigated = null;
    const sandbox = {
      URLSearchParams,
      console: { warn: () => {}, log: () => {}, error: () => {} },
      document: { getElementById: (id) => elements[id] },
      history: { back: () => {} },
      chrome: { runtime: { sendMessage: (msg, cb) => {
        sent++;
        if (cb) cb(reply);
        return undefined;
      } } },
    };
    sandbox.location = {
      search: "?site=bank.example&seq=" + seq,
    };
    Object.defineProperty(sandbox.location, "href", {
      set: (v) => { navigated = v; },
      get: () => navigated,
    });
    sandbox.globalThis = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(extFile("interstitial.js"), sandbox);
    elements["mz-allow"]._click();
    await tick();
    check(sent === expectedSent,
          `interstitial ${label}: sent ${sent} != ${expectedSent}`);
    check(elements["mz-status"].textContent.includes(expectedStatus),
          `interstitial ${label}: status=${elements["mz-status"].textContent}`);
    check(navigated === null,
          `interstitial ${label}: navigated=${navigated}`);
  }
}

function makeInterstitialEnv(opts) {
  const elements = {};
  for (const id of ["mz-site", "mz-seen", "mz-now", "mz-status",
                    "mz-back", "mz-allow", "mz-remember", "mz-block"]) {
    const el = {
      textContent: "",
      _click: null,
      addEventListener: (type, fn) => { el._click = fn; },
    };
    elements[id] = el;
  }
  const timers = [];
  let nextTimer = 1;
  const sent = [];
  const navs = [];
  let navigated = null;
  const sandbox = {
    URLSearchParams,
    console: { warn: () => {}, log: () => {}, error: () => {} },
    document: { getElementById: (id) => elements[id] },
    history: { back: () => { navigated = "<back>"; } },
    setTimeout: (fn, ms) => {
      const id = nextTimer++;
      timers.push({ id, fn, ms });
      return id;
    },
    clearTimeout: (id) => {
      const i = timers.findIndex((t) => t.id === id);
      if (i >= 0) timers.splice(i, 1);
    },
    chrome: {
      runtime: {
        sendMessage: (msg, cb) => {
          sent.push(msg);
          if (opts.onSend)
            return opts.onSend(msg, cb, sent.length - 1);
          const reply = opts.replyFor
            ? opts.replyFor(msg, sent.length - 1)
            : { id: 17, ok: 1, seq: 7, site: "bank.example", outcome: "" };
          if (cb) cb(reply);
          return undefined;
        },
      },
    },
  };
  sandbox.location = { search: opts.search };
  Object.defineProperty(sandbox.location, "href", {
    set: (v) => { navigated = v; navs.push(v); },
    get: () => navigated,
  });
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("interstitial.js"), sandbox);
  return {
    elements,
    timers,
    sent,
    navs,
    navigated: () => navigated,
    fireTimer: () => {
      if (!timers.length) return false;
      const t = timers.shift();
      t.fn();
      return true;
    },
  };
}

const SYNC_SEARCH = "?site=bank.example&seq=7";

async function testInterstitialSyncOutcomes() {
  for (const outcome of ["allow-once", "remember", "resolved"]) {
    const env = makeInterstitialEnv({
      search: SYNC_SEARCH,
      replyFor: () => ({ id: 17, ok: 1, seq: 7, site: "", outcome }),
    });
    check(env.timers.length === 1 && env.timers[0].ms === 700,
          `interstitial sync ${outcome}: initial poll not scheduled`);
    check(env.fireTimer(), `interstitial sync ${outcome}: no timer to run`);
    await tick();
    check(env.sent.length === 2 && env.sent[0].mz === "mismatch-state" &&
          env.sent[1].mz === "interstitial-resume" &&
          env.sent[1].site === "bank.example" &&
          String(env.sent[1].seq) === "7",
          `interstitial sync ${outcome}: msgs=${JSON.stringify(env.sent)}`);
    check(env.navigated() === null && env.navs.length === 0,
          `interstitial sync ${outcome}: page navigated itself: ${env.navigated()}`);
    check(env.elements["mz-status"].textContent.includes("Allowed"),
          `interstitial sync ${outcome}: status=` +
          env.elements["mz-status"].textContent);
    check(env.timers.length === 0,
          `interstitial sync ${outcome}: polling did not stop`);
    // Already resolved by sync: buttons must not send another action.
    env.elements["mz-allow"]._click();
    env.elements["mz-block"]._click();
    await tick();
    check(env.sent.length === 2 && env.navs.length === 0,
          `interstitial sync ${outcome}: resolved page acted again`);
  }

  // Background refuses resume (memory lost): stop polling with a status and
  // do not navigate to anything.
  {
    const env = makeInterstitialEnv({
      search: SYNC_SEARCH,
      onSend: (msg) => Promise.resolve(
        msg.mz === "mismatch-state"
          ? { id: 17, ok: 1, seq: 7, site: "", outcome: "allow-once" }
          : { ok: 0 }),
    });
    env.fireTimer();
    await tick();
    check(env.navigated() === null && env.timers.length === 0 &&
          env.sent.length === 2 &&
          env.elements["mz-status"].textContent.includes("Go back"),
          `interstitial sync refused resume: status=` +
          env.elements["mz-status"].textContent);
  }

  // Old tabs without seq never schedule polling.
  {
    const env = makeInterstitialEnv({
      search: "?site=bank.example",
    });
    check(env.timers.length === 0 && env.sent.length === 0,
          "interstitial sync: tab without seq scheduled polling");
  }
}

async function testInterstitialSyncBlockAndCleared() {
  {
    const env = makeInterstitialEnv({
      search: SYNC_SEARCH,
      replyFor: () => ({ id: 17, ok: 1, seq: 7, site: "", outcome: "block" }),
    });
    env.fireTimer();
    await tick();
    check(env.navigated() === "about:blank" && env.sent.length === 1,
          `interstitial sync block: nav=${env.navigated()}`);
    check(env.elements["mz-status"].textContent.includes("Blocked"),
          "interstitial sync block: missing status");
    check(env.timers.length === 0, "interstitial sync block: kept polling");
  }
  {
    const env = makeInterstitialEnv({
      search: SYNC_SEARCH,
      replyFor: () => ({ id: 17, ok: 1, seq: 7, site: "", outcome: "cleared" }),
    });
    env.fireTimer();
    await tick();
    check(env.navigated() === null && env.sent.length === 1,
          `interstitial sync cleared: navigated=${env.navigated()}`);
    check(env.elements["mz-status"].textContent.includes("cleared"),
          `interstitial sync cleared: status=` +
          env.elements["mz-status"].textContent);
    check(env.timers.length === 0, "interstitial sync cleared: kept polling");
  }
}

async function testInterstitialSyncKeepsPolling() {
  let calls = 0;
  const replies = [
    { id: 17, ok: 1, seq: 7, site: "bank.example", outcome: "" },
    { id: 17, ok: 1, seq: 7, site: "", outcome: "cleared" },
  ];
  const env = makeInterstitialEnv({
    search: SYNC_SEARCH,
    replyFor: () => replies[calls++],
  });
  env.fireTimer();
  await tick();
  check(env.sent.length === 1 && env.navigated() === null &&
        env.timers.length === 1,
        "interstitial sync active: should stay on page and reschedule");
  env.fireTimer();
  await tick();
  check(env.sent.length === 2 && env.navigated() === null &&
        env.elements["mz-status"].textContent.includes("cleared") &&
        env.timers.length === 0,
        "interstitial sync active: next poll did not resolve cleared");
}

async function testInterstitialSyncAsyncAndStale() {
  // Promise-only (no callback) reply.
  {
    const env = makeInterstitialEnv({
      search: SYNC_SEARCH,
      onSend: () => Promise.resolve(
        { id: 17, ok: 1, seq: 7, site: "", outcome: "block" }),
    });
    env.fireTimer();
    check(env.navigated() === null,
          "interstitial sync promise: resolved synchronously");
    await tick();
    check(env.navigated() === "about:blank" && env.sent.length === 1,
          `interstitial sync promise: nav=${env.navigated()} sent=${env.sent.length}`);
  }
  // Callback and promise both fire: only the first reply is applied.
  {
    const env = makeInterstitialEnv({
      search: SYNC_SEARCH,
      onSend: (msg, cb) => {
        if (cb)
          cb({ id: 17, ok: 1, seq: 7, site: "", outcome: "allow-once" });
        return Promise.resolve(
          { id: 17, ok: 1, seq: 7, site: "", outcome: "block" });
      },
    });
    env.fireTimer();
    await tick();
    check(env.sent.length === 2 &&
          env.sent[0].mz === "mismatch-state" &&
          env.sent[1].mz === "interstitial-resume" &&
          env.navs.length === 0,
          `interstitial sync duplicate: msgs=${JSON.stringify(env.sent)}`);
  }
  // Stale sequence or stale site: explain and stop without navigating.
  for (const [label, reply] of [
    ["seq", { id: 17, ok: 1, seq: 8, site: "", outcome: "cleared" }],
    ["site", { id: 17, ok: 1, seq: 7, site: "other.example", outcome: "" }],
  ]) {
    const env = makeInterstitialEnv({
      search: SYNC_SEARCH,
      replyFor: () => reply,
    });
    env.fireTimer();
    await tick();
    check(env.navigated() === null && env.timers.length === 0 &&
          env.sent.length === 1,
          `interstitial sync stale ${label}: nav=${env.navigated()}`);
    check(env.elements["mz-status"].textContent.includes("out of date"),
          `interstitial sync stale ${label}: status=` +
          env.elements["mz-status"].textContent);
  }
}

async function testInterstitialActionPausesPolling() {
  // Refusal re-enables polling so a desktop resolution can still land.
  {
    let calls = 0;
    const env = makeInterstitialEnv({
      search: SYNC_SEARCH,
      replyFor: () => {
        calls++;
        if (calls === 1)
          return { id: 21, ok: 0, error: "history locked" };
        return { id: 17, ok: 1, seq: 7, site: "", outcome: "cleared" };
      },
    });
    check(env.timers.length === 1,
          "interstitial action: initial poll timer missing");
    env.elements["mz-allow"]._click();
    await tick();
    check(env.sent.length === 1 && env.sent[0].mz === "site-action" &&
          env.timers.length === 1,
          `interstitial action refusal: timers=${env.timers.length}`);
    check(env.elements["mz-status"].textContent.includes("locked"),
          "interstitial action refusal: refusal status lost");
    env.fireTimer();
    await tick();
    check(env.sent.length === 2 && env.sent[1].mz === "mismatch-state" &&
          env.elements["mz-status"].textContent.includes("cleared"),
          "interstitial action refusal: polling did not resume");
  }
  // In-flight action suppresses state polling until it settles.
  {
    let resolveAction = null;
    const env = makeInterstitialEnv({
      search: SYNC_SEARCH,
      onSend: (msg) => {
        if (msg.mz === "site-action")
          return new Promise((resolve) => { resolveAction = resolve; });
        return Promise.resolve(
          { id: 17, ok: 1, seq: 7, site: "", outcome: "cleared" });
      },
    });
    env.elements["mz-allow"]._click();
    check(env.timers.length === 0 && env.sent.length === 1,
          "interstitial action in flight: polling not paused");
    resolveAction({ id: 21, ok: 1 });
    await tick();
    check(env.navigated() === null && env.timers.length === 0 &&
          env.sent.length === 2 &&
          env.sent[1].mz === "interstitial-resume" &&
          env.sent[1].site === "bank.example",
          `interstitial action success: msgs=${JSON.stringify(env.sent)}`);
  }
}

async function testTabRejectedRedirect() {
  const { messageListener, updates } = loadBackground({ tabReject: true });
  const listener = messageListener();
  nativeReply = { id: 33, ok: 1, blocked: 1, checked: 1,
                  site: "bank.example" };
  const responses = [];
  await listener(
    { mz: "visit", host: "bank.example", url: "https://bank.example/" },
    { tab: { id: 9 } },
    (r) => responses.push(r));
  await tick();
  check(updates.length === 1 && responses.length === 1 &&
        responses[0].blocked === 1,
        "bg: rejected tab redirect lost visit reply");
}

async function testConcurrentRuleInstall() {
  const warnings = [];
  const updates = [];
  let rules = [];
  let messageListener = null;
  function openPort() {
    const p = {
      postMessage: (payload) => {
        const reply = payload.cmd === "browser-context"
          ? { id: 32, ok: 1, tz: "", locale: "de_DE.UTF-8", mode: 1 }
          : { id: 34, ok: 1, mode: 1 };
        setTimeout(() => {
          if (p.onMsg) p.onMsg(reply);
        }, 0);
      },
      disconnect: () => {},
      onMessage: { addListener: (fn) => { p.onMsg = fn; } },
      onDisconnect: { addListener: (fn) => { p.onDisconnectFn = fn; } },
    };
    return p;
  }
  const sandbox = {
    setTimeout, clearTimeout,
    console: {
      warn: (...a) => warnings.push(a.join(" ")),
      log: () => {}, error: () => {},
    },
    chrome: {
      privacy: { network: { webRTCIPHandlingPolicy: {
        get: async () => ({ value: "disable_non_proxied_udp",
                            levelOfControl: "controlled_by_this_extension" }),
        set: async () => {},
      } } },
      declarativeNetRequest: {
        getDynamicRules: async () => {
          const snapshot = JSON.parse(JSON.stringify(rules));
          await new Promise((resolve) => setTimeout(resolve, 15));
          return snapshot;
        },
        updateDynamicRules: async (arg) => {
          updates.push(arg);
          let working = rules.slice();
          for (const id of arg.removeRuleIds || []) {
            working = working.filter((r) => r.id !== id);
          }
          for (const r of arg.addRules || []) {
            if (working.some((x) => x.id === r.id)) {
              throw new Error(`duplicate rule id ${r.id}`);
            }
          }
          for (const r of arg.addRules || []) working.push(r);
          rules = working;
        },
      },
      runtime: {
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: { addListener: (fn) => { messageListener = fn; } },
        connectNative: () => openPort(),
      },
    },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("background.js.in"), sandbox);
  await tick();
  const a = messageListener({ mz: "context", host: "a.example" }, {}, () => {});
  const b = messageListener({ mz: "context", host: "b.example" }, {}, () => {});
  await Promise.all([a, b]);
  await tick();
  const hosts = rules.flatMap((r) => r.condition.requestDomains || []).sort();
  check(rules.length === 2 &&
        JSON.stringify(hosts) === JSON.stringify(["a.example", "b.example"]),
        `concurrent dnr: rules=${JSON.stringify(rules)}`);
  check(updates.length === 2,
        `concurrent dnr: expected 2 updates, got ${updates.length}`);
  check(!warnings.some((w) => w.includes("Accept-Language rule failed")),
        `concurrent dnr: warning=${JSON.stringify(warnings)}`);
}

(async () => {
  await testBackground();
  await testContentBlocked();
  await testContentAllowed();
  await testInterstitial();
  await testInterstitialPromiseStyle();
  await testInterstitialRefusalAndEmptyUrl();
  await testInterstitialSyncOutcomes();
  await testInterstitialSyncBlockAndCleared();
  await testInterstitialSyncKeepsPolling();
  await testInterstitialSyncAsyncAndStale();
  await testInterstitialActionPausesPolling();
  await testTabRejectedRedirect();
  await testConcurrentRuleInstall();
  if (failures > 0) {
    console.error(`extension interstitial: ${failures} check(s) failed`);
    process.exit(1);
  }
  console.log("extension interstitial: all checks passed");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
