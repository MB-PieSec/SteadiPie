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

  // Blocked visit redirects the sender tab to the interstitial.
  nativePosted = [];
  nativeReply = { id: 33, ok: 1, blocked: 1, checked: 1, site: "bank.example",
                  seen_ip: "203.0.113.7", now_ip: "198.51.100.9",
                  seen_where: "Berlin, DE", now_where: "" };
  const responses = [];
  const ret = listener(
    { mz: "visit", host: "bank.example", url: "https://bank.example/login?x=1" },
    { tab: { id: 7 } },
    (r) => responses.push(r));
  check(nativePosted.length === 1 && nativePosted[0].cmd === "site-visit" &&
        nativePosted[0].host === "bank.example" && nativePosted[0].id === 33,
        `bg: visit not forwarded: ${JSON.stringify(nativePosted)}`);
  await ret;
  await tick();
  check(updates.length === 1 && updates[0][0] === 7 &&
        updates[0][1].url.includes("interstitial.html?") &&
        updates[0][1].url.includes("site=bank.example") &&
        updates[0][1].url.includes("seen_ip=203.0.113.7"),
        `bg: no interstitial redirect: ${JSON.stringify(updates)}`);
  check(responses.length === 1 && responses[0].blocked === 1,
        "bg: visit reply not passed to content script");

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
    search: "?site=bank.example&seen_ip=203.0.113.7&now_ip=198.51.100.9" +
            "&seen_where=Berlin%2C%20DE&now_where=" +
            "&url=https%3A%2F%2Fbank.example%2Flogin%3Fx%3D1",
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
  check(sent.length === 1 && sent[0].mz === "site-action" &&
        sent[0].site === "bank.example" && sent[0].mode === 0,
        `interstitial: allow-once msg=${JSON.stringify(sent)}`);
  check(navigated === "https://bank.example/login?x=1",
        `interstitial: did not return to target: ${navigated}`);

  navigated = null;
  elements["mz-remember"]._click();
  await tick();
  check(sent.length === 2 && sent[1].mode === 1,
        `interstitial: remember msg=${JSON.stringify(sent)}`);
  check(navigated === "https://bank.example/login?x=1",
        `interstitial: remember did not return to target: ${navigated}`);

  navigated = null;
  elements["mz-block"]._click();
  await tick();
  check(sent.length === 3 && sent[2].mode === 2,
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
  let sent = 0;
  let navigated = null;
  const sandbox = {
    URLSearchParams,
    console: { warn: () => {}, log: () => {}, error: () => {} },
    document: { getElementById: (id) => elements[id] },
    history: { back: () => {} },
    chrome: { runtime: { sendMessage: () => {
      sent++;
      return Promise.resolve({ id: 21, ok: 1 });
    } } },
  };
  sandbox.location = {
    search: "?site=bank.example&url=https%3A%2F%2Fbank.example%2F",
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
  check(sent === 1 && navigated === "https://bank.example/",
        `interstitial promise style: sent=${sent} nav=${navigated}`);
}

async function testInterstitialRefusalAndEmptyUrl() {
  for (const [label, reply, url, expectedStatus] of [
    ["refused", { id: 21, ok: 0 }, "https://bank.example/", "refused"],
    ["refused-expired", { id: 21, ok: 0, error: "no such mismatch" },
     "https://bank.example/", "out of date"],
    ["refused-locked", { id: 21, ok: 0, error: "history locked" },
     "https://bank.example/", "locked"],
    ["refused-many", { id: 21, ok: 0, error: "too many allowed sites" },
     "https://bank.example/", "too many sites"],
    ["refused-rules", { id: 21, ok: 0, error: "rule list is full" },
     "https://bank.example/", "block rule"],
    ["empty-url", { id: 21, ok: 1 }, "", "Allowed"],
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
      search: "?site=bank.example&url=" + encodeURIComponent(url),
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
    check(sent === 1, `interstitial ${label}: no action sent`);
    check(elements["mz-status"].textContent.includes(expectedStatus),
          `interstitial ${label}: status=${elements["mz-status"].textContent}`);
    check(navigated === null,
          `interstitial ${label}: navigated=${navigated}`);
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
