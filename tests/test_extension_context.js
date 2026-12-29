/* Browser context (M10.3): three parts under Node vm with stubbed APIs --
 * background.js.in's native-host relay, content.js's config picking and
 * injection, and overrides.js applied in a fake page world (geolocation,
 * timezone shift, Intl defaults, navigator language). */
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
const extJson = (name) => JSON.parse(extFile(name));

/* ---- background relay ------------------------------------------------- */
async function testBackgroundRelay() {
  const posted = [];
  const ports = [];
  const relayWarnings = [];
  let portReply = null;
  let disconnects = 0;
  const runtime = {
    onInstalled: { addListener: () => {} },
    onStartup: { addListener: () => {} },
    onMessage: { addListener: (fn) => { messageListener = fn; } },
    connectNative: (name) => openPort(name),
  };
  function openPort(name) {
    const p = {
      name, msgs: [], onMsg: null, disconnectFn: null, disconnected: false,
      postMessage: (msg) => {
        posted.push(msg);
        p.msgs.push(msg);
        if (msg.cmd === "browser-status") {
          setTimeout(() => {
            if (p.onMsg) p.onMsg({ id: 34, ok: 1, mode: 3 });
          }, 0);
        }
      },
      disconnect: () => { p.disconnected = true; disconnects++; },
      onMessage: { addListener: (fn) => { p.onMsg = fn; } },
      onDisconnect: { addListener: (fn) => { p.disconnectFn = fn; } },
      fireDisconnect: (err) => {
        runtime.lastError = err;
        if (p.disconnectFn) p.disconnectFn();
        delete runtime.lastError;
      },
    };
    ports.push(p);
    return p;
  }
  let messageListener = null;
  const sandbox = {
    setTimeout, clearTimeout,
    console: { warn: (...a) => relayWarnings.push(a.join(" ")),
               log: () => {}, error: () => {} },
    chrome: {
      privacy: { network: { webRTCIPHandlingPolicy: {
        get: async () => ({ value: "disable_non_proxied_udp",
                            levelOfControl: "controlled_by_this_extension" }),
        set: async () => {},
      } } },
      runtime,
    },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("background.js.in"), sandbox);
  await tick();
  check(typeof messageListener === "function", "background: onMessage registered");

  const responses = [];
  const ret = messageListener(
    { mz: "context", host: "bank.example" }, {},
    (reply) => responses.push(reply));
  const ctxMsg = posted.find((m) => m.cmd === "browser-context");
  check(ctxMsg && ctxMsg.host === "bank.example" && ctxMsg.id === 32,
        `background: forwarded message wrong: ${JSON.stringify(posted)}`);
  const statusMsg = posted.find((m) => m.cmd === "browser-status");
  check(statusMsg && statusMsg.id === 34,
        `background: browser-status id wrong: ${JSON.stringify(posted)}`);
  check(ports.length > 0 && ports.every((p) => p.name.endsWith("_native_host")),
        `background: native host name: ${ports.map((p) => p.name)}`);

  const ctxPort = ports.find((p) =>
    p.msgs.some((m) => m.cmd === "browser-context"));
  check(ctxPort && ctxPort.onMsg, "background: context port missing");
  portReply = { id: 32, ok: 1, tz: "Europe/Berlin" };
  if (ctxPort && ctxPort.onMsg) ctxPort.onMsg(portReply);
  await ret;
  await tick();
  check(responses.length === 1 && responses[0] === portReply,
        "background: daemon reply not passed through");
  check(ctxPort && ctxPort.disconnected,
        "background: port not disconnected after reply");

  // Unrelated messages are ignored (no host connection).
  const before = posted.filter((m) => m.cmd === "browser-context").length;
  messageListener({ hello: 1 }, {}, () => {});
  check(posted.filter((m) => m.cmd === "browser-context").length === before,
        "background: unrelated message forwarded");

  // Chromium needs the nativeMessaging permission for connectNative;
  // without it Brave/Chrome refuse the port and lookups must degrade to
  // {ok: 0} with a warning, never a hang or a throw into the page.
  const chromiumManifest = extJson("manifest.chromium.json.in");
  const chromiumPermissions = Array.isArray(chromiumManifest.permissions)
    ? chromiumManifest.permissions : [];
  check(chromiumPermissions.includes("nativeMessaging"),
        "manifest: chromium lacks nativeMessaging permission");
  // Header-modifying dNR rules silently never apply under the plain
  // declarativeNetRequest permission; WithHostAccess is required.
  check(chromiumPermissions.includes("declarativeNetRequestWithHostAccess"),
        "manifest: chromium lacks declarativeNetRequestWithHostAccess");
  const ffManifest = extJson("manifest.firefox.json.in");
  const ffPermissions = Array.isArray(ffManifest.permissions)
    ? ffManifest.permissions : [];
  check(ffPermissions.includes("nativeMessaging"),
        "manifest: firefox lacks nativeMessaging permission");
  check(ffPermissions.includes("declarativeNetRequest"),
        "manifest: firefox lacks declarativeNetRequest permission");
  const ffHosts = Array.isArray(ffManifest.host_permissions)
    ? ffManifest.host_permissions : [];
  check(ffHosts.includes("<all_urls>"),
        "manifest: firefox lacks host_permissions <all_urls>");

  // VF-005/006: all frames + about-blank/origin-fallback, scripting injection
  // instead of a page-visible MAIN-world handoff.
  const chromiumScripts = Array.isArray(chromiumManifest.content_scripts)
    ? chromiumManifest.content_scripts : [];
  const ffScripts = Array.isArray(ffManifest.content_scripts)
    ? ffManifest.content_scripts : [];
  for (const [name, manifest, scripts] of [
    ["chromium", chromiumManifest, chromiumScripts],
    ["firefox", ffManifest, ffScripts],
  ]) {
    check(Array.isArray(manifest.permissions) &&
          manifest.permissions.includes("scripting"),
          `manifest: ${name} lacks scripting permission`);
    check(scripts.length === 1 && scripts[0].js &&
          scripts[0].js.includes("content.js") &&
          scripts[0].all_frames === true &&
          scripts[0].match_about_blank === true &&
          scripts[0].match_origin_as_fallback === true,
          `manifest: ${name} content script not all_frames/about:blank/` +
          `origin-fallback: ${JSON.stringify(scripts)}`);
    check(!scripts.some((cs) => cs.world === "MAIN" ||
          (Array.isArray(cs.js) && cs.js.includes("overrides-main.js"))),
          `manifest: ${name} still declares page-visible MAIN handoff`);
    check(!manifest.web_accessible_resources ||
          !JSON.stringify(manifest.web_accessible_resources)
            .includes("overrides.js"),
          `manifest: ${name} still exposes overrides.js to pages`);
  }
  const ffGecko = ffManifest.browser_specific_settings &&
    ffManifest.browser_specific_settings.gecko;
  check(ffGecko && ffGecko.strict_min_version === "128.0",
        "manifest: firefox must require 128+ for origin fallback");
  const ffBackground = ffManifest.background &&
    Array.isArray(ffManifest.background.scripts)
    ? ffManifest.background.scripts : [];
  check(ffBackground.includes("overrides.js") &&
        ffBackground.includes("background.js"),
        `manifest: firefox background scripts wrong: ` +
        JSON.stringify(ffBackground));

  const warnings = [];
  let failListener = null;
  const sandbox2 = {
    setTimeout, clearTimeout,
    console: { warn: (...a) => warnings.push(a.join(" ")), log: () => {},
               error: () => {} },
    chrome: {
      privacy: { network: { webRTCIPHandlingPolicy: {
        get: async () => ({ value: "disable_non_proxied_udp",
                            levelOfControl: "controlled_by_this_extension" }),
        set: async () => {},
      } } },
      runtime: {
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: { addListener: (fn) => { failListener = fn; } },
        connectNative: () => { throw new Error("nativeMessaging permission missing"); },
      },
    },
  };
  sandbox2.globalThis = sandbox2;
  vm.createContext(sandbox2);
  vm.runInContext(extFile("background.js.in"), sandbox2);
  await tick();
  const fallback = await failListener({ mz: "context", host: "x.example" }, {},
                                      () => {});
  check(fallback && fallback.ok === 0,
        `background: dead host should resolve ok:0, got ${JSON.stringify(fallback)}`);
  check(warnings.some((w) => w.includes("connectNative failed")),
        `background: no warning on connectNative failure: ${JSON.stringify(warnings)}`);

  // Async native-host death mid-request: onDisconnect must resolve {ok:0}
  // and warn instead of waiting for the timeout or throwing into the page.
  const deadResponses = [];
  const deadRet = messageListener({ mz: "context", host: "dead.example" }, {},
                                  (r) => deadResponses.push(r));
  const deadPort = ports.find((p) =>
    p.msgs.some((m) => m.cmd === "browser-context" &&
                       m.host === "dead.example"));
  check(deadPort && deadPort.disconnectFn,
        "background: dead context port missing onDisconnect hook");
  if (deadPort) deadPort.fireDisconnect({ message: "native host has exited" });
  const deadReply = await deadRet;
  await tick();
  check(deadReply && deadReply.ok === 0,
        `background: host death should resolve ok:0, got ${JSON.stringify(deadReply)}`);
  check(deadResponses.length === 1 && deadResponses[0] &&
        deadResponses[0].ok === 0,
        `background: host death reply callback wrong: ${JSON.stringify(deadResponses)}`);
  check(relayWarnings.some((w) => w.includes("native host port closed") &&
                                   w.includes("native host has exited")),
        `background: no disconnect warning: ${JSON.stringify(relayWarnings)}`);

  // Missing nativeMessaging permission is an asynchronous port disconnect in
  // Chrome/Brave, not only a synchronous throw from connectNative.
  {
    const asyncWarnings = [];
    let asyncListener = null;
    const asyncRuntime = {
      lastError: undefined,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: (fn) => { asyncListener = fn; } },
      connectNative: () => {
        let onDisc = null;
        const p = {
          postMessage: () => {
            setTimeout(() => {
              asyncRuntime.lastError = {
                message: "Specified native messaging host not found." };
              if (onDisc) onDisc();
              delete asyncRuntime.lastError;
            }, 0);
          },
          disconnect: () => {},
          onMessage: { addListener: () => {} },
          onDisconnect: { addListener: (fn) => { onDisc = fn; } },
        };
        return p;
      },
    };
    const sandbox3 = {
      setTimeout, clearTimeout,
      console: { warn: (...a) => asyncWarnings.push(a.join(" ")),
                 log: () => {}, error: () => {} },
      chrome: {
        privacy: { network: { webRTCIPHandlingPolicy: {
          get: async () => ({ value: "disable_non_proxied_udp",
                              levelOfControl: "controlled_by_this_extension" }),
          set: async () => {},
        } } },
        runtime: asyncRuntime,
      },
    };
    sandbox3.globalThis = sandbox3;
    vm.createContext(sandbox3);
    vm.runInContext(extFile("background.js.in"), sandbox3);
    await tick();
    const missing = await asyncListener({ mz: "context", host: "x.example" },
                                         {}, () => {});
    check(missing && missing.ok === 0,
          `background: missing-permission disconnect should resolve ok:0, got ${JSON.stringify(missing)}`);
    check(asyncWarnings.some((w) => w.includes("native host port closed") &&
                                       w.includes("not found")),
          `background: no missing-permission warning: ${JSON.stringify(asyncWarnings)}`);
  }
}

/* ---- content script --------------------------------------------------- */
async function testContentScript() {
  const contentWarnings = [];
  const delivered = [];
  const sandbox = {
    console: { warn: (...a) => contentWarnings.push(a.join(" ")),
               log: () => {}, error: () => {} },
    setTimeout,
    navigator: {},
    location: { hostname: "bank.example",
                href: "https://bank.example/login?x=1" },
    document: {
      referrer: "",
      createElement: () => { throw new Error("content must not inject script"); },
      documentElement: {
        appendChild: () => { throw new Error("content must not append script"); },
        getAttribute: (name) => (name === "data-mz-main" ? "1" : null),
      },
      head: { appendChild: () => {} },
    },
    fetch: async () => { throw new Error("content must not fetch overrides"); },
    chrome: {
      runtime: {
        getURL: (p) => "chrome-extension://x/" + p,
        sendMessage: (msg, cb) => {
          delivered.push(msg);
          check(msg.host === "bank.example",
                `content: asked wrong thing: ${JSON.stringify(msg)}`);
          const reply = msg.mz === "visit"
            ? { id: 33, ok: 1, blocked: 0, checked: 1 }
            : { id: 32, ok: 1, tz: "Europe/Berlin", locale: "de_DE.UTF-8",
                lat: "52.5200", lon: "13.4050", country: "DE" };
          if (cb) { cb(reply); return undefined; }
          return Promise.resolve(reply);
        },
      },
    },
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  sandbox.top = sandbox;
  sandbox.__mzMainReady = true;
  sandbox.__mzApply = () => { throw new Error("page callback must not run"); };
  sandbox.document.defaultView = sandbox;
  // Page-set DOM marker and page globals must be ignored; callback-style
  // sendMessage is still exercised.
  vm.createContext(sandbox);
  vm.runInContext(extFile("content.js.in"), sandbox);
  await tick();
  check(JSON.stringify(delivered.map((m) => m.mz)) ===
        JSON.stringify(["visit", "context"]),
        `content: callback mode delivered wrong messages: ` +
        `${JSON.stringify(delivered)}`);
  check(delivered[0].url === "https://bank.example/login?x=1",
        `content: visit URL missing: ${JSON.stringify(delivered[0])}`);
  check(delivered[1].host === "bank.example",
        `content: context lookup not per-host: ${JSON.stringify(delivered[1])}`);
  check(!("url" in delivered[1]),
        "content: context message leaked full URL");
  check(sandbox.__mzCfg === undefined,
        "content: __mzCfg global was set");
  check(contentWarnings.length === 0,
        `content: unexpected warnings: ${JSON.stringify(contentWarnings)}`);
}

async function testContentSubframes() {
  for (const variant of [
    { name: "referrer", referrer: "https://frame.example/page",
      parentHost: "", host: "frame.example", ancestors: [] },
    { name: "ancestor origins", referrer: "", parentHost: "",
      host: "ancestor.example", ancestors: ["https://ancestor.example"] },
    { name: "parent origin", referrer: "", parentHost: "parent.example",
      host: "parent.example", ancestors: [] },
  ]) {
    const delivered = [];
    const warnings = [];
    const sandbox = {
      URL,
      console: { warn: (...a) => warnings.push(a.join(" ")),
                 log: () => {}, error: () => {} },
      setTimeout,
      location: { hostname: "", href: "about:blank",
                  ancestorOrigins: variant.ancestors },
      document: {
        referrer: variant.referrer,
        documentElement: {},
      },
      chrome: {
        runtime: {
          sendMessage: (msg, cb) => {
            delivered.push(msg);
            if (cb) { cb({ id: 32, ok: 1, tz: "Europe/Berlin" }); return; }
            return Promise.resolve({ id: 32, ok: 1, tz: "Europe/Berlin" });
          },
        },
      },
    };
    sandbox.globalThis = sandbox;
    sandbox.window = sandbox;
    sandbox.top = { notTheSameWindow: true };
    sandbox.parent = {
      location: variant.parentHost
        ? { hostname: variant.parentHost }
        : { hostname: "" },
    };
    vm.createContext(sandbox);
    vm.runInContext(extFile("content.js.in"), sandbox);
    await tick();
    check(delivered.length === 1 && delivered[0].mz === "context" &&
          delivered[0].host === variant.host,
          `content subframe ${variant.name}: wrong messages ` +
          JSON.stringify(delivered));
    check(warnings.length === 0,
          `content subframe ${variant.name}: warnings ${JSON.stringify(warnings)}`);
  }
}

async function testContentPromiseStyle() {
  // Promise-style sendMessage success (modern Chrome/Firefox).
  let sent = 0;
  const sandbox = {
    console: { warn: () => {}, log: () => {}, error: () => {} },
    setTimeout,
    location: { hostname: "bank.example", href: "https://bank.example/" },
    document: {
      referrer: "",
      createElement: () => { throw new Error("no script injection"); },
      documentElement: {},
    },
    chrome: { runtime: {
      sendMessage: (msg) => {
        sent++;
        return Promise.resolve(msg.mz === "visit"
          ? { id: 33, ok: 1, blocked: 0, checked: 1 }
          : { id: 32, ok: 1, tz: "Europe/Berlin", locale: "",
              lat: "52.52", lon: "13.405" });
      },
    } },
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  sandbox.top = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("content.js.in"), sandbox);
  await tick();
  check(sent === 2, `content promise: expected visit+context, got ${sent}`);

  // Rejecting promise ("no receiver") warns from each lookup instead of an
  // unhandled rejection; overrides are left to the background path.
  const warnings = [];
  const sandbox2 = {
    console: { warn: (...a) => warnings.push(a.join(" ")),
               log: () => {}, error: () => {} },
    setTimeout,
    location: { hostname: "bank.example", href: "https://bank.example/" },
    document: { referrer: "", documentElement: {} },
    chrome: { runtime: {
      sendMessage: () => Promise.reject(
        new Error("Could not establish connection. Receiving end does not exist.")),
    } },
  };
  sandbox2.globalThis = sandbox2;
  sandbox2.window = sandbox2;
  sandbox2.top = sandbox2;
  vm.createContext(sandbox2);
  vm.runInContext(extFile("content.js.in"), sandbox2);
  await tick();
  check(warnings.some((w) => w.includes("site-visit report failed")),
        `content rejected promise: missing visit warning ${JSON.stringify(warnings)}`);
  check(warnings.some((w) => w.includes("browser-context lookup failed")),
        `content rejected promise: missing context warning ${JSON.stringify(warnings)}`);
}

async function testBackgroundOverrideInjection() {
  const applied = [];
  const calls = [];
  const warnings = [];
  const posted = [];
  let listener = null;
  function openPort() {
    const p = {
      postMessage: (msg) => {
        posted.push(msg);
        let reply;
        if (msg.cmd === "browser-status") {
          reply = { id: 34, ok: 1, mode: 1 };
        } else if (msg.host === "frame.example") {
          reply = { id: 32, ok: 1, tz: "America/New_York",
                    locale: "fr_FR.UTF-8", lat: "", lon: "", seed: 7,
                    mode: 1 };
        } else if (msg.host === "off.example") {
          reply = { id: 32, ok: 1, tz: "Europe/Berlin", locale: "",
                    lat: "", lon: "", seed: null, mode: 0 };
        } else if (msg.host === "hard.example") {
          reply = { id: 32, ok: 1, tz: "Europe/Berlin", locale: "",
                    lat: "", lon: "", seed: null, mode: 2 };
        } else {
          reply = { id: 32, ok: 1, tz: "Europe/Berlin",
                    locale: "de_DE.UTF-8", lat: "52.5200", lon: "13.4050",
                    seed: 12345, mode: 1 };
        }
        setTimeout(() => { if (p.onMsg) p.onMsg(reply); }, 0);
      },
      disconnect: () => {},
      onMessage: { addListener: (fn) => { p.onMsg = fn; } },
      onDisconnect: { addListener: (fn) => { p.onDisc = fn; } },
    };
    return p;
  }
  const sandbox = {
    setTimeout, clearTimeout,
    console: { warn: (...a) => warnings.push(a.join(" ")),
               log: () => {}, error: () => {} },
    mwApplyOverrides: function (cfg) { applied.push(cfg); },
    chrome: {
      privacy: { network: { webRTCIPHandlingPolicy: {
        get: async () => ({ value: "disable_non_proxied_udp",
                            levelOfControl: "controlled_by_this_extension" }),
        set: async () => {},
      } } },
      runtime: {
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: { addListener: (fn) => { listener = fn; } },
        connectNative: () => openPort(),
      },
      scripting: {
        executeScript: async (arg) => {
          calls.push(arg);
          if (typeof arg.func === "function") arg.func(...arg.args);
        },
      },
      tabs: { update: async () => {}, onRemoved: { addListener: () => {} } },
    },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("background.js.in"), sandbox);
  await tick();

  // Top frame + a separate frame lookup: each gets its own config and the
  // executeScript target names that frame explicitly.
  await listener({ mz: "context", host: "bank.example" },
                 { tab: { id: 7 }, frameId: 3 }, () => {});
  await listener({ mz: "context", host: "frame.example" },
                 { tab: { id: 7 }, frameId: 9 }, () => {});
  await tick();
  check(calls.length === 2, `bg inject: expected 2 calls, got ${calls.length}`);
  if (calls.length === 2) {
    check(calls[0].target.tabId === 7 &&
          JSON.stringify(calls[0].target.frameIds) === JSON.stringify([3]) &&
          calls[1].target.tabId === 7 &&
          JSON.stringify(calls[1].target.frameIds) === JSON.stringify([9]),
          `bg inject: wrong frame targets ${JSON.stringify(calls.map((c) => c.target))}`);
    check(calls[0].world === "MAIN" && calls[1].world === "MAIN",
          "bg inject: not MAIN world");
    check(calls[0].func === sandbox.mwApplyOverrides,
          "bg inject: function not passed directly to scripting API");
    check(calls[0].args[0].tz === "Europe/Berlin" &&
          calls[0].args[0].locale === "de_DE.UTF-8" &&
          calls[0].args[0].lat === 52.52 &&
          calls[0].args[0].lon === 13.405 &&
          calls[0].args[0].seed === 12345,
          `bg inject: sanitized cfg wrong ${JSON.stringify(calls[0].args)}`);
    check(calls[1].args[0].tz === "America/New_York" &&
          calls[1].args[0].locale === "fr_FR.UTF-8" &&
          calls[1].args[0].seed === 7,
          `bg inject: per-frame cfg wrong ${JSON.stringify(calls[1].args)}`);
    check(applied.length === 2 &&
          applied[0].tz === "Europe/Berlin" &&
          applied[1].tz === "America/New_York",
          `bg inject: applied via function wrong ${JSON.stringify(applied)}`);
  }
  check(!posted.some((m) => m.cmd === "site-visit"),
        "bg inject: content should be the only visit sender");

  // Mode 0/2 suppress injection; mode 3 still applies.
  await listener({ mz: "context", host: "off.example" },
                 { tab: { id: 7 }, frameId: 1 }, () => {});
  await listener({ mz: "context", host: "hard.example" },
                 { tab: { id: 7 }, frameId: 1 }, () => {});
  check(calls.length === 2,
        `bg inject: gated mode still injected: ${calls.length}`);
  await listener({ mz: "context", host: "both.example" },
                 { tab: { id: 7 }, frameId: 1 }, () => {});
  check(calls.length === 3, "bg inject: mode 3 did not inject");

  // No sender tab (e.g. test/extension page) just relays the reply.
  const reply = await listener({ mz: "context", host: "bank.example" }, {},
                               () => {});
  check(reply && reply.ok === 1 && calls.length === 3,
        "bg inject: no-tab lookup injected unexpectedly");
  check(warnings.length === 0,
        `bg inject: unexpected warnings ${JSON.stringify(warnings)}`);
}

/* ---- page-world overrides ---------------------------------------------- */
function testOverrides() {
  const navProto = {};
  for (const [key, value] of [["language", "en-US"],
                              ["languages", ["en-US"]],
                              ["geolocation", undefined]]) {
    Object.defineProperty(navProto, key, {
      get: () => value, configurable: true,
    });
  }
  const sandbox = {
    console,
    navigator: Object.create(navProto),
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(extFile("overrides.js"), sandbox);
  check(typeof sandbox.mwApplyOverrides === "function",
        "overrides: mwApplyOverrides missing");
  check(sandbox.__mzApply === undefined,
        "overrides: page-visible __mzApply was exposed");
  const RealDateRef = vm.runInContext("Date", sandbox);
  const realIntlRefs = vm.runInContext(
    "({ DateTimeFormat: Intl.DateTimeFormat," +
    " NumberFormat: Intl.NumberFormat, Collator: Intl.Collator })", sandbox);
  const realGetTimezoneOffset =
    vm.runInContext("Date.prototype.getTimezoneOffset", sandbox);
  const realLanguageGetter =
    Object.getOwnPropertyDescriptor(navProto, "language").get;

  // Expected hour from the real clock outside the sandbox (the sandbox
  // Date is the fake one by the time we compare). Bracket each sample with
  // before/after readings so an hour rollover mid-check cannot fail it.
  const berlinHourAt = (ms) => Number(new Intl.DateTimeFormat("en-US", {
    timeZone: "Europe/Berlin", hour: "numeric", hourCycle: "h23",
  }).formatToParts(new Date(ms)).find((p) => p.type === "hour").value);
  const berlinHourNow = () => berlinHourAt(Date.now());

  sandbox.mwApplyOverrides({ tz: "Europe/Berlin", locale: "de_DE.UTF-8",
                              lat: 52.52, lon: 13.405 });

  check(sandbox.navigator.language === "de-DE" &&
        Object.prototype.hasOwnProperty.call(sandbox.navigator, "language"),
        `overrides: navigator.language=${sandbox.navigator.language}`);
  check(JSON.stringify(sandbox.navigator.languages) ===
        JSON.stringify(["de-DE", "de"]),
        `overrides: languages=${JSON.stringify(sandbox.navigator.languages)}`);
  // VF-007: Navigator.prototype getters are patched too.
  check(Object.getOwnPropertyDescriptor(navProto, "language").get.call(
          sandbox.navigator) === "de-DE" &&
        Object.getOwnPropertyDescriptor(navProto, "language").get !==
          realLanguageGetter,
        "overrides: Navigator.prototype language getter still leaks real value");
  check(JSON.stringify(
          Object.getOwnPropertyDescriptor(navProto, "languages").get.call(
            sandbox.navigator)) === JSON.stringify(["de-DE", "de"]),
        "overrides: Navigator.prototype languages getter still leaks");
  check(typeof sandbox.navigator.geolocation.getCurrentPosition === "function",
        "overrides: geolocation not installed");
  check(Object.getOwnPropertyDescriptor(navProto, "geolocation").get.call(
          sandbox.navigator).getCurrentPosition ===
        sandbox.navigator.geolocation.getCurrentPosition,
        "overrides: Navigator.prototype geolocation getter still leaks");

  let pos = null;
  sandbox.navigator.geolocation.getCurrentPosition((p) => { pos = p; });
  check(pos && pos.coords.latitude === 52.52 && pos.coords.longitude === 13.405 &&
        pos.coords.accuracy === 5000,
        `overrides: bad position ${JSON.stringify(pos)}`);

  // BUG-063: Date() call form stays callable and renders the target zone.
  const calledBeforeHour = berlinHourNow();
  const called = sandbox.Date();
  const calledAfterHour = berlinHourNow();
  check(typeof called === "string",
        `overrides: Date() returned ${typeof called}`);
  const calledMatch = /(\d{2}):\d{2}:\d{2} GMT[+-]\d{4} \(/.exec(
    typeof called === "string" ? called : "");
  check(calledMatch &&
        (Number(calledMatch[1]) === calledBeforeHour ||
         Number(calledMatch[1]) === calledAfterHour),
        `overrides: Date() not in target zone: ${called}`);
  check(typeof sandbox.Date(0) === "string",
        "overrides: Date(0) call form did not return a string");
  check(new sandbox.Date(0).getTime() === 0,
        "overrides: new Date(0) did not keep its instant");
  check(sandbox.Date.UTC(2026, 0, 15, 12, 0, 0) ===
        Date.UTC(2026, 0, 15, 12, 0, 0),
        "overrides: Date.UTC static missing or wrong");
  check(typeof sandbox.Date.parse === "function",
        "overrides: Date.parse static missing");
  // VF-007: the original Date constructor/prototype chain must not be
  // reachable through the replacement constructor.
  check(sandbox.Date !== RealDateRef,
        "overrides: Date constructor not replaced");
  check(Object.getPrototypeOf(sandbox.Date) !== RealDateRef,
        "overrides: Object.getPrototypeOf(Date) exposes real Date");
  check(Object.getOwnPropertyDescriptor(sandbox.Date.prototype,
          "constructor").value === sandbox.Date,
        "overrides: Date.prototype.constructor exposes real Date");
  const patchedOffset = Object.getOwnPropertyDescriptor(
    sandbox.Date.prototype, "getTimezoneOffset").value;
  check(patchedOffset !== realGetTimezoneOffset,
        "overrides: Date.prototype.getTimezoneOffset not patched");
  check(patchedOffset.call(new sandbox.Date(Date.UTC(2026, 0, 15, 12))) === -60,
        "overrides: patched prototype getTimezoneOffset wrong");

  const fakeHourBefore = berlinHourNow();
  const hourViaFakeDate = new sandbox.Date().getHours();
  const fakeHourAfter = berlinHourNow();
  check(hourViaFakeDate === fakeHourBefore ||
        hourViaFakeDate === fakeHourAfter,
        `overrides: FakeDate hour ${hourViaFakeDate} != Berlin ` +
        `${fakeHourBefore}/${fakeHourAfter}`);

  // Explicit instants are presented in the target zone too, and the
  // stored instant stays real (revision 6: no system-zone label leak).
  // 2026-01-15 12:00 UTC is 13:00 CET in Berlin (offset -60 minutes).
  {
    const instant = Date.UTC(2026, 0, 15, 12, 0, 0);
    const explicit = new sandbox.Date(instant);
    check(explicit.getHours() === 13,
          `overrides: explicit instant hour ${explicit.getHours()} != 13`);
    check(explicit.getFullYear() === 2026 && explicit.getMonth() === 0 &&
          explicit.getDate() === 15 && explicit.getDay() === 4,
          `overrides: explicit date fields wrong: ${explicit.toString()}`);
    check(explicit.getTimezoneOffset() === -60,
          `overrides: getTimezoneOffset ${explicit.getTimezoneOffset()} != -60`);
    check(explicit.getUTCHours() === 12,
          `overrides: UTC hour moved: ${explicit.getUTCHours()}`);
    check(explicit.toISOString() === new Date(instant).toISOString(),
          `overrides: toISOString moved the instant: ${explicit.toISOString()}`);
    check(!explicit.toString().includes("Iran") &&
          explicit.toString().includes("GMT+0100") &&
          explicit.toString().includes("13:00:00"),
          `overrides: toString leaks system zone: ${explicit.toString()}`);
    check(new sandbox.Date(NaN).toString() === "Invalid Date",
          "overrides: Invalid Date handling broken");
  }

  // BUG-064: explicit timeZone wins and native default fields are kept for
  // all three toLocale* methods, including at a UTC/Berlin day boundary.
  {
    const boundary = Date.UTC(2026, 0, 15, 23, 30, 0);
    const b = new sandbox.Date(boundary);
    const realB = new Date(boundary);
    for (const method of ["toLocaleString", "toLocaleDateString",
                          "toLocaleTimeString"]) {
      check(b[method]("en-US", { timeZone: "UTC" }) ===
            realB[method]("en-US", { timeZone: "UTC" }),
            `overrides: ${method} explicit UTC mismatch: ` +
            `${b[method]("en-US", { timeZone: "UTC" })}`);
      check(b[method]("en-US", { timeZone: "Europe/Berlin" }) ===
            realB[method]("en-US", { timeZone: "Europe/Berlin" }),
            `overrides: ${method} explicit Berlin mismatch: ` +
            `${b[method]("en-US", { timeZone: "Europe/Berlin" })}`);
      check(b[method]("en-US") ===
            realB[method]("en-US", { timeZone: "Europe/Berlin" }),
            `overrides: ${method} default zone mismatch: ` +
            `${b[method]("en-US")}`);
    }
    check(b.toLocaleDateString("en-US", { timeZone: "UTC" }) === "1/15/2026",
          `overrides: explicit UTC date overridden: ` +
          `${b.toLocaleDateString("en-US", { timeZone: "UTC" })}`);
    check(b.toLocaleTimeString("en-US", { timeZone: "UTC" }) === "11:30:00 PM",
          `overrides: explicit UTC time overridden: ` +
          `${b.toLocaleTimeString("en-US", { timeZone: "UTC" })}`);
    check(b.toLocaleString("en-US", { timeZone: "UTC" }).includes("11:30:00"),
          `overrides: toLocaleString dropped time: ` +
          `${b.toLocaleString("en-US", { timeZone: "UTC" })}`);
    for (const method of ["toLocaleString", "toLocaleDateString",
                          "toLocaleTimeString"]) {
      check(b[method]() === b[method]("de-DE"),
            `overrides: ${method} omitted locales ignored profile locale: ` +
            `${b[method]()}`);
      check(b[method](undefined, { timeZone: "UTC" }) ===
            b[method]("de-DE", { timeZone: "UTC" }),
            `overrides: ${method} omitted locales with explicit options: ` +
            `${b[method](undefined, { timeZone: "UTC" })}`);
    }
  }

  const tzDefault = vm.runInContext(
    "new Intl.DateTimeFormat().resolvedOptions().timeZone", sandbox);
  check(tzDefault === "Europe/Berlin",
        `overrides: Intl default tz=${tzDefault}`);
  const localeDefault = vm.runInContext(
    "new Intl.NumberFormat().resolvedOptions().locale", sandbox);
  check(localeDefault.startsWith("de"),
        `overrides: Intl default locale=${localeDefault}`);
  // Intl constructors must not expose the original constructors through
  // their prototype `.constructor` property.
  for (const name of ["DateTimeFormat", "NumberFormat", "Collator"]) {
    check(vm.runInContext(`Intl.${name}`, sandbox) !== realIntlRefs[name],
          `overrides: Intl.${name} constructor not replaced`);
    check(vm.runInContext(
            `Object.getOwnPropertyDescriptor(Intl.${name}.prototype,` +
            ` "constructor").value === Intl.${name}`, sandbox),
          `overrides: Intl.${name}.prototype.constructor leaks original`);
    check(vm.runInContext(
            `new Intl.${name}().constructor === Intl.${name}`, sandbox),
          `overrides: Intl.${name} instance constructor leaks original`);
  }
  check(vm.runInContext(
    "new (new Intl.DateTimeFormat().constructor)().resolvedOptions().timeZone",
    sandbox) === "Europe/Berlin",
    "overrides: recovered Intl.DateTimeFormat leaks real timezone");
  check(vm.runInContext(
    "new (Intl.NumberFormat.prototype.constructor)().resolvedOptions().locale",
    sandbox).startsWith("de"),
    "overrides: recovered Intl.NumberFormat leaks real locale");
  check(vm.runInContext(
    "new (Intl.Collator.prototype.constructor)().resolvedOptions().locale",
    sandbox).startsWith("de"),
    "overrides: recovered Intl.Collator leaks real locale");
  for (const [name, expr] of [
    ["PluralRules", "new Intl.PluralRules().resolvedOptions().locale"],
    ["RelativeTimeFormat",
     "new Intl.RelativeTimeFormat().resolvedOptions().locale"],
    ["ListFormat", "new Intl.ListFormat().resolvedOptions().locale"],
    ["DisplayNames",
     "new Intl.DisplayNames(undefined,{type:'language'}).resolvedOptions().locale"],
    ["Segmenter", "new Intl.Segmenter().resolvedOptions().locale"],
  ]) {
    const present = vm.runInContext(`typeof Intl.${name} === "function"`,
                                    sandbox);
    if (!present)
      continue;
    check(vm.runInContext(expr, sandbox).startsWith("de"),
          `overrides: ${name} default locale not spoofed`);
    check(vm.runInContext(
            `Object.getOwnPropertyDescriptor(Intl.${name}.prototype,` +
            ` "constructor").value === Intl.${name}`, sandbox),
          `overrides: ${name}.prototype.constructor leaks original`);
  }

  // Fingerprint consistency (M10.6): seeded canvas/audio perturbation,
  // screen coherence and UA version pinning, stable across "sessions"
  // (fresh sandbox, same seed, same presentation).
  {
    const makeFpSandbox = () => {
      class FakeCtx {
        constructor(owner) { this._owner = owner; }
        getImageData(x, y, w, h) {
          return { width: w, height: h,
                   data: new Uint8ClampedArray(w * h * 4).fill(128) };
        }
        drawImage(source) {
          if (source && source._tainted)
            throw new Error("SecurityError: tainted canvas");
        }
        putImageData(img) { this._img = img; }
      }
      class FakeCanvas {
        constructor() {
          this.width = 4;
          this.height = 4;
          this._id = (FakeCanvas._n = (FakeCanvas._n || 0) + 1);
          this._ctx = new FakeCtx(this);
        }
        getContext() { return this._ctx; }
        toDataURL() { return "url-" + this._id; }
        toBlob(cb) { cb({}); }
      }
      class FakeAudioBuffer {
        constructor() { this._d = new Float32Array([0.25, 0.25, 0.25, 0.25]); }
        getChannelData() { return this._d; }
        copyFromChannel(target) { target.set(this._d); }
      }
      const screenProto = {};
      for (const k of ["width", "height", "availWidth", "availHeight",
                       "colorDepth", "pixelDepth"]) {
        Object.defineProperty(screenProto, k, {
          get: () => k === "colorDepth" || k === "pixelDepth" ? 32 : 1024,
          configurable: true,
        });
      }
      const navProto = {};
      Object.defineProperty(navProto, "userAgent", {
        get: () => "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 " +
                   "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        configurable: true,
      });
      const sb = {
        console,
        HTMLCanvasElement: FakeCanvas,
        CanvasRenderingContext2D: FakeCtx,
        AudioBuffer: FakeAudioBuffer,
        screen: Object.create(screenProto),
        navigator: Object.create(navProto),
        document: { createElement: () => new FakeCanvas() },
      };
      sb.window = sb;
      vm.createContext(sb);
      vm.runInContext(extFile("overrides.js"), sb);
      return { sb, FakeCanvas, FakeAudioBuffer, screenProto, navProto };
    };

    const a = makeFpSandbox();
    a.sb.mwApplyOverrides({ tz: "", locale: "", lat: null, lon: null,
                            seed: 99991 });
    check([1920, 1536, 2560, 1366, 1440, 1680].includes(a.sb.screen.width),
          `fp: screen width ${a.sb.screen.width} not a listed resolution`);
    check(a.sb.screen.colorDepth === 24, "fp: colorDepth not 24");
    check([1, 1.25, 1.5].includes(a.sb.devicePixelRatio),
          `fp: devicePixelRatio ${a.sb.devicePixelRatio}`);
    check(a.sb.navigator.userAgent.includes("Chrome/121.0.0.0") &&
          a.sb.navigator.userAgent.includes("X11; Linux x86_64"),
          `fp: UA not version-pinned in family: ${a.sb.navigator.userAgent}`);
    {
      const u = {
        brands: [{ brand: "Chromium", version: "120" },
                 { brand: "Not_A Brand", version: "24" },
                 { brand: "Google Chrome", version: "120" }],
        mobile: false,
        toJSON() { return { brands: this.brands, mobile: false }; },
        getHighEntropyValues: async () => ({
          brands: this.brands, uaFullVersion: "120.0.0.0",
          platform: "Linux" }),
      };
      const sb2 = {
        console,
        navigator: {
          userAgent: "Mozilla/5.0 (X11; Linux x86_64) " +
                     "Chrome/120.0.0.0 Safari/537.36",
          userAgentData: u,
        },
        document: { createElement: () => ({}) },
      };
      sb2.window = sb2;
      vm.createContext(sb2);
      vm.runInContext(extFile("overrides.js"), sb2);
      sb2.mwApplyOverrides({ tz: "", locale: "", lat: null, lon: null,
                             seed: 99991 });
      const pinned = sb2.navigator.userAgent.match(/Chrome\/(\d+)/)[1];
      check(u.brands.every((b) =>
              !/Chrome|Chromium/.test(b.brand) || b.version === pinned),
            `fp: low-entropy brands not pinned: ${JSON.stringify(u.brands)}`);
      check(u.toJSON().brands.every((b) =>
              !/Chrome|Chromium/.test(b.brand) || b.version === pinned),
            "fp: userAgentData.toJSON brands not pinned");
      check(u.brands[1].version === "24",
            "fp: non-Chrome brand version changed");
    }

    const canvas = new a.FakeCanvas();
    const img1 = canvas.getContext().getImageData(0, 0, 4, 4);
    const img2 = canvas.getContext().getImageData(0, 0, 4, 4);
    check(!img1.data.every((v) => v === 128),
          "fp: canvas readback not perturbed");
    check(img1.data.every((v, i) => v === img2.data[i]),
          "fp: canvas perturbation not deterministic");
    check(canvas.toDataURL() !== "url-" + canvas._id,
          "fp: toDataURL did not go through a perturbed copy");
    check(Object.prototype.hasOwnProperty.call(a.sb.screen, "width") &&
          Object.prototype.hasOwnProperty.call(a.sb.navigator, "userAgent"),
          "fp: overrides were not defined as own properties over prototypes");
    // VF-007: Screen/Navigator prototype getters no longer return real values.
    check(Object.getOwnPropertyDescriptor(a.screenProto, "width").get.call(
            a.sb.screen) === a.sb.screen.width &&
          Object.getOwnPropertyDescriptor(a.screenProto, "colorDepth").get.call(
            a.sb.screen) === 24,
          "fp: Screen.prototype getters still return real values");
    check(Object.getOwnPropertyDescriptor(a.navProto, "userAgent").get.call(
            a.sb.navigator) === a.sb.navigator.userAgent,
          "fp: Navigator.prototype userAgent getter still returns real value");
    const tainted = new a.FakeCanvas();
    tainted._tainted = true;
    check(tainted.toDataURL() === "url-" + tainted._id,
          "fp: tainted canvas toDataURL did not fall back to original");

    const buf = new a.FakeAudioBuffer();
    const d1 = buf.getChannelData(0);
    check(d1.some((v) => v !== 0.25), "fp: audio buffer not perturbed");
    const firstVals = Array.from(d1);
    const d2 = buf.getChannelData(0);
    check(d2.every((v, i) => v === firstVals[i]),
          "fp: audio perturbation accumulated on re-read");

    // Same seed in a fresh "session" presents identically.
    const b = makeFpSandbox();
    b.sb.mwApplyOverrides({ tz: "", locale: "", lat: null, lon: null,
                            seed: 99991 });
    check(b.sb.screen.width === a.sb.screen.width &&
          b.sb.navigator.userAgent === a.sb.navigator.userAgent,
          "fp: same seed presented differently across sessions");
    const imgB = new b.FakeCanvas().getContext().getImageData(0, 0, 4, 4);
    check(imgB.data.every((v, i) => v === img1.data[i]),
          "fp: canvas noise differs across sessions for same seed");
  }

  // VF-006: overrides.js must not expose a page-visible apply callback,
  // event channel, or DOM marker; invoking the self-contained function still
  // works when the page has planted those names.
  {
    const source = extFile("overrides.js");
    check(!source.includes("window.__mzApply") &&
          !source.includes("__mzCfg") &&
          !source.includes("mz:cfg") &&
          !source.includes("data-mz-main"),
          "overrides: page-visible handoff contract still present");
    const warnWords = [];
    const sandbox3 = {
      console: { warn: (...a) => warnWords.push(a.join(" ")),
                 log: () => {}, error: () => {} },
      navigator: {},
      document: { documentElement: { getAttribute: () => "1" } },
    };
    sandbox3.window = sandbox3;
    sandbox3.__mzMainReady = true;
    const pageApply = () => { throw new Error("page callback ran"); };
    sandbox3.__mzApply = pageApply;
    vm.createContext(sandbox3);
    vm.runInContext(source, sandbox3);
    sandbox3.mwApplyOverrides({ tz: "Europe/Berlin",
                                locale: "de_DE.UTF-8", lat: null, lon: null });
    check(sandbox3.navigator.language === "de-DE",
          "overrides: page globals suppressed private apply");
    check(sandbox3.__mzApply === pageApply,
          "overrides: apply function unexpectedly replaced page global");
    check(sandbox3.__mzCfg === undefined,
          "overrides: config leaked to page global");
    check(warnWords.length === 0, "overrides: unexpected warnings");

    // The function background passes to scripting.executeScript must be
    // fully self-contained when only its source is injected into a page.
    const fnSource = sandbox3.mwApplyOverrides.toString();
    const standalone = { console, navigator: {} };
    standalone.window = standalone;
    vm.createContext(standalone);
    vm.runInContext(fnSource, standalone);
    standalone.mwApplyOverrides({ tz: "Europe/Berlin",
                                  locale: "de_DE.UTF-8",
                                  lat: null, lon: null });
    check(standalone.navigator.language === "de-DE" &&
          new standalone.Date(Date.UTC(2026, 0, 15, 12)).getHours() === 13,
          "overrides: serialized function is not self-contained");
  }

  // README explicitly documents the worker leak path (VF-005 scope).
  check(/workers?/i.test(fs.readFileSync(
    path.join(__dirname, "..", "extension", "README.md"), "utf8")),
    "README: worker leak limitation not documented");

  // An unknown tz must be refused, not spoofed.
  const sandbox2 = { console, navigator: {} };
  sandbox2.window = sandbox2;
  vm.createContext(sandbox2);
  vm.runInContext(extFile("overrides.js"), sandbox2);
  const RealDate2 = vm.runInContext("Date", sandbox2);
  sandbox2.mwApplyOverrides({ tz: "Mars/Olympus", locale: "", lat: null,
                              lon: null });
  check(vm.runInContext("Date", sandbox2) === RealDate2,
        "overrides: bogus tz replaced Date anyway");
}

(async () => {
  await testBackgroundRelay();
  await testContentScript();
  await testContentSubframes();
  await testContentPromiseStyle();
  await testBackgroundOverrideInjection();
  testOverrides();
  if (failures > 0) {
    console.error(`extension context: ${failures} check(s) failed`);
    process.exit(1);
  }
  console.log("extension context: all checks passed");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
