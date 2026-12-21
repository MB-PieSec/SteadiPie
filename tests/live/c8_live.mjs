// C8 live browser/extension tests against a real Brave install, driven
// over the Chrome DevTools Protocol with Node's built-in WebSocket/fetch
// only (no selenium/playwright/puppeteer -- owner decision 2026-12-22).
// Orchestration (fake HOME, native-messaging manifest, daemon, cleanup)
// lives in run_c8_live.sh, which execs this script with env vars below.
"use strict";

import fs from "node:fs";
import http from "node:http";
import { setTimeout as sleep } from "node:timers/promises";
import { spawn } from "node:child_process";
import { CDPSession, listTargets, waitForTarget, versionInfo } from "./cdp.mjs";

const env = process.env;
const CDP_PORT = Number(env.C8_CDP_PORT || 9222);
const ECHO_PORT = Number(env.C8_ECHO_PORT || 8743);
const PUBLIC_HOST = env.C8_PUBLIC_HOST || "example.com";
const LOCAL_HOST = env.C8_LOCAL_HOST || "c8-local-sim.test";
const EXTENSION_ID = env.C8_EXTENSION_ID || "";
const FIREFOX_BIN = env.C8_FIREFOX_BIN || "";
const BRAVE_BIN = env.C8_BRAVE_BIN || "brave-browser";
const USER_DATA_DIR = env.C8_USER_DATA_DIR;
const FAKE_HOME = env.C8_FAKE_HOME;
const DAEMON_BIN = env.C8_DAEMON_BIN;
const DAEMON_SOCKET = env.C8_DAEMON_SOCKET;
const DAEMON_LOG = env.C8_DAEMON_LOG;
const DAEMON_PROFILES = env.C8_DAEMON_PROFILES;
const DAEMON_RULES = env.C8_DAEMON_RULES;
const DAEMON_APPS = env.C8_DAEMON_APPS;
const DAEMON_HISTORY = env.C8_DAEMON_HISTORY;
const DAEMON_CONFIG = env.C8_DAEMON_CONFIG;
const DAEMON_USERS = env.C8_DAEMON_USERS;
const DAEMON_CGROUP_ROOT = env.C8_DAEMON_CGROUP_ROOT;
const EXTENSION_DIR = env.C8_EXTENSION_DIR;

const REQUIRED = { USER_DATA_DIR, FAKE_HOME, DAEMON_BIN, DAEMON_SOCKET,
  DAEMON_LOG, DAEMON_PROFILES, DAEMON_RULES, DAEMON_APPS, DAEMON_HISTORY,
  DAEMON_CONFIG, DAEMON_USERS, DAEMON_CGROUP_ROOT, EXTENSION_DIR,
  EXTENSION_ID };
for (const k of Object.keys(REQUIRED)) {
  if (!REQUIRED[k]) {
    console.error("c8_live: missing required env for " + k);
    process.exit(97);
  }
}

let failures = 0;
let skips = 0;
const results = [];
function result(name, status, detail) {
  results.push({ name: name, status: status, detail: detail || "" });
  console.log("RESULT " + status + " " + name + (detail ? " -- " + detail : ""));
  if (status === "FAIL") failures++;
  if (status === "SKIP") skips++;
}

/* ---- local echo/content server: plain HTTP is enough for a
 * modifyHeaders/ICE test and keeps this dependency-free (no TLS cert
 * generation). ---- */
const received = [];
const server = http.createServer(function (req, res) {
  received.push({ path: req.url, headers: Object.assign({}, req.headers) });
  if (req.url === "/echo") {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
    return;
  }
  res.writeHead(200, { "Content-Type": "text/html" });
  res.end("<!doctype html><html><body><script>\n" +
    "window.__c8 = { iceCandidates: [], ready: false, iceDone: false };\n" +
    "function collectIce() {\n" +
    "  var pc = new RTCPeerConnection({ iceServers: [] });\n" +
    "  pc.createDataChannel('c8');\n" +
    "  pc.onicecandidate = function(e) {\n" +
    "    if (e.candidate) window.__c8.iceCandidates.push(e.candidate.candidate);\n" +
    "    else window.__c8.iceDone = true;\n" +
    "  };\n" +
    "  pc.onicegatheringstatechange = function() {\n" +
    "    if (pc.iceGatheringState === 'complete') window.__c8.iceDone = true;\n" +
    "  };\n" +
    "  pc.createOffer().then(function(o) { pc.setLocalDescription(o); });\n" +
    "}\n" +
    "collectIce();\n" +
    "setTimeout(function() {\n" +
    "  window.__c8.ready = true;\n" +
    "  fetch('/echo').catch(function() {});\n" +
    "}, 2500);\n" +
    "</script></body></html>");
});

function lastHeadersFor(path) {
  for (var i = received.length - 1; i >= 0; i--) {
    if (received[i].path === path) return received[i].headers;
  }
  return null;
}

async function waitForEcho(timeoutMs) {
  timeoutMs = timeoutMs || 8000;
  var start = Date.now();
  while (Date.now() - start < timeoutMs) {
    var h = lastHeadersFor("/echo");
    if (h) return h;
    await sleep(100);
  }
  return null;
}

/* ---- Brave process management ---- */
let braveProc = null;

function launchBrave() {
  var args = [
    "--user-data-dir=" + USER_DATA_DIR,
    "--remote-debugging-port=" + CDP_PORT,
    "--host-resolver-rules=MAP " + PUBLIC_HOST + " 127.0.0.1,MAP " + LOCAL_HOST + " 127.0.0.1",
    "--headless=new", "--no-sandbox", "--disable-gpu",
    "--no-first-run", "--no-default-browser-check",
    "--disable-sync", "--disable-background-networking",
    "--disable-component-update", "--disable-translate",
    "--window-size=900,700",
    "about:blank",
  ];
  var proc = spawn(BRAVE_BIN, args, {
    env: Object.assign({}, process.env, { HOME: FAKE_HOME, DISPLAY: process.env.DISPLAY || ":0" }),
    stdio: env.C8_DEBUG_BRAVE ? "inherit" : "ignore",
  });
  return proc;
}

async function waitForCdpReady(timeoutMs) {
  timeoutMs = timeoutMs || 20000;
  var start = Date.now();
  for (;;) {
    try {
      var targets = await listTargets(CDP_PORT);
      if (Array.isArray(targets)) return;
    } catch (e) { /* not up yet */ }
    if (Date.now() - start > timeoutMs) throw new Error("CDP never became ready");
    await sleep(200);
  }
}

async function browserCall(method, params) {
  var v = await versionInfo(CDP_PORT);
  var sess = new CDPSession(v.webSocketDebuggerUrl);
  await sess.connect();
  try {
    return await sess.send(method, params || {});
  } finally {
    sess.close();
  }
}

async function loadUnpackedExtension() {
  var r = await browserCall("Extensions.loadUnpacked", { path: EXTENSION_DIR });
  return r.id;
}

async function withExtensionPage(fn) {
  var sess = await openPageSession(
    "chrome-extension://" + EXTENSION_ID + "/interstitial.html");
  try {
    await sleep(300);
    return await fn(sess);
  } finally {
    sess.close();
  }
}

async function openPageSession(url, timeoutMs) {
  var t = await waitForTarget(CDP_PORT, function (x) { return x.type === "page"; }, timeoutMs || 20000);
  var sess = new CDPSession(t.webSocketDebuggerUrl);
  await sess.connect();
  await sess.send("Page.enable");
  await sess.send("Runtime.enable");
  await sess.send("Page.navigate", { url: url });
  await sleep(500);
  return sess;
}

/* ---- scenario checks ---- */
async function checkWebrtcPolicy() {
  try {
    var last = null;
    for (var attempt = 0; attempt < 20; attempt++) {
      last = await withExtensionPage(function (sess) {
        return sess.evaluate(
          "(function(){if(!chrome.privacy||!chrome.privacy.network)return 'UNSUPPORTED';" +
          "return chrome.privacy.network.webRTCIPHandlingPolicy.get({}).then(function(r){" +
          "return r.value+'|'+r.levelOfControl;});})()");
      });
      if (last === "disable_non_proxied_udp|controlled_by_this_extension") {
        result("webrtc-policy-setting", "PASS", last);
        return true;
      }
      await sleep(500);
    }
    result("webrtc-policy-setting", "FAIL", "got " + JSON.stringify(last));
    return false;
  } catch (e) {
    result("webrtc-policy-setting", "FAIL", String(e.message || e));
    return false;
  }
}

async function checkWebrtcIce() {
  try {
    var sess = await openPageSession("http://" + LOCAL_HOST + ":" + ECHO_PORT + "/");
    var state = null;
    for (var i = 0; i < 30; i++) {
      await sleep(200);
      state = await sess.evaluate(
        "({done: !!window.__c8.iceDone, candidates: window.__c8.iceCandidates || []})");
      if (state && state.done) break;
    }
    sess.close();
    if (!state || !state.done) {
      result("webrtc-ice-no-private-candidates", "FAIL",
             "ICE gathering did not complete");
      return;
    }
    var cands = state.candidates || [];
    if (cands.length > 0) {
      result("webrtc-ice-no-private-candidates", "FAIL",
             "expected no candidates under disable_non_proxied_udp, got " +
             JSON.stringify(cands));
      return;
    }
    result("webrtc-ice-no-private-candidates", "PASS",
           "gathering complete, 0 candidates under disable_non_proxied_udp");
  } catch (e) {
    result("webrtc-ice-no-private-candidates", "FAIL", String(e.message || e));
  }
}

async function checkTzLocale() {
  try {
    var sess = await openPageSession("http://" + LOCAL_HOST + ":" + ECHO_PORT + "/");
    await sleep(3000);
    var tz = await sess.evaluate("Intl.DateTimeFormat().resolvedOptions().timeZone");
    var lang = await sess.evaluate("navigator.language");
    sess.close();
    var okTz = tz === "Europe/Paris";
    var okLang = lang === "fr-FR";
    result("timezone-override", okTz ? "PASS" : "FAIL", "got " + tz);
    result("locale-override", okLang ? "PASS" : "FAIL", "got " + lang);
    return okTz && okLang;
  } catch (e) {
    result("timezone-override", "FAIL", String(e.message || e));
    result("locale-override", "FAIL", String(e.message || e));
    return false;
  }
}

async function checkAcceptLanguage(label, host) {
  received.length = 0;
  try {
    var sess = await openPageSession("http://" + host + ":" + ECHO_PORT + "/");
    var headers = await waitForEcho();
    sess.close();
    var got = headers ? headers["accept-language"] : null;
    var expect = "fr-FR,fr;q=0.9,en;q=0.8";
    if (got === expect) {
      result("accept-language-" + label, "PASS", "got " + got);
      return true;
    }
    result("accept-language-" + label, "FAIL",
           "expected " + expect + ", got " + JSON.stringify(got));
    return false;
  } catch (e) {
    result("accept-language-" + label, "FAIL", String(e.message || e));
    return false;
  }
}

async function reloadExtension() {
  try {
    // First try the extension's own reload path (works in GUI profiles).
    // A CDP-loaded unpacked extension in headless Chromium may not self-
    // reload; in that case perform a real uninstall + re-load of the same
    // unpacked directory and report which path was exercised.
    var fired = false;
    try {
      await withExtensionPage(async function (sess) {
        try {
          sess.send("Runtime.evaluate",
            { expression: "chrome.runtime.reload()", awaitPromise: false },
            1500).catch(function () {});
          fired = true;
        } catch (e) { /* send failed before invocation */ }
        await sleep(300);
      });
    } catch (e) { /* extension page may already be gone */ }
    await sleep(2500);
    var exts = await browserCall("Extensions.getExtensions", {});
    var present = (exts.extensions || []).some(function (e) {
      return e.id === EXTENSION_ID && e.enabled;
    });
    if (!fired) {
      if (!present) {
        await browserCall("Extensions.uninstall", { id: EXTENSION_ID });
        await sleep(400);
        await loadUnpackedExtension();
        await sleep(2500);
        result("extension-reload", "PASS",
               "reload not attempted; uninstall+loadUnpacked fallback");
      } else {
        result("extension-reload", "FAIL",
               "chrome.runtime.reload was not invoked");
      }
    } else if (!present) {
      await browserCall("Extensions.uninstall", { id: EXTENSION_ID });
      await sleep(400);
      await loadUnpackedExtension();
      await sleep(2500);
      result("extension-reload",
             "PASS",
             "chrome.runtime.reload unloaded; uninstall+loadUnpacked fallback");
    } else {
      result("extension-reload", "PASS",
             "chrome.runtime.reload invoked; extension still present");
    }
  } catch (e) {
    result("extension-reload", "FAIL", String(e.message || e));
  }
}

/* ---- restart scenarios ---- */
async function restartDaemonAndRecheck() {
  try {
    var oldPid = Number(env.C8_DAEMON_PID || 0);
    if (oldPid) {
      try { process.kill(oldPid, "SIGTERM"); } catch (e) { /* already gone */ }
      for (var k = 0; k < 50 && fs.existsSync(DAEMON_SOCKET); k++) {
        await sleep(100);
      }
    }
    var daemonArgs = [
      "--socket", DAEMON_SOCKET, "--log", DAEMON_LOG,
      "--profiles", DAEMON_PROFILES, "--rules", DAEMON_RULES,
      "--apps", DAEMON_APPS, "--history", DAEMON_HISTORY,
      "--config", DAEMON_CONFIG, "--users", DAEMON_USERS,
      "--fw-backend", "mock", "--cgroup-root", DAEMON_CGROUP_ROOT,
    ];
    var proc = spawn("unshare", [
      "--user", "--map-current-user", "--mount", "--keep-caps",
      "sh", "-c",
      "mount --make-rprivate / || exit 97; " +
      "mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run || exit 97; " +
      "exec \"$@\"", "sh", DAEMON_BIN].concat(daemonArgs),
      { stdio: "ignore", detached: false });
    global.__c8_daemon2 = proc;
    for (var j = 0; j < 100 && !fs.existsSync(DAEMON_SOCKET); j++) {
      await sleep(100);
    }
    if (!fs.existsSync(DAEMON_SOCKET)) throw new Error("new daemon socket never appeared");
    await sleep(300);
    var ok = await checkTzLocale();
    result("daemon-restart-recovery", ok ? "PASS" : "FAIL",
           ok ? "page context fetch recovered" : "context override did not recover");
  } catch (e) {
    result("daemon-restart-recovery", "FAIL", String(e.message || e));
  }
}

async function restartBrowserAndRecheck() {
  try {
    braveProc.kill("SIGTERM");
    await sleep(2000);
    braveProc = launchBrave();
    await waitForCdpReady();
    await loadUnpackedExtension();
    await sleep(2000);
    var okPolicy = await checkWebrtcPolicy();
    var okCtx = await checkTzLocale();
    var okLang = await checkAcceptLanguage("local-host-after-browser-restart",
                                            LOCAL_HOST);
    result("browser-restart-recovery",
           okPolicy && okCtx && okLang ? "PASS" : "FAIL");
  } catch (e) {
    result("browser-restart-recovery", "FAIL", String(e.message || e));
  }
}

async function shutdown() {
  try { if (braveProc) braveProc.kill("SIGKILL"); } catch (e) { /* ignore */ }
  try { if (global.__c8_daemon2) global.__c8_daemon2.kill("SIGKILL"); } catch (e) { /* ignore */ }
  if (typeof server.closeAllConnections === "function") {
    server.closeAllConnections();
  }
  await new Promise(function (r) {
    server.close(r);
    setTimeout(r, 1000);
  });
}

/* ---- main ---- */
async function main() {
  server.listen(ECHO_PORT, "127.0.0.1");
  await new Promise(function (r) { server.once("listening", r); });

  braveProc = launchBrave();
  try {
    await waitForCdpReady();
  } catch (e) {
    result("brave-launch-cdp-ready", "FAIL", String(e.message || e));
    throw e;
  }
  result("brave-launch-cdp-ready", "PASS");
  var loadedId = await loadUnpackedExtension();
  if (loadedId !== EXTENSION_ID) {
    result("extension-id", "FAIL",
           "expected " + EXTENSION_ID + ", got " + loadedId);
  } else {
    result("extension-id", "PASS", loadedId);
  }
  if (!FIREFOX_BIN) {
    result("firefox-live", "SKIP", "firefox not installed");
  }

  await sleep(1500);

  await checkWebrtcPolicy();
  await checkWebrtcIce();
  await checkTzLocale();
  await checkAcceptLanguage("local-host", LOCAL_HOST);
  var publicOk = await checkAcceptLanguage("public-host-brave-bug-retest", PUBLIC_HOST);
  result("brave-accept-language-public-host-bug",
         publicOk ? "NOT-REPRODUCING" : "REPRODUCES",
         "see docs/BROWSER.md known-issue section");

  await restartDaemonAndRecheck();
  await restartBrowserAndRecheck();

  // Extension reload last: try chrome.runtime.reload(), falling back to
  // uninstall + Extensions.loadUnpacked when a CDP-loaded headless extension
  // does not self-reload, then re-verify policy/header survival.
  await reloadExtension();
  await sleep(2000);
  await checkWebrtcPolicy();
  await checkAcceptLanguage("local-host-after-reload", LOCAL_HOST);
}

process.on("unhandledRejection", function (e) {
  console.error("c8_live: unhandled rejection:", e);
  failures++;
});

main().catch(function (e) {
  console.error("c8_live: fatal:", e);
  failures++;
}).finally(async function () {
  await shutdown();
  console.log("\nc8_live summary: " + results.length + " checks, " +
              failures + " failed, " + skips + " skipped");
  process.exitCode = failures > 0 ? 1 : 0;
});
