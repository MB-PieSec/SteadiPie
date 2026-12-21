// Minimal, zero-dependency Chrome DevTools Protocol client for C8 live
// browser tests. Uses Node's built-in global WebSocket and fetch only
// (Node >= 20 with experimental global WebSocket, Node >= 22 stable) --
// no selenium/playwright/puppeteer dependency, per owner decision
// (2026-12-22, task C8): "Node 24 ... built-in global WebSocket and fetch
// ... use a minimal Node CDP driver ... do not add a Python package or
// Playwright."
"use strict";

export async function listTargets(port) {
  const res = await fetch(`http://127.0.0.1:${port}/json/list`);
  if (!res.ok) throw new Error(`CDP /json/list HTTP ${res.status}`);
  return res.json();
}

export async function versionInfo(port) {
  const res = await fetch(`http://127.0.0.1:${port}/json/version`);
  if (!res.ok) throw new Error(`CDP /json/version HTTP ${res.status}`);
  return res.json();
}

/* One CDP session over one target's webSocketDebuggerUrl. */
export class CDPSession {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.eventHandlers = new Map();
  }

  async connect(timeoutMs = 10000) {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("CDP connect timeout")),
                           timeoutMs);
      this.ws.addEventListener("open", () => { clearTimeout(t); resolve(); });
      this.ws.addEventListener("error", (e) => {
        clearTimeout(t);
        reject(new Error(`CDP ws error: ${e.message || e}`));
      });
    });
    this.ws.addEventListener("message", (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch { return; }
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method) {
        const hs = this.eventHandlers.get(msg.method);
        if (hs) for (const h of hs) h(msg.params);
      }
    });
  }

  on(method, handler) {
    if (!this.eventHandlers.has(method)) this.eventHandlers.set(method, []);
    this.eventHandlers.get(method).push(handler);
  }

  send(method, params = {}, timeoutMs = 15000) {
    const id = this.nextId++;
    const payload = JSON.stringify({ id, method, params });
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(t); resolve(v); },
        reject: (e) => { clearTimeout(t); reject(e); },
      });
      this.ws.send(payload);
    });
  }

  async evaluate(expression, { awaitPromise = true, returnByValue = true } = {}) {
    const r = await this.send("Runtime.evaluate", {
      expression, awaitPromise, returnByValue,
    });
    if (r.exceptionDetails) {
      throw new Error(`evaluate threw: ${JSON.stringify(r.exceptionDetails)}`);
    }
    return r.result && "value" in r.result ? r.result.value : r.result;
  }

  close() {
    try { this.ws.close(); } catch { /* ignore */ }
  }
}

/* Polls /json/list for a target whose URL/type matches, up to timeoutMs. */
export async function waitForTarget(port, predicate, timeoutMs = 15000) {
  const start = Date.now();
  for (;;) {
    const targets = await listTargets(port).catch(() => []);
    const hit = targets.find(predicate);
    if (hit) return hit;
    if (Date.now() - start > timeoutMs) {
      throw new Error(`no matching CDP target within ${timeoutMs}ms: ` +
        JSON.stringify(targets.map((t) => ({ type: t.type, url: t.url }))));
    }
    await new Promise((r) => setTimeout(r, 200));
  }
}
