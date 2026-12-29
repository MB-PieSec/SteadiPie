/* Page-world overrides (M10.3). Loaded by the background script and
 * injected into each frame's MAIN world with scripting.executeScript,
 * which passes cfg {tz, locale, lat, lon, seed} directly as an argument
 * (empty fields mean "no override"). The function must stay fully
 * self-contained: the browser serializes it, so it has no access to
 * background helpers, and nothing is exposed on window for the page to
 * read or overwrite. Everything is best-effort: a page that freezes its
 * globals (hardened sites) simply keeps the real values.
 *
 * Honest limits, by design:
 * - Timezone: Date.prototype local getters, getTimezoneOffset and the
 *   toString/locale family are patched to compute in the target zone from
 *   the real instant (toISOString/UTC stay truthful), and Intl defaults to
 *   the target zone. The Date constructor is a wrapper that does not
 *   expose the original constructor via its prototype chain. set*()
 *   methods keep system-zone semantics, and the wrapper itself remains
 *   fingerprint-detectable (see README).
 * - Locale: navigator.language(s) and Intl defaults only (navigator
 *   prototype getters are patched too). The Accept-Language header is not
 *   changed here (declarativeNetRequest rules are a separate design, see
 *   extension/README.md).
 * - Geolocation: getCurrentPosition/watchPosition return the city-level
 *   fix; the Permissions API reports "granted" for geolocation.
 * - Worker scopes (dedicated/shared/service workers) are not patched;
 *   see the worker limitation in extension/README.md.
 */
function mwApplyOverrides(cfg) {
  "use strict";
  const W = window;
  const RealDate = Date;
  const RealDateProto = RealDate.prototype;
  const realGetTime = RealDateProto.getTime;
  const realLocaleMethods = {
    toLocaleString: RealDateProto.toLocaleString,
    toLocaleDateString: RealDateProto.toLocaleDateString,
    toLocaleTimeString: RealDateProto.toLocaleTimeString,
  };
  const RealIntl = Intl;

  function toBcp47(locale) {
    if (typeof locale !== "string" || !locale) return null;
    const clean = locale.split("@")[0].split(".")[0].replace(/_/g, "-");
    return /^[A-Za-z]{2,3}(-[A-Za-z0-9]+)*$/.test(clean) ? clean : null;
  }

  function defineGlobal(obj, prop, value) {
    try {
      Object.defineProperty(obj, prop, {
        value, configurable: true, writable: true,
      });
      return true;
    } catch (err) {
      return false;
    }
  }

  /* Define the fake on the instance and also replace the original
   * prototype getter/descriptor when there is one, so a page cannot read
   * the real value through Object.getOwnPropertyDescriptor(Proto, ...). */
  function patchProperty(obj, prop, value) {
    let patched = false;
    try {
      let owner = obj;
      let desc = null;
      while (owner) {
        desc = Object.getOwnPropertyDescriptor(owner, prop);
        if (desc) break;
        owner = Object.getPrototypeOf(owner);
      }
      if (owner && owner !== obj && desc && desc.configurable) {
        Object.defineProperty(owner, prop, {
          get: () => value,
          configurable: true,
        });
        patched = true;
      } else if (owner === obj) {
        // An own property can shadow a real prototype getter; patch that too.
        let proto = Object.getPrototypeOf(obj);
        while (proto) {
          const pd = Object.getOwnPropertyDescriptor(proto, prop);
          if (pd) {
            if (pd.configurable) {
              Object.defineProperty(proto, prop, {
                get: () => value,
                configurable: true,
              });
              patched = true;
            }
            break;
          }
          proto = Object.getPrototypeOf(proto);
        }
      }
    } catch (err) { /* frozen prototype */ }
    return defineGlobal(obj, prop, value) || patched;
  }

  /* Wrap an Intl constructor so a missing locale/timeZone argument
   * defaults to ours. The original's prototype and statics are preserved,
   * and calling with explicit values passes through untouched. */
  function wrapIntl(name, locale, timeZone) {
    const Orig = RealIntl[name];
    if (typeof Orig !== "function") return;
    function Wrapped(locales, options) {
      const args = [locales, options];
      if (locale && args[0] === undefined) args[0] = locale;
      if (timeZone) {
        if (args[1] === undefined || args[1] === null) args[1] = {};
        const opts = Object.assign({}, args[1]);
        if (opts.timeZone === undefined) opts.timeZone = timeZone;
        args[1] = opts;
      }
      return new Orig(args[0], args[1]);
    }
    Wrapped.prototype = Orig.prototype;
    try {
      Object.defineProperty(Orig.prototype, "constructor", {
        value: Wrapped, writable: true, configurable: true,
      });
    } catch (err) { /* frozen prototype */ }
    if (Orig.supportedLocalesOf) {
      Wrapped.supportedLocalesOf = Orig.supportedLocalesOf;
    }
    try { RealIntl[name] = Wrapped; } catch (err) { /* frozen Intl */ }
  }

  const lang = toBcp47(cfg.locale);

  /* Target-zone parts for an instant, from a cached en-US formatter
   * (numeric fields + weekday are locale-independent). This is the one
   * place zone math happens; offset minutes derive from the same parts
   * so getters, getTimezoneOffset and toString can never disagree. */
  const tzFormatters = new Map();
  function tzParts(tz, atMs, withZoneName) {
    const key = tz + (withZoneName ? "|zone" : "");
    let fmt = tzFormatters.get(key);
    if (!fmt) {
      const opts = {
        timeZone: tz, hourCycle: "h23", weekday: "short",
        year: "numeric", month: "2-digit", day: "2-digit",
        hour: "2-digit", minute: "2-digit", second: "2-digit",
      };
      if (withZoneName) opts.timeZoneName = "long";
      fmt = new RealIntl.DateTimeFormat("en-US", opts);
      tzFormatters.set(key, fmt);
    }
    const parts = {};
    for (const p of fmt.formatToParts(new RealDate(atMs))) {
      parts[p.type] = p.value;
    }
    return parts;
  }

  function tzOffsetMinutes(tz, atMs) {
    const parts = tzParts(tz, atMs, false);
    const asUTC = RealDate.UTC(
      Number(parts.year), Number(parts.month) - 1, Number(parts.day),
      Number(parts.hour) % 24, Number(parts.minute), Number(parts.second));
    return Math.round((asUTC - Math.floor(atMs / 1000) * 1000) / 60000);
  }

  // Geolocation: city-level fix from the daemon (already jittered there).
  if (typeof cfg.lat === "number" && typeof cfg.lon === "number" &&
      Number.isFinite(cfg.lat) && Number.isFinite(cfg.lon)) {
    const position = {
      coords: {
        latitude: cfg.lat, longitude: cfg.lon, accuracy: 5000,
        altitude: null, altitudeAccuracy: null,
        heading: null, speed: null,
      },
      timestamp: RealDate.now(),
    };
    const fakeGeo = {
      getCurrentPosition: (ok) => { if (ok) ok(position); },
      watchPosition: (ok) => { if (ok) ok(position); return 1; },
      clearWatch: () => {},
    };
    if (!patchProperty(W.navigator, "geolocation", fakeGeo) &&
        W.navigator.geolocation) {
      try { Object.assign(W.navigator.geolocation, fakeGeo); } catch (err) {}
    }
    const perms = W.navigator.permissions;
    if (perms && typeof perms.query === "function") {
      const origQuery = perms.query.bind(perms);
      perms.query = (desc) => {
        if (desc && desc.name === "geolocation") {
          return Promise.resolve({
            name: "geolocation", state: "granted", onchange: null,
          });
        }
        return origQuery(desc);
      };
    }
  }

  // Timezone: patch Date.prototype methods in place and install a
  // constructor wrapper that does not point at the real Date. The real
  // instant stays in the underlying Date exotic object (toISOString/UTC
  // stay truthful); the local getters, getTimezoneOffset and toString
  // family compute in the target zone. Residual: set*() methods keep
  // system-zone semantics, and the wrapper remains detectable by
  // fingerprinting (F17: documented, not promised).
  const tz = typeof cfg.tz === "string" && cfg.tz ? cfg.tz : null;
  if (tz) {
    let usable = true;
    try {
      new RealIntl.DateTimeFormat("en-US", { timeZone: tz });
    } catch (err) {
      usable = false; // unknown zone id: spoofing one would be worse
    }
    if (usable) {
      const DOW = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
      const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
      const pad2 = (n) => String(n).padStart(2, "0");

      function zoneString(ms) {
        const parts = tzParts(tz, ms, true);
        const offMin = tzOffsetMinutes(tz, ms);
        const sign = offMin >= 0 ? "+" : "-";
        const abs = Math.abs(offMin);
        const gmt = "GMT" + sign + pad2(Math.floor(abs / 60)) + pad2(abs % 60);
        const datePart =
          parts.weekday + " " + MONTHS[Number(parts.month) - 1] + " " +
          pad2(Number(parts.day)) + " " + parts.year;
        const timePart =
          pad2(Number(parts.hour) % 24) + ":" + pad2(Number(parts.minute)) +
          ":" + pad2(Number(parts.second));
        return {
          datePart, timePart, gmt,
          zoneName: parts.timeZoneName || "",
          offMin, parts,
        };
      }

      function partsOf(date) {
        const ms = realGetTime.call(date);
        return Number.isFinite(ms) ? tzParts(tz, ms, false) : null;
      }

      function getFullYear() {
        const p = partsOf(this);
        return p ? Number(p.year) : NaN;
      }
      function getTimezoneOffset() {
        const ms = realGetTime.call(this);
        return Number.isFinite(ms) ? -tzOffsetMinutes(tz, ms) : NaN;
      }
      function localeFormat(method, locales, options) {
        const ms = realGetTime.call(this);
        if (!Number.isFinite(ms)) return "Invalid Date";
        const opts = options === undefined || options === null
          ? {}
          : Object.assign({}, Object(options));
        if (opts.timeZone === undefined) opts.timeZone = tz;
        const loc = locales === undefined && lang ? lang : locales;
        return realLocaleMethods[method].call(new RealDate(ms), loc, opts);
      }

      const dateMethods = {
        getFullYear,
        getMonth() {
          const p = partsOf(this);
          return p ? Number(p.month) - 1 : NaN;
        },
        getDate() {
          const p = partsOf(this);
          return p ? Number(p.day) : NaN;
        },
        getDay() {
          const p = partsOf(this);
          return p ? DOW[p.weekday] : NaN;
        },
        getHours() {
          const p = partsOf(this);
          return p ? Number(p.hour) % 24 : NaN;
        },
        getMinutes() {
          const p = partsOf(this);
          return p ? Number(p.minute) : NaN;
        },
        getSeconds() {
          const p = partsOf(this);
          return p ? Number(p.second) : NaN;
        },
        getYear() {
          const y = getFullYear.call(this);
          return Number.isFinite(y) ? y - 1900 : NaN;
        },
        getTimezoneOffset,
        toString() {
          const ms = realGetTime.call(this);
          if (!Number.isFinite(ms)) return "Invalid Date";
          const z = zoneString(ms);
          return z.datePart + " " + z.timePart + " " + z.gmt +
            " (" + z.zoneName + ")";
        },
        toDateString() {
          const ms = realGetTime.call(this);
          if (!Number.isFinite(ms)) return "Invalid Date";
          return zoneString(ms).datePart;
        },
        toTimeString() {
          const ms = realGetTime.call(this);
          if (!Number.isFinite(ms)) return "Invalid Date";
          const z = zoneString(ms);
          return z.timePart + " " + z.gmt + " (" + z.zoneName + ")";
        },
        toLocaleString(locales, options) {
          return localeFormat.call(this, "toLocaleString", locales, options);
        },
        toLocaleDateString(locales, options) {
          return localeFormat.call(this, "toLocaleDateString", locales,
                                    options);
        },
        toLocaleTimeString(locales, options) {
          return localeFormat.call(this, "toLocaleTimeString", locales,
                                    options);
        },
      };
      for (const name of Object.keys(dateMethods)) {
        try {
          Object.defineProperty(RealDateProto, name, {
            value: dateMethods[name], writable: true, configurable: true,
          });
        } catch (err) { /* frozen Date.prototype */ }
      }

      function FakeDate(...args) {
        if (!new.target) {
          const z = zoneString(RealDate.now());
          return z.datePart + " " + z.timePart + " " + z.gmt +
            " (" + z.zoneName + ")";
        }
        return Reflect.construct(RealDate, args, new.target);
      }
      FakeDate.prototype = RealDateProto;
      try {
        Object.defineProperty(RealDateProto, "constructor", {
          value: FakeDate, writable: true, configurable: true,
        });
      } catch (err) { /* frozen Date.prototype */ }
      const dateStatics = {
        now: function () { return RealDate.now(); },
        parse: function (text) { return RealDate.parse(text); },
        UTC: function (...args) { return RealDate.UTC(...args); },
      };
      for (const name of Object.keys(dateStatics)) {
        try {
          Object.defineProperty(FakeDate, name, {
            value: dateStatics[name], writable: true, configurable: true,
          });
        } catch (err) { /* frozen Date */ }
      }
      try { W.Date = FakeDate; } catch (err) { /* frozen */ }
    }
  }

  // Locale: navigator language(s) + Intl constructor defaults. Patch both
  // the instance and Navigator.prototype getters so descriptor lookups
  // cannot recover the real locale.
  if (lang) {
    patchProperty(W.navigator, "language", lang);
    const base = lang.split("-")[0];
    patchProperty(W.navigator, "languages",
                  base === lang ? [lang] : [lang, base]);
  }

  if (lang) {
    wrapIntl("DateTimeFormat", lang, tz);
    for (const name of ["NumberFormat", "Collator", "PluralRules",
                        "RelativeTimeFormat", "ListFormat", "DisplayNames",
                        "Segmenter", "DurationFormat"]) {
      wrapIntl(name, lang, null);
    }
  } else if (tz) {
    wrapIntl("DateTimeFormat", null, tz);
  }

  // Fingerprint consistency (M10.6, F17): everything below is derived
  // deterministically from the daemon's per-profile seed -- the same
  // profile presents the same values on every visit and session (stable
  // beats random). These are script-level overrides: detectable by
  // fingerprinting that looks for them. HTTP-layer headers are separate:
  // Accept-Language is set by a declarativeNetRequest rule in the
  // background; the UA pinning here is JS-visible only.
  const seed = (typeof cfg.seed === "number" && Number.isFinite(cfg.seed))
    ? (cfg.seed >>> 0) : null;

  if (seed !== null) {
    // Stateless deterministic noise in [-1, 1] for a coordinate/index.
    function fpNoise(a, b, c) {
      let h = seed | 0;
      h = Math.imul(h ^ Math.imul(a | 0, 374761393), 668265263);
      h = Math.imul(h ^ Math.imul(b | 0, 2246822519), 3266489917);
      h = Math.imul(h ^ Math.imul(c | 0, 668265263), 374761393);
      h ^= h >>> 13;
      h = Math.imul(h, 1274126177);
      h ^= h >>> 16;
      return ((h >>> 0) % 3) - 1;
    }

    // Canvas: perturb readbacks (±1 per channel, alpha untouched).
    // getImageData returns a caller-owned copy, so perturbing its pixels
    // is safe. toDataURL/toBlob export a perturbed copy (built with the
    // saved originals, so no double perturbation and no recursion);
    // tainted canvases throw in the copy path and fall back to the
    // original behaviour.
    if (typeof HTMLCanvasElement !== "undefined" &&
        HTMLCanvasElement.prototype &&
        typeof CanvasRenderingContext2D !== "undefined" &&
        CanvasRenderingContext2D.prototype) {
      const perturbPixels = (data, w, x0, y0) => {
        const pixels = Math.floor(data.length / 4);
        for (let p = 0; p < pixels; p++) {
          const i = p * 4;
          const px = x0 + (p % w);
          const py = y0 + Math.floor(p / w);
          data[i] += fpNoise(px, py, i);
          data[i + 1] += fpNoise(px, py, i + 1);
          data[i + 2] += fpNoise(px, py, i + 2);
        }
      };
      const origGetImageData =
        CanvasRenderingContext2D.prototype.getImageData;
      if (typeof origGetImageData === "function") {
        CanvasRenderingContext2D.prototype.getImageData =
          function (x, y, w, h) {
            const img = origGetImageData.call(this, x, y, w, h);
            try {
              perturbPixels(img.data, img.width, x, y);
            } catch (err) { /* return the unperturbed copy */ }
            return img;
          };
      }
      const perturbedCopy = (canvas) => {
        const copy = document.createElement("canvas");
        copy.width = canvas.width;
        copy.height = canvas.height;
        const cctx = copy.getContext("2d");
        cctx.drawImage(canvas, 0, 0);
        const img = origGetImageData.call(cctx, 0, 0,
                                          copy.width, copy.height);
        perturbPixels(img.data, img.width, 0, 0);
        cctx.putImageData(img, 0, 0);
        return copy;
      };
      const tune = (canvas) => {
        try { return perturbedCopy(canvas); } catch (err) { return canvas; }
      };
      const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
      if (typeof origToDataURL === "function") {
        HTMLCanvasElement.prototype.toDataURL = function (type, quality) {
          return origToDataURL.call(tune(this), type, quality);
        };
      }
      const origToBlob = HTMLCanvasElement.prototype.toBlob;
      if (typeof origToBlob === "function") {
        HTMLCanvasElement.prototype.toBlob = function (cb, type, quality) {
          return origToBlob.call(tune(this), cb, type, quality);
        };
      }
    }

    // Audio: one tiny deterministic perturbation per buffer (WeakSet, so
    // repeated reads never accumulate), plus per copyFromChannel call.
    if (typeof AudioBuffer !== "undefined" && AudioBuffer.prototype) {
      const tuned = new WeakSet();
      const perturbSamples = (data, channel) => {
        for (let i = 0; i < data.length; i++) {
          data[i] += fpNoise(i, channel, 12207031) * 0.0001;
        }
      };
      const origGetChannelData = AudioBuffer.prototype.getChannelData;
      if (typeof origGetChannelData === "function") {
        AudioBuffer.prototype.getChannelData = function (channel) {
          const data = origGetChannelData.call(this, channel);
          if (!tuned.has(this)) {
            tuned.add(this);
            perturbSamples(data, channel || 0);
          }
          return data;
        };
      }
      const origCopyFromChannel = AudioBuffer.prototype.copyFromChannel;
      if (typeof origCopyFromChannel === "function") {
        AudioBuffer.prototype.copyFromChannel =
          function (target, channel, offset) {
            const r = origCopyFromChannel.call(this, target, channel,
                                               offset);
            perturbSamples(target, channel || 0);
            return r;
          };
      }
    }

    // Screen coherence: a plausible fixed display picked by the seed.
    // window.innerWidth/innerHeight are left alone (the real window).
    {
      const RES = [[1920, 1080], [1536, 864], [2560, 1440],
                   [1366, 768], [1440, 900], [1680, 1050]];
      const DPR = [1, 1, 1, 1.25, 1.5];
      const res = RES[seed % RES.length];
      const dpr = DPR[Math.floor(seed / 7) % DPR.length];
      if (W.screen) {
        patchProperty(W.screen, "width", res[0]);
        patchProperty(W.screen, "height", res[1]);
        patchProperty(W.screen, "availWidth", res[0]);
        patchProperty(W.screen, "availHeight", res[1]);
        patchProperty(W.screen, "colorDepth", 24);
        patchProperty(W.screen, "pixelDepth", 24);
      }
      patchProperty(W, "devicePixelRatio", dpr);
    }

    // User-agent: pin the version of the *same* family/platform the
    // browser already presents (never a cross-browser costume, which
    // would incohere with every other signal). JS-visible only; the
    // HTTP header keeps the real version -- documented limit.
    {
      const ua = W.navigator.userAgent || "";
      let pinned = null;
      let major = 0;
      let ff = /Firefox\/(\d+)/.exec(ua);
      let ch = /Chrome\/(\d+)/.exec(ua);
      if (ff && !ch) {
        major = 115 + (seed % 28);
        pinned = ua.replace(/Firefox\/[\d.]+/, "Firefox/" + major + ".0")
                   .replace(/rv:[\d.]+/, "rv:" + major + ".0");
      } else if (ch) {
        major = 120 + (seed % 15);
        pinned = ua.replace(/Chrome\/[\d.]+/, "Chrome/" + major + ".0.0.0");
      }
      if (pinned && pinned !== ua) {
        patchProperty(W.navigator, "userAgent", pinned);
        const uad = W.navigator.userAgentData;
        const pinBrands = (brands) => brands.map((b) => {
          if (/Chrome|Chromium|Google Chrome|Microsoft Edge|Brave/
              .test(b.brand)) {
            return { brand: b.brand, version: String(major) };
          }
          return { brand: b.brand, version: b.version };
        });
        if (uad) {
          if (Array.isArray(uad.brands)) {
            const lowBrands = pinBrands(uad.brands);
            try {
              Object.defineProperty(uad, "brands", {
                get: () => lowBrands.map((b) => Object.assign({}, b)),
                configurable: true,
              });
            } catch (err) { /* frozen brands */ }
          }
          if (typeof uad.toJSON === "function") {
            const origToJSON = uad.toJSON.bind(uad);
            try {
              Object.defineProperty(uad, "toJSON", {
                value: () => {
                  const data = origToJSON();
                  if (data && Array.isArray(data.brands))
                    data.brands = pinBrands(data.brands);
                  if (typeof data.uaFullVersion === "string")
                    data.uaFullVersion = major + ".0.0.0";
                  return data;
                },
                configurable: true,
              });
            } catch (err) { /* frozen toJSON */ }
          }
          if (typeof uad.getHighEntropyValues === "function") {
            const origGEHV = uad.getHighEntropyValues.bind(uad);
            uad.getHighEntropyValues = (hints) =>
              origGEHV(hints).then((data) => {
                if (Array.isArray(data.brands))
                  data.brands = pinBrands(data.brands);
                if (typeof data.uaFullVersion === "string") {
                  data.uaFullVersion = major + ".0.0.0";
                }
                return data;
              });
          }
        }
      }
    }
  }
}
