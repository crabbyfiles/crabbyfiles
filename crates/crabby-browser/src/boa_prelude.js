// Crabby Browser Web API prelude for Boa (ours, 2026-12-26).
// Element wrappers hold only numeric arena ids (__id).
(function () {
  const wrapCache = new Map();
  function ids(csv) { return csv === "" ? [] : csv.split(",").map(Number); }
  class Event {
    constructor(type, opts) { this.type = type; this.bubbles = !!(opts && opts.bubbles); this.cancelable = !!(opts && opts.cancelable); this.target = null; this.currentTarget = null; this.defaultPrevented = false; }
    preventDefault() { this.defaultPrevented = true; }
    stopPropagation() { this._stopped = true; }
    stopImmediatePropagation() { this._stopped = true; this._immediate = true; }
  }
  class CustomEvent extends Event { constructor(type, opts) { super(type, opts); this.detail = opts && opts.detail; } }
  const listeners = new Map(); // key -> [{type, fn}]
  function addListener(key, type, fn) {
    if (typeof fn !== "function") return;
    if (!listeners.has(key)) listeners.set(key, []);
    listeners.get(key).push({ type, fn });
  }
  function removeListener(key, type, fn) {
    const l = listeners.get(key); if (!l) return;
    listeners.set(key, l.filter(x => !(x.type === type && x.fn === fn)));
  }
  function fire(key, ev, targetObj) {
    const l = (listeners.get(key) || []).filter(x => x.type === ev.type);
    ev.target = targetObj; ev.currentTarget = targetObj;
    for (const x of l) { try { x.fn.call(targetObj, ev); } catch (e) { __cb_log("listener error: " + e); } if (ev._immediate) break; }
    return !ev.defaultPrevented;
  }
  globalThis.__cb_listener_count = function () { let n = 0; for (const l of listeners.values()) n += l.length; return n; };

  class Element {
    constructor(id) { this.__id = id; }
    get tagName() { return __cb_tag(this.__id).toUpperCase(); }
    get localName() { return __cb_tag(this.__id); }
    get nodeName() { return this.tagName; }
    get nodeType() { return 1; }
    get id() { return __cb_attr(this.__id, "id") || ""; }
    set id(v) { __cb_set_attr(this.__id, "id", String(v)); }
    get className() { return __cb_attr(this.__id, "class") || ""; }
    set className(v) { __cb_set_attr(this.__id, "class", String(v)); }
    get classList() {
      const self = this;
      const list = () => self.className.split(/\s+/).filter(Boolean);
      return {
        add(...cs) { const s = new Set(list()); cs.forEach(c => s.add(c)); self.className = [...s].join(" "); },
        remove(...cs) { self.className = list().filter(c => !cs.includes(c)).join(" "); },
        toggle(c, force) { const has = list().includes(c); const want = force === undefined ? !has : !!force; if (want) this.add(c); else this.remove(c); return want; },
        contains(c) { return list().includes(c); },
        get length() { return list().length; }
      };
    }
    get dataset() {
      const self = this;
      return new Proxy({}, {
        get(_, k) { const v = __cb_attr(self.__id, "data-" + String(k).replace(/[A-Z]/g, m => "-" + m.toLowerCase())); return v === null ? undefined : v; },
        set(_, k, v) { __cb_set_attr(self.__id, "data-" + String(k).replace(/[A-Z]/g, m => "-" + m.toLowerCase()), String(v)); return true; }
      });
    }
    get style() {
      if (!this._style) {
        const self = this; const props = {};
        const css = __cb_attr(this.__id, "style") || "";
        css.split(";").forEach(d => { const i = d.indexOf(":"); if (i > 0) props[d.slice(0, i).trim()] = d.slice(i + 1).trim(); });
        this._style = new Proxy(props, {
          set(t, k, v) { t[k] = v; __cb_set_attr(self.__id, "style", Object.entries(t).map(([a, b]) => a + ": " + b).join("; ")); return true; },
          get(t, k) { if (k === "cssText") return Object.entries(t).map(([a, b]) => a + ": " + b).join("; "); if (k === "setProperty") return (a, b) => { t[a] = b; }; if (k === "getPropertyValue") return a => t[a] || ""; if (k === "removeProperty") return a => { delete t[a]; }; return t[k] || ""; }
        });
      }
      return this._style;
    }
    get textContent() { return __cb_text(this.__id); }
    set textContent(v) { __cb_set_text(this.__id, v == null ? "" : String(v)); }
    get innerText() { return this.textContent; }
    set innerText(v) { this.textContent = v; }
    get innerHTML() { return __cb_inner_html(this.__id); }
    set innerHTML(v) { __cb_set_inner_html(this.__id, String(v)); }
    get outerHTML() { return __cb_outer_html(this.__id); }
    get children() { return ids(__cb_children(this.__id)).map(wrap); }
    get childNodes() { return ids(__cb_child_nodes(this.__id)).map(wrap); }
    get childElementCount() { return this.children.length; }
    get firstElementChild() { return this.children[0] || null; }
    get lastElementChild() { const c = this.children; return c[c.length - 1] || null; }
    get parentNode() { const p = __cb_parent(this.__id); return p < 0 ? null : wrap(p); }
    get parentElement() { return this.parentNode; }
    get nextElementSibling() { const p = this.parentNode; if (!p) return null; const s = p.children; const i = s.findIndex(e => e.__id === this.__id); return s[i + 1] || null; }
    get previousElementSibling() { const p = this.parentNode; if (!p) return null; const s = p.children; const i = s.findIndex(e => e.__id === this.__id); return s[i - 1] || null; }
    get attributes() { return []; }
    getAttribute(n) { return __cb_attr(this.__id, String(n)); }
    setAttribute(n, v) { __cb_set_attr(this.__id, String(n), String(v)); }
    removeAttribute(n) { __cb_remove_attr(this.__id, String(n)); }
    hasAttribute(n) { return __cb_has_attr(this.__id, String(n)); }
    appendChild(child) { if (child && child.__id !== undefined) __cb_append(this.__id, child.__id); return child; }
    append(...nodes) { for (const nd of nodes) { if (typeof nd === "string") { const t = __cb_create_text(nd); __cb_append(this.__id, t); } else this.appendChild(nd); } }
    prepend(...nodes) { const first = this.children[0]; for (const nd of nodes) { if (typeof nd === "string") { const t = __cb_create_text(nd); __cb_insert_before(this.__id, t, first ? first.__id : -1); } else __cb_insert_before(this.__id, nd.__id, first ? first.__id : -1); } }
    insertBefore(child, before) { __cb_insert_before(this.__id, child.__id, before ? before.__id : -1); return child; }
    removeChild(child) { __cb_remove(child.__id); return child; }
    replaceChild(nw, old) { this.insertBefore(nw, old); this.removeChild(old); return old; }
    remove() { __cb_remove(this.__id); }
    querySelector(sel) { const r = ids(__cb_query(this.__id, String(sel))); return r.length ? wrap(r[0]) : null; }
    querySelectorAll(sel) { return ids(__cb_query(this.__id, String(sel))).map(wrap); }
    getElementsByTagName(tag) { return ids(__cb_by_tag(this.__id, String(tag))).map(wrap); }
    getElementsByClassName(c) { return ids(__cb_by_class(this.__id, String(c))).map(wrap); }
    closest(sel) { let el = this; while (el) { if (el.matches && el.matches(sel)) return el; el = el.parentElement; } return null; }
    matches(sel) { return ids(__cb_query(__cb_root(), String(sel))).includes(this.__id); }
    contains(other) { if (!other) return false; let el = other; while (el) { if (el.__id === this.__id) return true; el = el.parentElement; } return false; }
    addEventListener(type, fn) { addListener("el" + this.__id, type, fn); }
    removeEventListener(type, fn) { removeListener("el" + this.__id, type, fn); }
    dispatchEvent(ev) { return fire("el" + this.__id, ev, this); }
    click() { this.dispatchEvent(new Event("click", { bubbles: true })); }
    focus() {} blur() {}
    getBoundingClientRect() { return { x: 0, y: 0, top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; }
    get offsetWidth() { return 0; } get offsetHeight() { return 0; }
    get clientWidth() { return 0; } get clientHeight() { return 0; }
    get scrollWidth() { return 0; } get scrollHeight() { return 0; }
    scrollIntoView() {}
    cloneNode() { const id = __cb_create(this.localName); const el = wrap(id); el.innerHTML = this.innerHTML; return el; }
  }
  function wrap(id) {
    if (id === null || id === undefined || id < 0) return null;
    if (!wrapCache.has(id)) wrapCache.set(id, new Element(id));
    return wrapCache.get(id);
  }
  // Common reflected properties
  for (const prop of ["href", "src", "value", "name", "type", "alt", "title", "placeholder", "action", "method", "rel", "target", "width", "height"]) {
    Object.defineProperty(Element.prototype, prop, {
      get() { return __cb_attr(this.__id, prop) || ""; },
      set(v) { __cb_set_attr(this.__id, prop, String(v)); },
      configurable: true
    });
  }
  for (const prop of ["checked", "disabled", "hidden", "selected", "readOnly", "required"]) {
    Object.defineProperty(Element.prototype, prop, {
      get() { return __cb_has_attr(this.__id, prop.toLowerCase()); },
      set(v) { if (v) __cb_set_attr(this.__id, prop.toLowerCase(), ""); else __cb_remove_attr(this.__id, prop.toLowerCase()); },
      configurable: true
    });
  }

  const timers = []; let timerSeq = 1;
  function setTimeout(fn, ms, ...args) { const id = timerSeq++; timers.push({ id, fn, ms: ms || 0, args, repeat: false }); return id; }
  function setInterval(fn, ms, ...args) { const id = timerSeq++; timers.push({ id, fn, ms: ms || 0, args, repeat: true }); return id; }
  function clearTimer(id) { const i = timers.findIndex(t => t.id === id); if (i >= 0) timers.splice(i, 1); }
  globalThis.__cb_drain_timers = function () {
    let rounds = 0;
    while (timers.length && rounds < 200) {
      rounds++;
      timers.sort((a, b) => a.ms - b.ms);
      const t = timers.shift();
      try { if (typeof t.fn === "function") t.fn(...t.args); else eval(String(t.fn)); } catch (e) { __cb_log("timer error: " + e); }
      // intervals fire once in drain (no live loop yet)
    }
  };

  function makeStorage(which) {
    return {
      getItem(k) { return __cb_storage_get(which, String(k)); },
      setItem(k, v) { __cb_storage_set(which, String(k), String(v)); },
      removeItem(k) { __cb_storage_remove(which, String(k)); },
      clear() { __cb_storage_clear(which); },
      key() { return null; }, length: 0
    };
  }

  const documentObj = {
    get documentElement() { return wrap(__cb_docel()); },
    get body() { return wrap(__cb_body()); },
    get head() { const h = __cb_head(); return h < 0 ? null : wrap(h); },
    get title() { return __cb_title(); },
    set title(v) { __cb_set_title(String(v)); },
    get URL() { return __CB_URL__; },
    get documentURI() { return __CB_URL__; },
    get referrer() { return ""; },
    readyState: "complete",
    get cookie() { return __cb_cookie_get(); },
    set cookie(v) { __cb_cookie_set(String(v)); },
    getElementById(id) { const r = __cb_by_id(String(id)); return r < 0 ? null : wrap(r); },
    querySelector(sel) { const r = ids(__cb_query(__cb_root(), String(sel))); return r.length ? wrap(r[0]) : null; },
    querySelectorAll(sel) { return ids(__cb_query(__cb_root(), String(sel))).map(wrap); },
    getElementsByTagName(tag) { return ids(__cb_by_tag(__cb_root(), String(tag))).map(wrap); },
    getElementsByClassName(c) { return ids(__cb_by_class(__cb_root(), String(c))).map(wrap); },
    createElement(tag) { return wrap(__cb_create(String(tag))); },
    createElementNS(ns, tag) { return wrap(__cb_create(String(tag))); },
    createTextNode(t) { const id = __cb_create_text(String(t)); const el = wrap(id); el.nodeType = 3; return el; },
    createDocumentFragment() { return wrap(__cb_create("div")); },
    addEventListener(type, fn) { addListener("document", type, fn); },
    removeEventListener(type, fn) { removeListener("document", type, fn); },
    dispatchEvent(ev) { return fire("document", ev, documentObj); },
    write() {}, writeln() {},
    get forms() { return this.getElementsByTagName("form"); },
    get links() { return this.getElementsByTagName("a"); },
    get images() { return this.getElementsByTagName("img"); },
    get scripts() { return this.getElementsByTagName("script"); },
    hidden: false, visibilityState: "visible",
    hasFocus() { return true; }
  };

  const locationObj = {
    get href() { return __CB_URL__; },
    set href(v) { __cb_navigate(String(v)); },
    get protocol() { try { return new URL(__CB_URL__).protocol; } catch (e) { return ""; } },
    get host() { try { return new URL(__CB_URL__).host; } catch (e) { return ""; } },
    get hostname() { try { return new URL(__CB_URL__).hostname; } catch (e) { return ""; } },
    get pathname() { try { return new URL(__CB_URL__).pathname; } catch (e) { return "/"; } },
    get search() { try { return new URL(__CB_URL__).search; } catch (e) { return ""; } },
    get hash() { try { return new URL(__CB_URL__).hash; } catch (e) { return ""; } },
    get origin() { try { return new URL(__CB_URL__).origin; } catch (e) { return ""; } },
    assign(v) { __cb_navigate(String(v)); }, replace(v) { __cb_navigate(String(v)); }, reload() {},
    toString() { return __CB_URL__; }
  };

  globalThis.window = globalThis;
  globalThis.self = globalThis;
  globalThis.document = documentObj;
  globalThis.location = locationObj;
  globalThis.navigator = {
    userAgent: "Mozilla/5.0 (compatible; CrabbyBrowser/0.2; +https://crabbyfiles.com/apps/browser)",
    language: "en-US", languages: ["en-US", "en"], platform: "Linux",
    onLine: true, cookieEnabled: true, hardwareConcurrency: 4,
    maxTouchPoints: 0, vendor: "", product: "Gecko",
    clipboard: { writeText() { return Promise.resolve(); }, readText() { return Promise.resolve(""); } },
    sendBeacon() { return false; }
  };
  globalThis.localStorage = makeStorage("local");
  globalThis.sessionStorage = makeStorage("session");
  globalThis.console = {
    log(...a) { __cb_log(a.map(String).join(" ")); },
    info(...a) { __cb_log(a.map(String).join(" ")); },
    warn(...a) { __cb_log("warn: " + a.map(String).join(" ")); },
    error(...a) { __cb_log("error: " + a.map(String).join(" ")); },
    debug(...a) { __cb_log(a.map(String).join(" ")); },
    trace() {}, table() {}, group() {}, groupEnd() {}, time() {}, timeEnd() {}, count() {}, assert() {}
  };
  globalThis.setTimeout = setTimeout;
  globalThis.setInterval = setInterval;
  globalThis.clearTimeout = clearTimer;
  globalThis.clearInterval = clearTimer;
  globalThis.requestAnimationFrame = function (fn) { return setTimeout(() => fn(Date.now()), 16); };
  globalThis.cancelAnimationFrame = clearTimer;
  globalThis.requestIdleCallback = function (fn) { return setTimeout(() => fn({ timeRemaining: () => 50 }), 0); };
  globalThis.Event = Event;
  globalThis.CustomEvent = CustomEvent;
  globalThis.Element = Element;
  globalThis.HTMLElement = Element;
  globalThis.Node = Element;
  globalThis.addEventListener = function (type, fn) { addListener("window", type, fn); };
  globalThis.removeEventListener = function (type, fn) { removeListener("window", type, fn); };
  globalThis.dispatchEvent = function (ev) { return fire("window", ev, globalThis); };
  globalThis.innerWidth = 1280; globalThis.innerHeight = 800;
  globalThis.outerWidth = 1280; globalThis.outerHeight = 800;
  globalThis.devicePixelRatio = 1;
  globalThis.scrollX = 0; globalThis.scrollY = 0;
  globalThis.scrollTo = function () {}; globalThis.scrollBy = function () {};
  globalThis.alert = function (m) { __cb_log("alert: " + m); };
  globalThis.confirm = function () { return false; };
  globalThis.prompt = function () { return null; };
  globalThis.getComputedStyle = function () { return new Proxy({}, { get: () => "" }); };
  globalThis.matchMedia = function (q) { return { matches: false, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} }; };
  globalThis.history = { length: 1, state: null, pushState() {}, replaceState() {}, back() {}, forward() {}, go() {} };
  globalThis.MutationObserver = class { constructor(cb) { this.cb = cb; } observe() {} disconnect() {} takeRecords() { return []; } };
  globalThis.IntersectionObserver = class { constructor(cb) { this.cb = cb; } observe() {} unobserve() {} disconnect() {} };
  globalThis.ResizeObserver = class { constructor(cb) { this.cb = cb; } observe() {} unobserve() {} disconnect() {} };
  globalThis.performance = { now: () => Date.now() % 100000, timeOrigin: Date.now(), mark() {}, measure() {}, getEntriesByType: () => [] };
  globalThis.crypto = globalThis.crypto || { getRandomValues(a) { for (let i = 0; i < a.length; i++) a[i] = Math.floor(Math.random() * 256); return a; }, randomUUID() { return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, c => { const r = Math.random() * 16 | 0; return (c === "x" ? r : (r & 0x3 | 0x8)).toString(16); }); } };
  globalThis.fetch = function (url, opts) {
    // Synchronous host fetch under a Promise (honest limit).
    return Promise.resolve().then(() => {
      const raw = __cb_fetch(String(url && url.url ? url.url : url));
      const parts = raw.split("\u0001");
      const status = parseInt(parts[0], 10) || 0;
      const body = parts.slice(2).join("\u0001");
      return {
        ok: status >= 200 && status < 300, status, statusText: "", url: String(url),
        headers: { get: () => null, has: () => false, forEach() {} },
        text: () => Promise.resolve(body),
        json: () => Promise.resolve(JSON.parse(body)),
        blob: () => Promise.resolve(new Blob([body])),
        arrayBuffer: () => Promise.resolve(new ArrayBuffer(0)),
        clone() { return this; }
      };
    });
  };
  globalThis.XMLHttpRequest = class {
    open(method, url) { this.method = method; this.url = url; }
    setRequestHeader() {}
    send() {
      const raw = __cb_fetch(String(this.url));
      const parts = raw.split("\u0001");
      this.status = parseInt(parts[0], 10) || 0;
      this.responseText = parts.slice(2).join("\u0001");
      this.response = this.responseText;
      this.readyState = 4;
      if (this.onreadystatechange) this.onreadystatechange();
      if (this.onload) this.onload();
    }
    getResponseHeader() { return null; }
    abort() {}
  };
  globalThis.__cb_fire_load = function () {
    fire("document", new Event("DOMContentLoaded"), documentObj);
    fire("window", new Event("DOMContentLoaded"), globalThis);
    fire("window", new Event("load"), globalThis);
    if (typeof globalThis.onload === "function") { try { globalThis.onload(new Event("load")); } catch (e) {} }
  };
})();
