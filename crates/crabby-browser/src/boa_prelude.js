(function () {
const __H={append:globalThis.__cb_append,assigned_nodes:globalThis.__cb_assigned_nodes,attach_shadow:globalThis.__cb_attach_shadow,attr:globalThis.__cb_attr,attrs:globalThis.__cb_attrs,body:globalThis.__cb_body,by_class:globalThis.__cb_by_class,by_id:globalThis.__cb_by_id,by_tag:globalThis.__cb_by_tag,child_nodes:globalThis.__cb_child_nodes,children:globalThis.__cb_children,clone:globalThis.__cb_clone,cookie_get:globalThis.__cb_cookie_get,cookie_set:globalThis.__cb_cookie_set,create:globalThis.__cb_create,create_comment:globalThis.__cb_create_comment,create_fragment:globalThis.__cb_create_fragment,create_text:globalThis.__cb_create_text,define_custom:globalThis.__cb_define_custom,docel:globalThis.__cb_docel,fetch2:globalThis.__cb_fetch2,has_attr:globalThis.__cb_has_attr,head:globalThis.__cb_head,inner_html:globalThis.__cb_inner_html,insert_before:globalThis.__cb_insert_before,is_connected:globalThis.__cb_is_connected,kind:globalThis.__cb_kind,log:globalThis.__cb_log,matches:globalThis.__cb_matches,navigate:globalThis.__cb_navigate,outer_html:globalThis.__cb_outer_html,parent:globalThis.__cb_parent,query:globalThis.__cb_query,rect:globalThis.__cb_rect,remove:globalThis.__cb_remove,remove_attr:globalThis.__cb_remove_attr,root:globalThis.__cb_root,set_attr:globalThis.__cb_set_attr,set_inner_html:globalThis.__cb_set_inner_html,set_text:globalThis.__cb_set_text,set_title:globalThis.__cb_set_title,shadow_host:globalThis.__cb_shadow_host,shadow_mode:globalThis.__cb_shadow_mode,shadow_root:globalThis.__cb_shadow_root,storage_clear:globalThis.__cb_storage_clear,storage_get:globalThis.__cb_storage_get,storage_remove:globalThis.__cb_storage_remove,storage_set:globalThis.__cb_storage_set,tag:globalThis.__cb_tag,template_content:globalThis.__cb_template_content,text:globalThis.__cb_text,title:globalThis.__cb_title};
for(const k of Object.keys(__H))delete globalThis['__cb_'+k];
if(!__CB_ALLOWS_EVAL__){const blocked=()=>{throw new EvalError("Content Security Policy blocked eval")};globalThis.eval=blocked;globalThis.Function=function(){throw new EvalError("Content Security Policy blocked Function")};}
// Crabby Browser Web API prelude for Boa (ours, 2026-12-26).
// Element wrappers hold only numeric arena ids (__id).
  const __driver = {};
  globalThis["__cb___CB_TOKEN__"] = __driver;
  const wrapCache = new Map();
  function ids(csv) { return csv === "" ? [] : csv.split(",").map(Number); }
  class Event {
    constructor(type, opts) {
      this.type = String(type);
      this.bubbles = !!(opts && opts.bubbles);
      this.cancelable = !!(opts && opts.cancelable);
      this.composed = !!(opts && opts.composed);
      this.target = null; this.currentTarget = null;
      this.defaultPrevented = false; this.eventPhase = 0;
      this.timeStamp = Date.now(); this.isTrusted = false;
      this._path = [];
    }
    preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
    stopPropagation() { this._stopped = true; }
    stopImmediatePropagation() { this._stopped = true; this._immediate = true; }
    composedPath() { return this._path.slice(); }
  }
  class CustomEvent extends Event { constructor(type, opts) { super(type, opts); this.detail = opts && opts.detail; } }
  class UIEvent extends Event { constructor(type, opts) { super(type, opts); this.view = (opts && opts.view) || null; this.detail = (opts && opts.detail) || 0; } }
  class MouseEvent extends UIEvent {
    constructor(type, opts) { super(type, opts); opts = opts || {}; this.clientX = opts.clientX || 0; this.clientY = opts.clientY || 0; this.screenX = opts.screenX || 0; this.screenY = opts.screenY || 0; this.button = opts.button || 0; this.buttons = opts.buttons || 0; this.ctrlKey = !!opts.ctrlKey; this.shiftKey = !!opts.shiftKey; this.altKey = !!opts.altKey; this.metaKey = !!opts.metaKey; this.relatedTarget = opts.relatedTarget || null; }
    get offsetX() { return this.clientX; } get offsetY() { return this.clientY; }
  }
  class PointerEvent extends MouseEvent { constructor(type, opts) { super(type, opts); opts = opts || {}; this.pointerId = opts.pointerId || 1; this.pointerType = opts.pointerType || "mouse"; this.isPrimary = opts.isPrimary !== false; this.width = opts.width || 1; this.height = opts.height || 1; this.pressure = opts.pressure || 0; } }
  class KeyboardEvent extends UIEvent { constructor(type, opts) { super(type, opts); opts = opts || {}; this.key = opts.key || ""; this.code = opts.code || ""; this.ctrlKey = !!opts.ctrlKey; this.shiftKey = !!opts.shiftKey; this.altKey = !!opts.altKey; this.metaKey = !!opts.metaKey; this.repeat = !!opts.repeat; this.location = opts.location || 0; } }
  class InputEvent extends UIEvent { constructor(type, opts) { super(type, opts); opts = opts || {}; this.data = opts.data || null; this.inputType = opts.inputType || ""; this.isComposing = !!opts.isComposing; } }
  class FocusEvent extends UIEvent { constructor(type, opts) { super(type, opts); this.relatedTarget = (opts && opts.relatedTarget) || null; } }
  class WheelEvent extends MouseEvent { constructor(type, opts) { super(type, opts); opts = opts || {}; this.deltaX = opts.deltaX || 0; this.deltaY = opts.deltaY || 0; this.deltaZ = opts.deltaZ || 0; this.deltaMode = opts.deltaMode || 0; } }
  class TouchEvent extends UIEvent { constructor(type, opts) { super(type, opts); opts = opts || {}; this.touches = opts.touches || []; this.targetTouches = opts.targetTouches || []; this.changedTouches = opts.changedTouches || []; } }
  class MessageEvent extends Event { constructor(type, opts) { super(type, opts); opts = opts || {}; this.data = opts.data; this.origin = opts.origin || ""; this.source = opts.source || null; this.ports = opts.ports || []; } }
  class ErrorEvent extends Event { constructor(type, opts) { super(type, opts); opts = opts || {}; this.message = opts.message || ""; this.filename = opts.filename || ""; this.lineno = opts.lineno || 0; this.colno = opts.colno || 0; this.error = opts.error || null; } }
  const listeners = new Map(); // key -> [{type, fn, capture, once}]
  function listenerOpts(opts) {
    if (typeof opts === "boolean") return { capture: opts, once: false, passive: false };
    opts = opts || {};
    return { capture: !!opts.capture, once: !!opts.once, passive: !!opts.passive };
  }
  function addListener(key, type, fn, opts) {
    if (typeof fn !== "function" && !(fn && typeof fn.handleEvent === "function")) return;
    const o = listenerOpts(opts);
    if (!listeners.has(key)) listeners.set(key, []);
    const list = listeners.get(key);
    if (list.some(x => x.type === type && x.fn === fn && x.capture === o.capture)) return;
    list.push({ type, fn, capture: o.capture, once: o.once, passive: o.passive });
  }
  function removeListener(key, type, fn, opts) {
    const l = listeners.get(key); if (!l) return;
    const o = listenerOpts(opts);
    listeners.set(key, l.filter(x => !(x.type === type && x.fn === fn && x.capture === o.capture)));
  }
  function callListener(x, current, ev) {
    try {
      if (typeof x.fn === "function") x.fn.call(current, ev);
      else x.fn.handleEvent(ev);
    } catch (e) { __H.log("listener error: " + e); }
  }
  function fire(key, ev, targetObj) {
    const list = (listeners.get(key) || []).filter(x => x.type === ev.type);
    ev.target = targetObj; ev.currentTarget = targetObj; ev.eventPhase = 2;
    ev._path = [targetObj];
    for (const x of list) {
      callListener(x, targetObj, ev);
      if (x.once) removeListener(key, x.type, x.fn, x);
      if (ev._immediate) break;
    }
    ev.currentTarget = null; ev.eventPhase = 0;
    return !ev.defaultPrevented;
  }
  function dispatchPath(target, ev) {
    // Composed path: element ancestors, crossing shadow roots
    // only for composed events, then document, then window.
    const path = [];
    let node = target;
    while (node) {
      path.push(node);
      let parent = node.parentNode;
      if (!parent && node.__id !== undefined) {
        const host = __H.shadow_host(node.__id);
        if (host >= 0) {
          if (!ev.composed && node !== target) break;
          parent = wrap(host);
          if (!ev.composed) { path.push(parent); break; }
        }
      }
      node = parent;
    }
    path.push(documentObj, globalThis);
    ev._path = path.slice();
    ev.target = target;
    const keyOf = (obj) => obj === documentObj ? "document" : obj === globalThis ? "window" : "el" + obj.__id;
    const runPhase = (objs, phase, captureWanted) => {
      for (const obj of objs) {
        if (ev._stopped) return;
        const list = (listeners.get(keyOf(obj)) || []).filter(x => x.type === ev.type && (phase === 2 || x.capture === captureWanted));
        if (!list.length) continue;
        ev.currentTarget = obj; ev.eventPhase = phase;
        // Retarget: listeners outside a shadow tree see the host.
        ev.target = retarget(target, obj);
        for (const x of list) {
          callListener(x, obj, ev);
          if (x.once) removeListener(keyOf(obj), x.type, x.fn, x);
          if (ev._immediate) break;
        }
      }
    };
    runPhase(path.slice(1).reverse(), 1, true);
    if (!ev._stopped) runPhase([target], 2, false);
    if (ev.bubbles && !ev._stopped) runPhase(path.slice(1), 3, false);
    ev.target = target; ev.currentTarget = null; ev.eventPhase = 0;
    return !ev.defaultPrevented;
  }
  function retarget(target, listenerObj) {
    let t = target;
    while (t && t.__id !== undefined) {
      const root = rootOf(t);
      if (!root || root === documentObj) return t;
      const hostId = root.__id !== undefined ? __H.shadow_host(root.__id) : -1;
      if (hostId < 0) return t;
      if (listenerObj && listenerObj.__id !== undefined && rootOf(listenerObj) === root) return t;
      t = wrap(hostId);
    }
    return t;
  }
  function rootOf(node) {
    let cur = node;
    while (cur && cur.__id !== undefined) {
      const parent = cur.parentNode;
      if (!parent) {
        const host = __H.shadow_host(cur.__id);
        return host >= 0 ? cur : documentObj;
      }
      cur = parent;
    }
    return documentObj;
  }
  __driver.listener_count = function () { let n = 0; for (const l of listeners.values()) n += l.length; return n; };
  __driver.dispatch_by_id = function (id, type) {
    const el = wrap(id);
    if (!el) return false;
    return dispatchPath(el, new Event(String(type), { bubbles: true, cancelable: true }));
  };

  let pendingElementId = null;
  const customRegistry = new Map();
  const customWaiters = new Map();
  const dynamicScripts = [];
  const queuedScriptIds = new Set();
  function queueDynamicScript(el) {
    if (!el || el.localName !== "script" || queuedScriptIds.has(el.__id)) return;
    if (!el.isConnected) return;
    queuedScriptIds.add(el.__id);
    const src = el.getAttribute("src");
    dynamicScripts.push({
      src: src || "",
      inline: src ? "" : el.textContent,
      nonce: el.getAttribute("nonce") || "",
      integrity: el.getAttribute("integrity") || "",
      type: (el.getAttribute("type") || "").trim().toLowerCase(),
    });
  }
  __driver.take_dynamic_scripts = function () {
    return JSON.stringify(dynamicScripts.splice(0));
  };
  function subtreeElements(root) {
    const out = [];
    const walk = (el) => {
      if (!el || el.__id === undefined) return;
      if (el.nodeType === 1) out.push(el);
      for (const c of el.childNodes) walk(c);
      const sr = el.__shadowRootObj;
      if (sr) for (const c of sr.childNodes) walk(c);
    };
    walk(root);
    return out;
  }
  function notifyLifecycle(root, connected) {
    if (customRegistry.size === 0) {
      if (connected && root && root.localName === "script") queueDynamicScript(root);
      return;
    }
    for (const el of subtreeElements(root)) {
      if (connected) queueDynamicScript(el);
      const def = customRegistry.get(el.localName);
      if (!def) continue;
      if (!el.__cbUpgraded && !(el instanceof def.ctor)) upgradeElement(el, def);
      try {
        if (connected && !el.__cbConnected) {
          el.__cbConnected = true;
          if (typeof el.connectedCallback === "function") el.connectedCallback();
        } else if (!connected && el.__cbConnected) {
          el.__cbConnected = false;
          if (typeof el.disconnectedCallback === "function") el.disconnectedCallback();
        }
      } catch (e) { __H.log("lifecycle error: " + e); }
    }
  }
  function notifyAttribute(el, name, oldValue, newValue) {
    if (oldValue === newValue) return;
    recordMutation({ type: "attributes", target: el, attributeName: name, oldValue });
    const def = customRegistry.get(el.localName);
    if (def && def.observed.includes(name) && typeof el.attributeChangedCallback === "function") {
      try { el.attributeChangedCallback(name, oldValue, newValue); }
      catch (e) { __H.log("attributeChanged error: " + e); }
    }
  }
  function setAttrObserved(el, name, value) {
    const old = __H.attr(el.__id, name);
    __H.set_attr(el.__id, name, String(value));
    notifyAttribute(el, name, old, String(value));
  }
  function removeAttrObserved(el, name) {
    const old = __H.attr(el.__id, name);
    __H.remove_attr(el.__id, name);
    notifyAttribute(el, name, old, null);
  }
  const mutationObservers = new Set();
  function recordMutation(record) {
    for (const obs of mutationObservers) obs._maybeRecord(record);
  }
  class Element {
    constructor(id) {
      this.__id = id !== undefined ? id : pendingElementId;
      pendingElementId = null;
    }
    get tagName() { return __H.tag(this.__id).toUpperCase(); }
    get localName() { return __H.tag(this.__id); }
    get nodeName() { return this.tagName; }
    get nodeType() { return __H.kind(this.__id) || 1; }
    get isConnected() { return __H.is_connected(this.__id); }
    get ownerDocument() { return documentObj; }
    get baseURI() { return __CB_URL__; }
    get namespaceURI() { return "http://www.w3.org/1999/xhtml"; }
    get prefix() { return null; }
    get nodeValue() { return this.nodeType === 3 || this.nodeType === 8 ? __H.text(this.__id) : null; }
    set nodeValue(v) { if (this.nodeType === 3 || this.nodeType === 8) __H.set_text(this.__id, v == null ? "" : String(v)); }
    get data() { return this.nodeValue || ""; }
    set data(v) { this.nodeValue = v; }
    get firstChild() { return this.childNodes[0] || null; }
    get lastChild() { const c = this.childNodes; return c[c.length - 1] || null; }
    get nextSibling() { const p = this.parentNode; if (!p) return null; const s = p.childNodes; const i = s.findIndex(e => e.__id === this.__id); return s[i + 1] || null; }
    get previousSibling() { const p = this.parentNode; if (!p) return null; const s = p.childNodes; const i = s.findIndex(e => e.__id === this.__id); return s[i - 1] || null; }
    hasChildNodes() { return this.childNodes.length > 0; }
    getRootNode() { return rootOf(this); }
    get shadowRoot() {
      const r = __H.shadow_root(this.__id);
      if (r < 0) return null;
      if (__H.shadow_mode(r) === "closed") return null;
      return wrap(r);
    }
    attachShadow(opts) {
      const existing = __H.shadow_root(this.__id);
      if (existing >= 0) throw new Error("shadow root already attached");
      const mode = opts && opts.mode === "closed" ? "closed" : "open";
      const id = __H.attach_shadow(this.__id, mode);
      if (id < 0) throw new Error("attachShadow not supported on this element");
      const root = wrap(id);
      root.__delegatesFocus = !!(opts && opts.delegatesFocus);
      this.__shadowRootObj = root;
      return root;
    }
    get assignedSlot() {
      const parent = this.parentNode;
      if (!parent) return null;
      const sr = parent.__shadowRootObj || parent.shadowRoot;
      if (!sr) return null;
      const want = this.getAttribute("slot") || "";
      return sr.querySelectorAll("slot").find(sl => (sl.getAttribute("name") || "") === want) || null;
    }
    get slot() { return this.getAttribute("slot") || ""; }
    set slot(v) { setAttrObserved(this, "slot", v); }
    get id() { return __H.attr(this.__id, "id") || ""; }
    set id(v) { setAttrObserved(this, "id", v); }
    get className() { return __H.attr(this.__id, "class") || ""; }
    set className(v) { setAttrObserved(this, "class", v); }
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
        get(_, k) { const v = __H.attr(self.__id, "data-" + String(k).replace(/[A-Z]/g, m => "-" + m.toLowerCase())); return v === null ? undefined : v; },
        set(_, k, v) { __H.set_attr(self.__id, "data-" + String(k).replace(/[A-Z]/g, m => "-" + m.toLowerCase()), String(v)); return true; }
      });
    }
    get style() {
      if (!this._style) {
        const self = this; const props = {};
        const css = __H.attr(this.__id, "style") || "";
        css.split(";").forEach(d => { const i = d.indexOf(":"); if (i > 0) props[d.slice(0, i).trim()] = d.slice(i + 1).trim(); });
        const kebab = k => String(k).startsWith("--") ? String(k) : String(k).replace(/[A-Z]/g, m => "-" + m.toLowerCase());
        const serialize = t => __H.set_attr(self.__id, "style", Object.entries(t).map(([a, b]) => kebab(a) + ": " + b).join("; "));
        this._style = new Proxy(props, {
          set(t, k, v) { if (k === "cssText") { for (const key of Object.keys(t)) delete t[key]; String(v).split(";").forEach(d => { const i = d.indexOf(":"); if (i > 0) t[d.slice(0, i).trim()] = d.slice(i + 1).trim(); }); } else t[kebab(k)] = v; serialize(t); return true; },
          get(t, k) { if (k === "cssText") return Object.entries(t).map(([a, b]) => kebab(a) + ": " + b).join("; "); if (k === "setProperty") return (a, b) => { t[kebab(a)] = b; serialize(t); }; if (k === "getPropertyValue") return a => t[kebab(a)] || ""; if (k === "removeProperty") return a => { const old = t[kebab(a)] || ""; delete t[kebab(a)]; serialize(t); return old; }; return t[kebab(k)] || ""; }
        });
      }
      return this._style;
    }
    get textContent() { return __H.text(this.__id); }
    set textContent(v) { __H.set_text(this.__id, v == null ? "" : String(v)); }
    get innerText() { return this.textContent; }
    set innerText(v) { this.textContent = v; }
    get innerHTML() { return __H.inner_html(this.__id); }
    set innerHTML(v) {
      const before = customRegistry.size ? subtreeElements(this) : [];
      __H.set_inner_html(this.__id, unwrapTrusted(v));
      for (const el of before) if (el !== this) notifyLifecycle(el, false);
      notifyLifecycle(this, this.isConnected);
      recordMutation({ type: "childList", target: this, addedNodes: this.childNodes, removedNodes: [] });
    }
    setHTMLUnsafe(v) { this.innerHTML = v; }
    insertAdjacentHTML(position, html) {
      const frag = documentObj.createDocumentFragment();
      const holder = documentObj.createElement("div");
      holder.innerHTML = unwrapTrusted(html);
      while (holder.firstChild) frag.appendChild(holder.firstChild);
      this.insertAdjacentElement(position, frag);
    }
    insertAdjacentText(position, text) {
      this.insertAdjacentElement(position, documentObj.createTextNode(String(text)));
    }
    insertAdjacentElement(position, el) {
      const pos = String(position).toLowerCase();
      if (pos === "beforebegin") { if (this.parentNode) this.parentNode.insertBefore(el, this); }
      else if (pos === "afterbegin") this.insertBefore(el, this.firstChild);
      else if (pos === "beforeend") this.appendChild(el);
      else if (pos === "afterend") { if (this.parentNode) this.parentNode.insertBefore(el, this.nextSibling); }
      else throw new Error("invalid position");
      return el;
    }
    before(...nodes) { for (const nd of nodes) this.insertAdjacentElement("beforebegin", typeof nd === "string" ? documentObj.createTextNode(nd) : nd); }
    after(...nodes) { for (const nd of nodes.slice().reverse()) this.insertAdjacentElement("afterend", typeof nd === "string" ? documentObj.createTextNode(nd) : nd); }
    replaceWith(...nodes) { this.before(...nodes); this.remove(); }
    get outerHTML() { return __H.outer_html(this.__id); }
    get children() { return ids(__H.children(this.__id)).map(wrap); }
    get childNodes() { return ids(__H.child_nodes(this.__id)).map(wrap); }
    get childElementCount() { return this.children.length; }
    get firstElementChild() { return this.children[0] || null; }
    get lastElementChild() { const c = this.children; return c[c.length - 1] || null; }
    get parentNode() { const p = __H.parent(this.__id); return p < 0 ? null : wrap(p); }
    get parentElement() { return this.parentNode; }
    get nextElementSibling() { const p = this.parentNode; if (!p) return null; const s = p.children; const i = s.findIndex(e => e.__id === this.__id); return s[i + 1] || null; }
    get previousElementSibling() { const p = this.parentNode; if (!p) return null; const s = p.children; const i = s.findIndex(e => e.__id === this.__id); return s[i - 1] || null; }
    get attributes() {
      const raw = __H.attrs(this.__id);
      const list = raw === "" ? [] : raw.split("\u0002").map(pair => {
        const i = pair.indexOf("\u0001");
        return { name: pair.slice(0, i), value: pair.slice(i + 1), localName: pair.slice(0, i), namespaceURI: null, prefix: null };
      });
      list.item = (i) => list[i] || null;
      list.getNamedItem = (n) => list.find(a => a.name === n) || null;
      return list;
    }
    getAttributeNames() { return this.attributes.map(a => a.name); }
    hasAttributes() { return this.attributes.length > 0; }
    toggleAttribute(name, force) {
      const has = this.hasAttribute(name);
      const want = force === undefined ? !has : !!force;
      if (want) this.setAttribute(name, ""); else this.removeAttribute(name);
      return want;
    }
    getAttribute(n) { return __H.attr(this.__id, String(n)); }
    setAttribute(n, v) { setAttrObserved(this, String(n).toLowerCase(), v); }
    removeAttribute(n) { removeAttrObserved(this, String(n).toLowerCase()); }
    hasAttribute(n) { return __H.has_attr(this.__id, String(n)); }
    appendChild(child) {
      if (child && child.__id !== undefined) {
        const wasConnected = child.isConnected;
        const moved = child.nodeType === 11 ? child.childNodes.slice() : [child];
        __H.append(this.__id, child.__id);
        recordMutation({ type: "childList", target: this, addedNodes: moved, removedNodes: [] });
        if (this.isConnected) for (const m of moved) notifyLifecycle(m, true);
        else if (wasConnected) for (const m of moved) notifyLifecycle(m, false);
      }
      return child;
    }
    append(...nodes) { for (const nd of nodes) { if (typeof nd === "string") { const t = __H.create_text(nd); __H.append(this.__id, t); } else this.appendChild(nd); } }
    prepend(...nodes) { const first = this.children[0]; for (const nd of nodes) { if (typeof nd === "string") { const t = __H.create_text(nd); __H.insert_before(this.__id, t, first ? first.__id : -1); } else __H.insert_before(this.__id, nd.__id, first ? first.__id : -1); } }
    insertBefore(child, before) {
      const moved = child.nodeType === 11 ? child.childNodes.slice() : [child];
      __H.insert_before(this.__id, child.__id, before ? before.__id : -1);
      recordMutation({ type: "childList", target: this, addedNodes: moved, removedNodes: [] });
      if (this.isConnected) for (const m of moved) notifyLifecycle(m, true);
      return child;
    }
    removeChild(child) { notifyLifecycle(child, false); __H.remove(child.__id); return child; }
    replaceChild(nw, old) { this.insertBefore(nw, old); this.removeChild(old); return old; }
    remove() { notifyLifecycle(this, false); __H.remove(this.__id); recordMutation({ type: "childList", target: this.parentNode, addedNodes: [], removedNodes: [this] }); }
    querySelector(sel) { const r = ids(__H.query(this.__id, String(sel))); return r.length ? wrap(r[0]) : null; }
    querySelectorAll(sel) { return ids(__H.query(this.__id, String(sel))).map(wrap); }
    getElementsByTagName(tag) { return ids(__H.by_tag(this.__id, String(tag))).map(wrap); }
    getElementsByClassName(c) { return ids(__H.by_class(this.__id, String(c))).map(wrap); }
    closest(sel) { let el = this; while (el) { if (el.matches && el.matches(sel)) return el; el = el.parentElement; } return null; }
    matches(sel) {
      const s = String(sel).trim();
      if (s.startsWith(":scope")) return true;
      return __H.matches(this.__id, s);
    }
    contains(other) { if (!other) return false; let el = other; while (el) { if (el.__id === this.__id) return true; el = el.parentElement; } return false; }
    addEventListener(type, fn, opts) { addListener("el" + this.__id, type, fn, opts); }
    removeEventListener(type, fn, opts) { removeListener("el" + this.__id, type, fn, opts); }
    dispatchEvent(ev) { return dispatchPath(this, ev); }
    click() { this.dispatchEvent(new Event("click", { bubbles: true })); }
    focus() {} blur() {}
    __rect() {
      const raw = __H.rect(this.__id);
      if (!raw) return null;
      const v = raw.split(",").map(Number);
      return { x: v[0], y: v[1], w: v[2], h: v[3], cw: v[4], ch: v[5], sw: v[6], sh: v[7] };
    }
    getBoundingClientRect() {
      const r = this.__rect();
      if (!r) return { x: 0, y: 0, top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0, toJSON() { return this; } };
      const sx = globalThis.scrollX || 0, sy = globalThis.scrollY || 0;
      const left = r.x - sx, top = r.y - sy;
      return { x: left, y: top, top, left, right: left + r.w, bottom: top + r.h, width: r.w, height: r.h, toJSON() { return this; } };
    }
    getClientRects() { const r = this.getBoundingClientRect(); return r.width || r.height ? [r] : []; }
    get offsetWidth() { const r = this.__rect(); return r ? Math.round(r.w) : 0; }
    get offsetHeight() { const r = this.__rect(); return r ? Math.round(r.h) : 0; }
    get offsetLeft() { const r = this.__rect(); return r ? Math.round(r.x) : 0; }
    get offsetTop() { const r = this.__rect(); return r ? Math.round(r.y) : 0; }
    get offsetParent() { return this.parentElement && this.localName !== "body" ? this.parentElement : null; }
    get clientWidth() { const r = this.__rect(); return r ? Math.round(r.cw) : 0; }
    get clientHeight() { const r = this.__rect(); return r ? Math.round(r.ch) : 0; }
    get clientLeft() { const r = this.__rect(); return r ? Math.round((r.w - r.cw) / 2) : 0; }
    get clientTop() { const r = this.__rect(); return r ? Math.round((r.h - r.ch) / 2) : 0; }
    get scrollWidth() { const r = this.__rect(); return r ? Math.round(r.sw) : 0; }
    get scrollHeight() { const r = this.__rect(); return r ? Math.round(r.sh) : 0; }
    scrollIntoView() {}
    cloneNode(deep) { return wrap(__H.clone(this.__id, deep ? 1 : 0)); }
    normalize() {}
    compareDocumentPosition(other) { return this === other ? 0 : 1; }
    canPlayType() { return ""; }
    play() { return Promise.reject(new Error("media playback not supported yet")); }
    pause() {} load() {}
    get readyState() { return this.localName === "video" || this.localName === "audio" ? 0 : undefined; }
    get paused() { return true; }
    get ended() { return false; }
    get currentTime() { return 0; } set currentTime(v) {}
    get duration() { return NaN; }
    animate() { return { finished: Promise.resolve(), cancel() {}, finish() {}, play() {}, pause() {}, addEventListener() {}, removeEventListener() {} }; }
    getAnimations() { return []; }
    requestFullscreen() { return Promise.reject(new Error("fullscreen not supported")); }
    setPointerCapture() {} releasePointerCapture() {} hasPointerCapture() { return false; }
    attachInternals() { return { setFormValue() {}, setValidity() {}, checkValidity: () => true, reportValidity: () => true, states: new Set(), role: null, ariaLabel: null }; }
    showPopover() {} hidePopover() {} togglePopover() {}
    get tabIndex() { const v = this.getAttribute("tabindex"); return v === null ? -1 : parseInt(v, 10) || 0; }
    set tabIndex(v) { this.setAttribute("tabindex", String(v)); }
    get role() { return this.getAttribute("role"); }
    set role(v) { if (v == null) this.removeAttribute("role"); else this.setAttribute("role", v); }
  }
  class HTMLElement extends Element {}
  class HTMLTemplateElement extends HTMLElement {
    get content() { return wrap(__H.template_content(this.__id)); }
    get innerHTML() { const c = this.content; return c ? __H.inner_html(c.__id) : ""; }
    set innerHTML(v) { const c = this.content; if (c) __H.set_inner_html(c.__id, unwrapTrusted(v)); }
  }
  class HTMLSlotElement extends HTMLElement {
    get name() { return this.getAttribute("name") || ""; }
    set name(v) { this.setAttribute("name", v); }
    assignedNodes(opts) {
      const assigned = ids(__H.assigned_nodes(this.__id)).map(wrap);
      const nodes = assigned.length ? assigned : this.childNodes;
      if (opts && opts.flatten) {
        const out = [];
        for (const n of nodes) {
          if (n.localName === "slot") out.push(...n.assignedNodes(opts));
          else out.push(n);
        }
        return out;
      }
      return nodes;
    }
    assignedElements(opts) { return this.assignedNodes(opts).filter(n => n.nodeType === 1); }
    assign(...nodes) { for (const n of nodes) if (n && n.setAttribute) n.setAttribute("slot", this.name); }
  }
  class DocumentFragment extends Element {
    get host() { const h = __H.shadow_host(this.__id); return h < 0 ? null : wrap(h); }
  }
  class ShadowRoot extends DocumentFragment {
    get mode() { return __H.shadow_mode(this.__id) || "open"; }
    get delegatesFocus() { return !!this.__delegatesFocus; }
    get activeElement() { return null; }
    get adoptedStyleSheets() { return this.__adopted || (this.__adopted = []); }
    set adoptedStyleSheets(v) { setAdoptedStyleSheets(this, v); }
    getElementById(id) { return this.querySelectorAll("[id]").find(e => e.id === String(id)) || null; }
    get innerHTML() { return __H.inner_html(this.__id); }
    set innerHTML(v) {
      __H.set_inner_html(this.__id, unwrapTrusted(v));
      notifyLifecycle(this, this.isConnected);
    }
  }
  function wrap(id) {
    if (id === null || id === undefined || id < 0) return null;
    if (wrapCache.has(id)) return wrapCache.get(id);
    const kind = __H.kind(id);
    const tag = kind === 1 ? __H.tag(id) : "";
    let obj;
    if (kind === 11 && __H.shadow_host(id) >= 0) obj = new ShadowRoot(id);
    else if (kind === 11) obj = new DocumentFragment(id);
    else if (tag === "template") obj = new HTMLTemplateElement(id);
    else if (tag === "slot") obj = new HTMLSlotElement(id);
    else if (kind === 1 && customRegistry.has(tag)) {
      pendingElementId = id;
      try { obj = Reflect.construct(customRegistry.get(tag).ctor, []); }
      catch (e) { __H.log("custom element construct error: " + e); obj = new HTMLElement(id); }
      if (obj.__id === undefined) obj.__id = id;
    } else if (kind === 1) obj = new HTMLElement(id);
    else obj = new Element(id);
    wrapCache.set(id, obj);
    if (kind === 1 && customRegistry.has(tag)) {
      const def = customRegistry.get(tag);
      for (const name of def.observed) {
        const v = __H.attr(id, name);
        if (v !== null && typeof obj.attributeChangedCallback === "function") {
          try { obj.attributeChangedCallback(name, null, v); } catch (e) { __H.log("attributeChanged error: " + e); }
        }
      }
    }
    return obj;
  }
  function upgradeElement(el, def) {
    if (!el || el.__cbUpgraded) return;
    el.__cbUpgraded = true;
    try { Object.setPrototypeOf(el, def.ctor.prototype); } catch (e) {}
    for (const name of def.observed) {
      const v = el.getAttribute(name);
      if (v !== null && typeof el.attributeChangedCallback === "function") {
        try { el.attributeChangedCallback(name, null, v); } catch (e) { __H.log("attributeChanged error: " + e); }
      }
    }
    if (el.isConnected) notifyLifecycle(el, true);
  }
  const customElementsObj = {
    define(name, ctor, options) {
      name = String(name).toLowerCase();
      if (!name.includes("-")) throw new Error("custom element name must contain a hyphen: " + name);
      if (customRegistry.has(name)) throw new Error("custom element already defined: " + name);
      if (typeof ctor !== "function") throw new TypeError("constructor must be a function");
      const observed = (ctor.observedAttributes || []).map(String);
      const def = { ctor, observed, options: options || {} };
      customRegistry.set(name, def); __H.define_custom(name);
      const waiters = customWaiters.get(name) || [];
      customWaiters.delete(name);
      for (const resolve of waiters) resolve(ctor);
      // Upgrade parser-created elements already in the tree.
      const root = wrap(__H.root());
      for (const el of subtreeElements(root)) {
        if (el.localName === name) upgradeElement(el, def);
      }
      // Detached pre-definition elements upgrade on insertion
      // via wrap()/append funnels; scanning the whole wrapper
      // cache per define is quadratic on Polymer shells.
    },
    get(name) { const d = customRegistry.get(String(name).toLowerCase()); return d ? d.ctor : undefined; },
    getName(ctor) { for (const [name, d] of customRegistry) if (d.ctor === ctor) return name; return null; },
    whenDefined(name) {
      name = String(name).toLowerCase();
      const d = customRegistry.get(name);
      if (d) return Promise.resolve(d.ctor);
      return new Promise(resolve => {
        if (!customWaiters.has(name)) customWaiters.set(name, []);
        customWaiters.get(name).push(resolve);
      });
    },
    upgrade(root) {
      for (const el of subtreeElements(root)) {
        const def = customRegistry.get(el.localName);
        if (def) upgradeElement(el, def);
      }
    }
  };
  // Trusted Types (permissive identity; enforcement not claimed)
  class TrustedHTML { constructor(v) { this._v = String(v); } toString() { return this._v; } }
  class TrustedScript { constructor(v) { this._v = String(v); } toString() { return this._v; } }
  class TrustedScriptURL { constructor(v) { this._v = String(v); } toString() { return this._v; } }
  function unwrapTrusted(v) {
    if (v instanceof TrustedHTML || v instanceof TrustedScript || v instanceof TrustedScriptURL) return v.toString();
    return String(v);
  }
  const trustedPolicies = new Map();
  const trustedTypesObj = {
    createPolicy(name, rules) {
      name = String(name);
      if (trustedPolicies.has(name)) throw new Error("trusted type policy already exists: " + name);
      rules = rules || {};
      const policy = {
        name,
        createHTML(input, ...args) { return new TrustedHTML(rules.createHTML ? rules.createHTML(String(input), ...args) : String(input)); },
        createScript(input, ...args) { return new TrustedScript(rules.createScript ? rules.createScript(String(input), ...args) : String(input)); },
        createScriptURL(input, ...args) { return new TrustedScriptURL(rules.createScriptURL ? rules.createScriptURL(String(input), ...args) : String(input)); }
      };
      trustedPolicies.set(name, policy);
      if (name === "default") this.defaultPolicy = policy;
      return policy;
    },
    getPolicy(name) { return trustedPolicies.get(String(name)) || null; },
    isHTML(v) { return v instanceof TrustedHTML; },
    isScript(v) { return v instanceof TrustedScript; },
    isScriptURL(v) { return v instanceof TrustedScriptURL; },
    get emptyHTML() { return new TrustedHTML(""); },
    get emptyScript() { return new TrustedScript(""); },
    defaultPolicy: null
  };
  // Constructable stylesheets materialized as <style> nodes.
  class CSSStyleSheet {
    constructor(opts) {
      this.__text = "";
      this.disabled = false;
      this.media = { mediaText: (opts && opts.media) || "" };
      this.__nodes = [];
    }
    replaceSync(text) {
      this.__text = String(text);
      for (const node of this.__nodes) node.textContent = this.__text;
    }
    replace(text) { this.replaceSync(text); return Promise.resolve(this); }
    insertRule(rule, index) {
      const rules = this.__text ? this.__text.split("}").filter(x => x.trim()).map(x => x + "}") : [];
      const i = index === undefined ? rules.length : Math.max(0, Math.min(index, rules.length));
      rules.splice(i, 0, String(rule));
      this.replaceSync(rules.join("\n"));
      return i;
    }
    deleteRule(index) {
      const rules = this.__text ? this.__text.split("}").filter(x => x.trim()).map(x => x + "}") : [];
      rules.splice(index, 1);
      this.replaceSync(rules.join("\n"));
    }
    get cssRules() {
      if (!this.__text.trim()) return [];
      return this.__text.split("}").filter(x => x.trim()).map(chunk => {
        const i = chunk.indexOf("{");
        return {
          selectorText: i >= 0 ? chunk.slice(0, i).trim() : "",
          cssText: chunk.trim() + "}",
          style: { cssText: i >= 0 ? chunk.slice(i + 1).trim() : "", getPropertyValue: () => "", setProperty() {}, removeProperty() {} }
        };
      });
    }
    get rules() { return this.cssRules; }
  }
  function setAdoptedStyleSheets(owner, sheets) {
    const list = Array.from(sheets || []);
    for (const sheet of list) {
      if (!(sheet instanceof CSSStyleSheet)) throw new TypeError("adoptedStyleSheets must contain CSSStyleSheet");
    }
    owner.__adopted = list;
    for (const sheet of list) {
      const node = documentObj.createElement("style");
      node.textContent = sheet.__text || "";
      sheet.__nodes.push(node);
      owner.appendChild(node);
    }
  }
  // Common reflected properties
  for (const prop of ["href", "src", "value", "name", "type", "alt", "title", "placeholder", "action", "method", "rel", "target", "width", "height"]) {
    Object.defineProperty(Element.prototype, prop, {
      get() { return __H.attr(this.__id, prop) || ""; },
      set(v) { __H.set_attr(this.__id, prop, String(v)); },
      configurable: true
    });
  }
  for (const prop of ["checked", "disabled", "hidden", "selected", "readOnly", "required"]) {
    Object.defineProperty(Element.prototype, prop, {
      get() { return __H.has_attr(this.__id, prop.toLowerCase()); },
      set(v) { if (v) __H.set_attr(this.__id, prop.toLowerCase(), ""); else __H.remove_attr(this.__id, prop.toLowerCase()); },
      configurable: true
    });
  }

  const timers = []; let timerSeq = 1;
  function setTimeout(fn, ms, ...args) { const id = timerSeq++; timers.push({ id, fn, ms: ms || 0, args, repeat: false }); return id; }
  function setInterval(fn, ms, ...args) { const id = timerSeq++; timers.push({ id, fn, ms: ms || 0, args, repeat: true }); return id; }
  function clearTimer(id) { const i = timers.findIndex(t => t.id === id); if (i >= 0) timers.splice(i, 1); }
  __driver.drain_timers = function () {
    let rounds = 0;
    while (timers.length && rounds < 300) {
      rounds++;
      timers.sort((a, b) => a.ms - b.ms);
      const t = timers.shift();
      try { if (typeof t.fn === "function") t.fn(...t.args); else if(__CB_ALLOWS_EVAL__) eval(String(t.fn)); } catch (e) { __H.log("timer error: " + e); }
      if (t.repeat) {
        t.fires = (t.fires || 0) + 1;
        if (t.fires < 3) timers.push(t);
      }
    }
  };

  function makeStorage(which) {
    return {
      getItem(k) { return __H.storage_get(which, String(k)); },
      setItem(k, v) { if (!__H.storage_set(which, String(k), String(v))) throw new DOMException("storage quota exceeded (5 MiB)", "QuotaExceededError"); },
      removeItem(k) { __H.storage_remove(which, String(k)); },
      clear() { __H.storage_clear(which); },
      key() { return null; }, length: 0
    };
  }

  const documentObj = {
    get documentElement() { return wrap(__H.docel()); },
    get body() { return wrap(__H.body()); },
    get head() { const h = __H.head(); return h < 0 ? null : wrap(h); },
    get title() { return __H.title(); },
    set title(v) { __H.set_title(String(v)); },
    get URL() { return __CB_URL__; },
    get documentURI() { return __CB_URL__; },
    get referrer() { return ""; },
    readyState: "complete",
    get cookie() { return __H.cookie_get(); },
    set cookie(v) { __H.cookie_set(String(v)); },
    getElementById(id) { const r = __H.by_id(String(id)); return r < 0 ? null : wrap(r); },
    querySelector(sel) { const r = ids(__H.query(__H.root(), String(sel))); return r.length ? wrap(r[0]) : null; },
    querySelectorAll(sel) { return ids(__H.query(__H.root(), String(sel))).map(wrap); },
    getElementsByTagName(tag) { return ids(__H.by_tag(__H.root(), String(tag))).map(wrap); },
    getElementsByClassName(c) { return ids(__H.by_class(__H.root(), String(c))).map(wrap); },
    createElement(tag, options) {
      const el = wrap(__H.create(String(tag).toLowerCase()));
      if (options && options.is) el.setAttribute("is", options.is);
      return el;
    },
    createElementNS(ns, tag) { return wrap(__H.create(String(tag).split(":").pop().toLowerCase())); },
    createTextNode(t) { return wrap(__H.create_text(String(t))); },
    createComment(t) { return wrap(__H.create_comment(String(t))); },
    createDocumentFragment() { return wrap(__H.create_fragment()); },
    importNode(node, deep) { return node && node.__id !== undefined ? wrap(__H.clone(node.__id, deep ? 1 : 0)) : node; },
    adoptNode(node) { return node; },
    createRange() { return new Range(); },
    createTreeWalker(root, whatToShow, filter) { return new TreeWalker(root, whatToShow, filter); },
    createNodeIterator(root, whatToShow, filter) { return new TreeWalker(root, whatToShow, filter); },
    createEvent(type) { return new Event(String(type).replace(/Event$/, "").toLowerCase()); },
    get activeElement() { return this.body; },
    get scrollingElement() { return this.documentElement; },
    get currentScript() { return null; },
    get defaultView() { return globalThis; },
    get compatMode() { return "CSS1Compat"; },
    get characterSet() { return "UTF-8"; },
    get charset() { return "UTF-8"; },
    get domain() { return locationObj.hostname; },
    get baseURI() { return __CB_URL__; },
    implementation: {
      hasFeature: () => true,
      createHTMLDocument(title) {
        const holder = documentObj.createElement("div");
        holder.innerHTML = "<title>" + String(title || "") + "</title>";
        return documentObj;
      },
      createDocumentType: () => null,
      createDocument: () => documentObj
    },
    fonts: {
      ready: Promise.resolve(), status: "loaded",
      check: () => true, load: () => Promise.resolve([]),
      add() {}, delete: () => false, clear() {}, forEach() {},
      addEventListener() {}, removeEventListener() {}
    },
    get adoptedStyleSheets() { return this.__adopted || (this.__adopted = []); },
    set adoptedStyleSheets(v) { setAdoptedStyleSheets(this.head || this.documentElement, v); this.__adopted = Array.from(v || []); },
    get styleSheets() { return this.getElementsByTagName("style").map(el => ({ cssRules: [], disabled: false, href: null, media: { mediaText: "" }, ownerNode: el })); },
    execCommand() { return false; },
    queryCommandSupported() { return false; },
    getSelection() { return { rangeCount: 0, anchorNode: null, focusNode: null, isCollapsed: true, toString: () => "", removeAllRanges() {}, addRange() {}, collapse() {}, selectAllChildren() {} }; },
    hasFocus() { return true; },
    addEventListener(type, fn, opts) { addListener("document", type, fn, opts); },
    removeEventListener(type, fn, opts) { removeListener("document", type, fn, opts); },
    dispatchEvent(ev) { return fire("document", ev, documentObj); },
    write() {}, writeln() {},
    get forms() { return this.getElementsByTagName("form"); },
    get links() { return this.getElementsByTagName("a"); },
    get images() { return this.getElementsByTagName("img"); },
    get scripts() { return this.getElementsByTagName("script"); },
    hidden: false, visibilityState: "visible"
  };

  const locationObj = {
    get href() { return __CB_URL__; },
    set href(v) { __H.navigate(String(v)); },
    get protocol() { try { return new URL(__CB_URL__).protocol; } catch (e) { return ""; } },
    get host() { try { return new URL(__CB_URL__).host; } catch (e) { return ""; } },
    get hostname() { try { return new URL(__CB_URL__).hostname; } catch (e) { return ""; } },
    get pathname() { try { return new URL(__CB_URL__).pathname; } catch (e) { return "/"; } },
    get search() { try { return new URL(__CB_URL__).search; } catch (e) { return ""; } },
    get hash() { try { return new URL(__CB_URL__).hash; } catch (e) { return ""; } },
    get origin() { try { return new URL(__CB_URL__).origin; } catch (e) { return ""; } },
    assign(v) { __H.navigate(String(v)); }, replace(v) { __H.navigate(String(v)); }, reload() {},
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
    sendBeacon() { return false; },
    userAgentData: {
      brands: [{ brand: "Crabby Browser", version: "0.2" }],
      mobile: false, platform: "Linux",
      getHighEntropyValues: () => Promise.resolve({ brands: [], mobile: false, platform: "Linux" }),
      toJSON() { return { brands: this.brands, mobile: false, platform: "Linux" }; }
    },
    connection: { effectiveType: "4g", downlink: 10, rtt: 50, saveData: false, addEventListener() {}, removeEventListener() {} },
    permissions: { query: () => Promise.resolve({ state: "prompt", addEventListener() {}, removeEventListener() {} }) },
    storage: { estimate: () => Promise.resolve({ quota: 0, usage: 0 }), persisted: () => Promise.resolve(false), persist: () => Promise.resolve(false) },
    mediaDevices: {
      enumerateDevices: () => Promise.resolve([]),
      getUserMedia: () => Promise.reject(new Error("media devices not supported")),
      getSupportedConstraints: () => ({}),
      addEventListener() {}, removeEventListener() {}
    },
    plugins: [], mimeTypes: [], pdfViewerEnabled: false,
    doNotTrack: null, webdriver: false,
    getBattery: () => Promise.resolve({ charging: true, level: 1, addEventListener() {}, removeEventListener() {} }),
    vibrate: () => false,
    share: () => Promise.reject(new Error("share not supported")),
    canShare: () => false
  };
  globalThis.localStorage = makeStorage("local");
  globalThis.sessionStorage = makeStorage("session");
  globalThis.console = {
    log(...a) { __H.log(a.map(String).join(" ")); },
    info(...a) { __H.log(a.map(String).join(" ")); },
    warn(...a) { __H.log("warn: " + a.map(String).join(" ")); },
    error(...a) { __H.log("error: " + a.map(String).join(" ")); },
    debug(...a) { __H.log(a.map(String).join(" ")); },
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
  globalThis.HTMLElement = HTMLElement;
  globalThis.Node = Element;
  globalThis.EventTarget = Element;
  globalThis.DocumentFragment = DocumentFragment;
  globalThis.ShadowRoot = ShadowRoot;
  globalThis.HTMLTemplateElement = HTMLTemplateElement;
  globalThis.HTMLSlotElement = HTMLSlotElement;
  globalThis.Text = Element;
  globalThis.Comment = Element;
  globalThis.customElements = customElementsObj;
  globalThis.trustedTypes = trustedTypesObj;
  globalThis.TrustedHTML = TrustedHTML;
  globalThis.TrustedScript = TrustedScript;
  globalThis.TrustedScriptURL = TrustedScriptURL;
  globalThis.CSSStyleSheet = CSSStyleSheet;
  globalThis.UIEvent = UIEvent;
  globalThis.MouseEvent = MouseEvent;
  globalThis.PointerEvent = PointerEvent;
  globalThis.KeyboardEvent = KeyboardEvent;
  globalThis.InputEvent = InputEvent;
  globalThis.FocusEvent = FocusEvent;
  globalThis.WheelEvent = WheelEvent;
  globalThis.TouchEvent = TouchEvent;
  globalThis.MessageEvent = MessageEvent;
  globalThis.ErrorEvent = ErrorEvent;
  globalThis.addEventListener = function (type, fn, opts) { addListener("window", type, fn, opts); };
  globalThis.removeEventListener = function (type, fn, opts) { removeListener("window", type, fn, opts); };
  globalThis.dispatchEvent = function (ev) { return fire("window", ev, globalThis); };
  globalThis.innerWidth = 1280; globalThis.innerHeight = 800;
  globalThis.outerWidth = 1280; globalThis.outerHeight = 800;
  globalThis.devicePixelRatio = 1;
  globalThis.scrollX = 0; globalThis.scrollY = 0;
  globalThis.scrollTo = function () {}; globalThis.scrollBy = function () {};
  globalThis.alert = function (m) { __H.log("alert: " + m); };
  globalThis.confirm = function () { return false; };
  globalThis.prompt = function () { return null; };
  globalThis.getComputedStyle = function (el) {
    const style = el && el.style ? el.style : {};
    const base = {
      cssText: "", length: 0,
      getPropertyValue(name) { return style[name] || style[String(name).replace(/-([a-z])/g, (m, c) => c.toUpperCase())] || ""; },
      getPropertyPriority: () => "",
      item: () => ""
    };
    return new Proxy(base, {
      get(t, k) {
        if (typeof k === "symbol") return undefined;
        if (k in t) return t[k];
        return style[k] || "";
      }
    });
  };
  globalThis.matchMedia = function (q) {
    const query = String(q);
    let matches = false;
    const minW = query.match(/min-width:\s*(\d+)px/);
    const maxW = query.match(/max-width:\s*(\d+)px/);
    if (minW) matches = globalThis.innerWidth >= Number(minW[1]);
    else if (maxW) matches = globalThis.innerWidth <= Number(maxW[1]);
    else if (query.includes("prefers-color-scheme: dark")) matches = false;
    else if (query.includes("prefers-reduced-motion")) matches = false;
    else if (query.includes("pointer: fine")) matches = true;
    else if (query.includes("hover: hover")) matches = true;
    return { matches, media: query, onchange: null, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, dispatchEvent: () => true };
  };
  globalThis.screen = { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24, orientation: { type: "landscape-primary", angle: 0, addEventListener() {}, removeEventListener() {} } };
  globalThis.visualViewport = { width: 1280, height: 800, offsetLeft: 0, offsetTop: 0, pageLeft: 0, pageTop: 0, scale: 1, addEventListener() {}, removeEventListener() {} };
  globalThis.parent = globalThis;
  globalThis.top = globalThis;
  globalThis.frames = globalThis;
  globalThis.opener = null;
  globalThis.origin = locationObj.origin;
  globalThis.postMessage = function () {};
  globalThis.queueMicrotask = function (fn) { Promise.resolve().then(() => { try { fn(); } catch (e) { __H.log("microtask error: " + e); } }); };
  globalThis.structuredClone = function (v) {
    if (v === null || typeof v !== "object") return v;
    return JSON.parse(JSON.stringify(v));
  };
  globalThis.history = { length: 1, state: null, pushState() {}, replaceState() {}, back() {}, forward() {}, go() {} };
  globalThis.MutationObserver = class {
    constructor(cb) { this.cb = cb; this._records = []; this._targets = []; this._scheduled = false; }
    observe(target, opts) {
      this._targets.push({ target, opts: opts || {} });
      mutationObservers.add(this);
    }
    disconnect() { this._targets = []; this._records = []; mutationObservers.delete(this); }
    takeRecords() { const r = this._records; this._records = []; return r; }
    _maybeRecord(record) {
      for (const { target, opts } of this._targets) {
        const inScope = record.target === target || (opts.subtree && target && target.contains && record.target && target.contains(record.target));
        if (!inScope) continue;
        if (record.type === "childList" && !opts.childList) continue;
        if (record.type === "attributes" && !opts.attributes) continue;
        if (record.type === "characterData" && !opts.characterData) continue;
        if (record.type === "attributes" && opts.attributeFilter && !opts.attributeFilter.includes(record.attributeName)) continue;
        this._records.push({
          type: record.type, target: record.target,
          addedNodes: record.addedNodes || [], removedNodes: record.removedNodes || [],
          attributeName: record.attributeName || null,
          attributeNamespace: null,
          oldValue: opts.attributeOldValue ? (record.oldValue ?? null) : null,
          previousSibling: null, nextSibling: null
        });
        if (!this._scheduled) {
          this._scheduled = true;
          queueMicrotask(() => {
            this._scheduled = false;
            const records = this.takeRecords();
            if (records.length) { try { this.cb(records, this); } catch (e) { __H.log("MutationObserver error: " + e); } }
          });
        }
        break;
      }
    }
  };
  globalThis.IntersectionObserver = class {
    constructor(cb, opts) { this.cb = cb; this.root = (opts && opts.root) || null; this.rootMargin = (opts && opts.rootMargin) || "0px"; this.thresholds = [0]; }
    observe(target) {
      const rect = { x: 0, y: 0, top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 };
      queueMicrotask(() => {
        try {
          this.cb([{ target, isIntersecting: true, intersectionRatio: 1, boundingClientRect: rect, intersectionRect: rect, rootBounds: null, time: Date.now() }], this);
        } catch (e) { __H.log("IntersectionObserver error: " + e); }
      });
    }
    unobserve() {} disconnect() {} takeRecords() { return []; }
  };
  globalThis.ResizeObserver = class {
    constructor(cb) { this.cb = cb; }
    observe(target) {
      const rect = { x: 0, y: 0, top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 };
      queueMicrotask(() => {
        try { this.cb([{ target, contentRect: rect, borderBoxSize: [{ inlineSize: 0, blockSize: 0 }], contentBoxSize: [{ inlineSize: 0, blockSize: 0 }] }], this); }
        catch (e) { __H.log("ResizeObserver error: " + e); }
      });
    }
    unobserve() {} disconnect() {}
  };
  globalThis.performance = { now: () => Date.now() % 100000, timeOrigin: Date.now(), mark() {}, measure() {}, getEntriesByType: () => [] };
  globalThis.crypto = globalThis.crypto || { getRandomValues(a) { for (let i = 0; i < a.length; i++) a[i] = Math.floor(Math.random() * 256); return a; }, randomUUID() { return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, c => { const r = Math.random() * 16 | 0; return (c === "x" ? r : (r & 0x3 | 0x8)).toString(16); }); } };
  // URL / URLSearchParams (Boa alone does not supply them)
  class URLSearchParams {
    constructor(init) {
      this._pairs = [];
      if (typeof init === "string") {
        const q = init.startsWith("?") ? init.slice(1) : init;
        for (const part of q.split("&")) {
          if (!part) continue;
          const i = part.indexOf("=");
          const k = i >= 0 ? part.slice(0, i) : part;
          const v = i >= 0 ? part.slice(i + 1) : "";
          this._pairs.push([decodeURIComponent(k.replace(/\+/g, " ")), decodeURIComponent(v.replace(/\+/g, " "))]);
        }
      } else if (Array.isArray(init)) {
        for (const pair of init) this._pairs.push([String(pair[0]), String(pair[1])]);
      } else if (init && typeof init === "object") {
        for (const k of Object.keys(init)) this._pairs.push([k, String(init[k])]);
      }
    }
    get(k) { const p = this._pairs.find(x => x[0] === k); return p ? p[1] : null; }
    getAll(k) { return this._pairs.filter(x => x[0] === k).map(x => x[1]); }
    has(k) { return this._pairs.some(x => x[0] === k); }
    set(k, v) { this.delete(k); this._pairs.push([String(k), String(v)]); }
    append(k, v) { this._pairs.push([String(k), String(v)]); }
    delete(k) { this._pairs = this._pairs.filter(x => x[0] !== k); }
    toString() { return this._pairs.map(([k, v]) => encodeURIComponent(k) + "=" + encodeURIComponent(v)).join("&"); }
    entries() { return this._pairs[Symbol.iterator](); }
    keys() { return this._pairs.map(x => x[0])[Symbol.iterator](); }
    values() { return this._pairs.map(x => x[1])[Symbol.iterator](); }
    forEach(fn) { for (const [k, v] of this._pairs) fn(v, k, this); }
    [Symbol.iterator]() { return this.entries(); }
    get size() { return this._pairs.length; }
  }
  class URL {
    constructor(url, base) {
      let raw = String(url);
      if (base !== undefined) {
        const b = new URL(String(base));
        if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) { /* absolute */ }
        else if (raw.startsWith("//")) raw = b.protocol + raw;
        else if (raw.startsWith("/")) raw = b.origin + raw;
        else if (raw.startsWith("?")) raw = b.origin + b.pathname + raw;
        else if (raw.startsWith("#")) raw = b.href.split("#")[0] + raw;
        else {
          const dir = b.pathname.slice(0, b.pathname.lastIndexOf("/") + 1);
          raw = b.origin + dir + raw;
        }
      }
      const m = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/);
      if (m) {
        this.protocol = m[1].toLowerCase() + ":";
        let authority = m[2];
        const at = authority.lastIndexOf("@");
        this.username = ""; this.password = "";
        if (at >= 0) {
          const cred = authority.slice(0, at);
          const ci = cred.indexOf(":");
          this.username = ci >= 0 ? cred.slice(0, ci) : cred;
          this.password = ci >= 0 ? cred.slice(ci + 1) : "";
          authority = authority.slice(at + 1);
        }
        this.host = authority.toLowerCase();
        const hi = authority.lastIndexOf(":");
        this.hostname = (hi >= 0 ? authority.slice(0, hi) : authority).toLowerCase();
        this.port = hi >= 0 ? authority.slice(hi + 1) : "";
        this.pathname = m[3] || "/";
        this.search = m[4] || "";
        this.hash = m[5] || "";
      } else {
        const m2 = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):([^?#]*)(\?[^#]*)?(#.*)?$/);
        if (!m2) throw new TypeError("Invalid URL: " + raw);
        this.protocol = m2[1].toLowerCase() + ":";
        this.host = ""; this.hostname = ""; this.port = "";
        this.username = ""; this.password = "";
        this.pathname = m2[2] || "";
        this.search = m2[3] || "";
        this.hash = m2[4] || "";
      }
      this.searchParams = new URLSearchParams(this.search);
    }
    get origin() {
      if (this.protocol === "http:" || this.protocol === "https:" || this.protocol === "ws:" || this.protocol === "wss:") {
        return this.protocol + "//" + this.host;
      }
      return "null";
    }
    get href() {
      const auth = this.username ? this.username + (this.password ? ":" + this.password : "") + "@" : "";
      const sp = this.searchParams.toString();
      const search = sp ? "?" + sp : this.search;
      if (this.host) return this.protocol + "//" + auth + this.host + this.pathname + search + this.hash;
      return this.protocol + this.pathname + search + this.hash;
    }
    set href(v) { const u = new URL(String(v)); Object.assign(this, u); }
    toString() { return this.href; }
    toJSON() { return this.href; }
    static createObjectURL(blob) { return "blob:" + locationObj.origin + "/" + Math.random().toString(36).slice(2); }
    static revokeObjectURL() {}
    static canParse(url, base) { try { new URL(url, base); return true; } catch (e) { return false; } }
  }
  if (typeof globalThis.URL === "undefined") globalThis.URL = URL;
  if (typeof globalThis.URLSearchParams === "undefined") globalThis.URLSearchParams = URLSearchParams;
  class Blob {
    constructor(parts, opts) {
      this.type = (opts && opts.type) || "";
      this._parts = (parts || []).map(p => typeof p === "string" ? p : String(p));
      this.size = this._parts.join("").length;
    }
    text() { return Promise.resolve(this._parts.join("")); }
    arrayBuffer() { return Promise.resolve(new TextEncoder().encode(this._parts.join("")).buffer); }
    slice(start, end, type) { return new Blob([this._parts.join("").slice(start, end)], { type: type || this.type }); }
    stream() { throw new Error("Blob.stream not supported"); }
  }
  class File extends Blob {
    constructor(parts, name, opts) { super(parts, opts); this.name = String(name); this.lastModified = (opts && opts.lastModified) || Date.now(); }
  }
  class FormData {
    constructor() { this._pairs = []; }
    append(k, v, filename) { this._pairs.push([String(k), v, filename]); }
    set(k, v, filename) { this.delete(k); this.append(k, v, filename); }
    get(k) { const p = this._pairs.find(x => x[0] === k); return p ? p[1] : null; }
    getAll(k) { return this._pairs.filter(x => x[0] === k).map(x => x[1]); }
    has(k) { return this._pairs.some(x => x[0] === k); }
    delete(k) { this._pairs = this._pairs.filter(x => x[0] !== k); }
    entries() { return this._pairs.map(x => [x[0], x[1]])[Symbol.iterator](); }
    keys() { return this._pairs.map(x => x[0])[Symbol.iterator](); }
    values() { return this._pairs.map(x => x[1])[Symbol.iterator](); }
    forEach(fn) { for (const [k, v] of this._pairs) fn(v, k, this); }
    [Symbol.iterator]() { return this.entries(); }
  }
  class Headers {
    constructor(init) {
      this._map = new Map();
      if (init) {
        if (init instanceof Headers) { for (const [k, v] of init.entries()) this.append(k, v); }
        else if (Array.isArray(init)) { for (const [k, v] of init) this.append(k, v); }
        else for (const k of Object.keys(init)) this.append(k, init[k]);
      }
    }
    append(k, v) { k = String(k).toLowerCase(); this._map.set(k, this._map.has(k) ? this._map.get(k) + ", " + v : String(v)); }
    set(k, v) { this._map.set(String(k).toLowerCase(), String(v)); }
    get(k) { const v = this._map.get(String(k).toLowerCase()); return v === undefined ? null : v; }
    has(k) { return this._map.has(String(k).toLowerCase()); }
    delete(k) { this._map.delete(String(k).toLowerCase()); }
    entries() { return Array.from(this._map.entries())[Symbol.iterator](); }
    keys() { return Array.from(this._map.keys())[Symbol.iterator](); }
    values() { return Array.from(this._map.values())[Symbol.iterator](); }
    forEach(fn) { for (const [k, v] of this._map) fn(v, k, this); }
    [Symbol.iterator]() { return this.entries(); }
  }
  class AbortSignal extends Element {
    constructor() { super(-1); this.aborted = false; this.reason = undefined; this._listeners = []; }
    addEventListener(type, fn) { if (type === "abort") this._listeners.push(fn); }
    removeEventListener(type, fn) { this._listeners = this._listeners.filter(f => f !== fn); }
    throwIfAborted() { if (this.aborted) throw this.reason || new Error("AbortError"); }
    static abort(reason) { const s = new AbortSignal(); s.aborted = true; s.reason = reason; return s; }
    static timeout() { return new AbortSignal(); }
  }
  class AbortController {
    constructor() { this.signal = new AbortSignal(); }
    abort(reason) {
      this.signal.aborted = true;
      this.signal.reason = reason || new Error("AbortError");
      for (const fn of this.signal._listeners) { try { fn(new Event("abort")); } catch (e) {} }
    }
  }
  class TextEncoder {
    encode(str) {
      const s = String(str);
      const bytes = [];
      for (let i = 0; i < s.length; i++) {
        let c = s.codePointAt(i);
        if (c > 0xffff) i++;
        if (c < 0x80) bytes.push(c);
        else if (c < 0x800) bytes.push(0xc0 | (c >> 6), 0x80 | (c & 63));
        else if (c < 0x10000) bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
        else bytes.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      }
      return new Uint8Array(bytes);
    }
  }
  class TextDecoder {
    constructor(label) { this.encoding = label || "utf-8"; }
    decode(buf) {
      if (!buf) return "";
      const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
      let out = "";
      for (let i = 0; i < bytes.length;) {
        const b = bytes[i];
        if (b < 0x80) { out += String.fromCharCode(b); i++; }
        else if (b >= 0xc0 && b < 0xe0) { out += String.fromCharCode(((b & 31) << 6) | (bytes[i + 1] & 63)); i += 2; }
        else if (b >= 0xe0 && b < 0xf0) { out += String.fromCharCode(((b & 15) << 12) | ((bytes[i + 1] & 63) << 6) | (bytes[i + 2] & 63)); i += 3; }
        else { out += String.fromCodePoint(((b & 7) << 18) | ((bytes[i + 1] & 63) << 12) | ((bytes[i + 2] & 63) << 6) | (bytes[i + 3] & 63)); i += 4; }
      }
      return out;
    }
  }
  globalThis.Blob = Blob;
  globalThis.File = File;
  globalThis.FormData = FormData;
  globalThis.Headers = Headers;
  globalThis.AbortController = AbortController;
  globalThis.AbortSignal = AbortSignal;
  if (typeof globalThis.TextEncoder === "undefined") globalThis.TextEncoder = TextEncoder;
  if (typeof globalThis.TextDecoder === "undefined") globalThis.TextDecoder = TextDecoder;
  if (typeof globalThis.atob === "undefined") {
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    globalThis.btoa = function (str) {
      let out = "";
      const s = String(str);
      for (let i = 0; i < s.length; i += 3) {
        const a = s.charCodeAt(i), b = s.charCodeAt(i + 1), c = s.charCodeAt(i + 2);
        out += chars[a >> 2] + chars[((a & 3) << 4) | (b >> 4)] + (isNaN(b) ? "=" : chars[((b & 15) << 2) | (c >> 6)]) + (isNaN(c) ? "=" : chars[c & 63]);
      }
      return out;
    };
    globalThis.atob = function (str) {
      const s = String(str).replace(/=+$/, "");
      let out = "", bits = 0, val = 0;
      for (const ch of s) {
        const idx = chars.indexOf(ch);
        if (idx < 0) continue;
        val = (val << 6) | idx; bits += 6;
        if (bits >= 8) { bits -= 8; out += String.fromCharCode((val >> bits) & 255); }
      }
      return out;
    };
  }
  class DOMException extends Error {
    constructor(message, name) { super(message || ""); this.name = name || "Error"; }
  }
  globalThis.DOMException = DOMException;
  class Range {
    constructor() { this.startContainer = documentObj.body; this.endContainer = documentObj.body; this.startOffset = 0; this.endOffset = 0; this.collapsed = true; this.commonAncestorContainer = documentObj.body; }
    setStart(node, offset) { this.startContainer = node; this.startOffset = offset; }
    setEnd(node, offset) { this.endContainer = node; this.endOffset = offset; }
    selectNode(node) { this.startContainer = node; this.endContainer = node; this.commonAncestorContainer = node; }
    selectNodeContents(node) { this.selectNode(node); }
    collapse() { this.collapsed = true; }
    cloneRange() { return new Range(); }
    cloneContents() { return documentObj.createDocumentFragment(); }
    extractContents() { return documentObj.createDocumentFragment(); }
    deleteContents() {}
    insertNode(node) { if (this.startContainer && this.startContainer.appendChild) this.startContainer.appendChild(node); }
    surroundContents() {}
    toString() { return ""; }
    getBoundingClientRect() { return { x: 0, y: 0, top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; }
    getClientRects() { return []; }
    detach() {}
  }
  class TreeWalker {
    constructor(root, whatToShow, filter) {
      this.root = root; this.whatToShow = whatToShow || 0xffffffff; this.filter = filter || null;
      this.currentNode = root;
      this._nodes = [];
      const walk = (node) => {
        for (const c of node.childNodes || []) {
          this._nodes.push(c);
          walk(c);
        }
      };
      if (root) walk(root);
      this._i = -1;
    }
    _accept(node) {
      if (!this.filter) return true;
      const r = typeof this.filter === "function" ? this.filter(node) : this.filter.acceptNode(node);
      return r === 1 || r === true;
    }
    nextNode() {
      while (++this._i < this._nodes.length) {
        if (this._accept(this._nodes[this._i])) { this.currentNode = this._nodes[this._i]; return this.currentNode; }
      }
      return null;
    }
    previousNode() {
      while (--this._i >= 0) {
        if (this._accept(this._nodes[this._i])) { this.currentNode = this._nodes[this._i]; return this.currentNode; }
      }
      return null;
    }
    firstChild() { return this.nextNode(); }
    lastChild() { return null; }
    parentNode() { return null; }
    nextSibling() { return this.nextNode(); }
    previousSibling() { return this.previousNode(); }
  }
  globalThis.Range = Range;
  globalThis.TreeWalker = TreeWalker;
  globalThis.NodeIterator = TreeWalker;
  globalThis.NodeFilter = { FILTER_ACCEPT: 1, FILTER_REJECT: 2, FILTER_SKIP: 3, SHOW_ALL: 0xffffffff, SHOW_ELEMENT: 1, SHOW_TEXT: 4, SHOW_COMMENT: 128, SHOW_DOCUMENT_FRAGMENT: 1024 };
  class DOMParser {
    parseFromString(str, type) {
      const holder = documentObj.createElement("div");
      holder.innerHTML = String(str);
      return {
        documentElement: holder,
        body: holder,
        head: holder,
        title: "",
        querySelector: (sel) => holder.querySelector(sel),
        querySelectorAll: (sel) => holder.querySelectorAll(sel),
        getElementById: (id) => holder.querySelectorAll("[id]").find(e => e.id === id) || null,
        getElementsByTagName: (tag) => holder.getElementsByTagName(tag)
      };
    }
  }
  globalThis.DOMParser = DOMParser;
  globalThis.CSS = {
    escape(s) { return String(s).replace(/[^a-zA-Z0-9_-]/g, ch => "\\" + ch); },
    supports() { return false; },
    registerProperty() {},
    paintWorklet: { addModule: () => Promise.reject(new Error("paint worklet not supported")) }
  };
  globalThis.FontFace = class {
    constructor(family, source, descriptors) { this.family = family; this.source = source; this.status = "unloaded"; Object.assign(this, descriptors || {}); }
    load() { this.status = "loaded"; return Promise.resolve(this); }
  };
  // MediaSource: present for feature detection, honest refusal.
  class MediaSource extends Element {
    constructor() { super(-1); this.readyState = "closed"; this.sourceBuffers = []; this.activeSourceBuffers = []; this.duration = NaN; }
    static isTypeSupported() { return false; }
    addSourceBuffer() { throw new DOMException("MediaSource not supported yet", "NotSupportedError"); }
    removeSourceBuffer() {}
    endOfStream() {}
    setLiveSeekableRange() {}
    clearLiveSeekableRange() {}
  }
  globalThis.MediaSource = MediaSource;
  globalThis.SourceBuffer = class {};
  globalThis.ManagedMediaSource = undefined;
  globalThis.HTMLMediaElement = HTMLElement;
  globalThis.HTMLVideoElement = HTMLElement;
  globalThis.HTMLAudioElement = HTMLElement;
  globalThis.HTMLCanvasElement = HTMLElement;
  globalThis.HTMLImageElement = HTMLElement;
  globalThis.HTMLAnchorElement = HTMLElement;
  globalThis.HTMLButtonElement = HTMLElement;
  globalThis.HTMLInputElement = HTMLElement;
  globalThis.HTMLSelectElement = HTMLElement;
  globalThis.HTMLTextAreaElement = HTMLElement;
  globalThis.HTMLFormElement = HTMLElement;
  globalThis.SVGElement = HTMLElement;
  globalThis.Worker = class {
    constructor(url) { this.url = String(url); }
    postMessage() {}
    terminate() {}
    addEventListener() {}
    removeEventListener() {}
  };
  globalThis.MessageChannel = class {
    constructor() {
      const make = () => ({ onmessage: null, postMessage() {}, start() {}, close() {}, addEventListener() {}, removeEventListener() {} });
      this.port1 = make(); this.port2 = make();
    }
  };
  globalThis.BroadcastChannel = class {
    constructor(name) { this.name = name; this.onmessage = null; }
    postMessage() {} close() {}
    addEventListener() {} removeEventListener() {}
  };
  function bodyToString(body) {
    if (body === null || body === undefined) return { text: "", type: "" };
    if (typeof body === "string") return { text: body, type: "text/plain;charset=UTF-8" };
    if (body instanceof URLSearchParams) return { text: body.toString(), type: "application/x-www-form-urlencoded;charset=UTF-8" };
    if (body instanceof FormData) {
      const boundary = "----CrabbyFormBoundary" + Math.random().toString(36).slice(2);
      let text = "";
      for (const [k, v] of body.entries()) {
        text += "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + k + "\"\r\n\r\n" + String(v) + "\r\n";
      }
      text += "--" + boundary + "--\r\n";
      return { text, type: "multipart/form-data; boundary=" + boundary };
    }
    if (body instanceof Blob) return { text: body._parts.join(""), type: body.type };
    if (body instanceof ArrayBuffer) return { text: new TextDecoder().decode(body), type: "" };
    if (ArrayBuffer.isView && ArrayBuffer.isView(body)) return { text: new TextDecoder().decode(body), type: "" };
    return { text: String(body), type: "text/plain;charset=UTF-8" };
  }
  function headersToRaw(headers) {
    const h = headers instanceof Headers ? headers : new Headers(headers);
    return Array.from(h.entries()).map(([k, v]) => k + "\u0001" + v).join("\u0002");
  }
  class Response {
    constructor(body, opts) {
      opts = opts || {};
      this._body = body === null || body === undefined ? "" : String(body);
      this.status = opts.status === undefined ? 200 : opts.status;
      this.statusText = opts.statusText || "";
      this.ok = this.status >= 200 && this.status < 300;
      this.url = opts.url || "";
      this.redirected = false;
      this.type = "default";
      this.headers = new Headers(opts.headers);
      this.bodyUsed = false;
    }
    text() { this.bodyUsed = true; return Promise.resolve(this._body); }
    json() { this.bodyUsed = true; return Promise.resolve(JSON.parse(this._body)); }
    blob() { return Promise.resolve(new Blob([this._body], { type: this.headers.get("content-type") || "" })); }
    arrayBuffer() { return Promise.resolve(new TextEncoder().encode(this._body).buffer); }
    formData() { return Promise.reject(new Error("Response.formData not supported")); }
    clone() { return new Response(this._body, { status: this.status, statusText: this.statusText, headers: this.headers, url: this.url }); }
    static json(data, opts) {
      const r = new Response(JSON.stringify(data), opts);
      r.headers.set("content-type", "application/json");
      return r;
    }
    static error() { return new Response("", { status: 0 }); }
    static redirect(url, status) { return new Response("", { status: status || 302, headers: { location: String(url) } }); }
  }
  class Request {
    constructor(input, opts) {
      opts = opts || {};
      if (input instanceof Request) {
        this.url = input.url; this.method = opts.method || input.method;
        this.headers = new Headers(opts.headers || input.headers);
        this._body = opts.body !== undefined ? opts.body : input._body;
      } else {
        this.url = String(input && input.url ? input.url : input);
        this.method = (opts.method || "GET").toUpperCase();
        this.headers = new Headers(opts.headers);
        this._body = opts.body;
      }
      this.credentials = opts.credentials || "same-origin";
      this.mode = opts.mode || "cors";
      this.cache = opts.cache || "default";
      this.redirect = opts.redirect || "follow";
      this.signal = opts.signal || null;
      this.referrer = opts.referrer || "";
    }
    text() { return Promise.resolve(bodyToString(this._body).text); }
    json() { return this.text().then(t => JSON.parse(t)); }
    clone() { return new Request(this); }
  }
  globalThis.Response = Response;
  globalThis.Request = Request;
  globalThis.fetch = function (input, opts) {
    opts = opts || {};
    const req = input instanceof Request && !opts.method && !opts.body && !opts.headers ? input : new Request(input, opts);
    if (req.signal && req.signal.aborted) return Promise.reject(req.signal.reason || new Error("AbortError"));
    return Promise.resolve().then(() => {
      const { text, type } = bodyToString(req._body);
      const raw = __H.fetch2(req.method, req.url, text, headersToRaw(req.headers), type, req.credentials || "same-origin");
      const parts = raw.split("\u0003");
      const status = parseInt(parts[0], 10) || 0;
      if (status === 0) throw new TypeError("fetch failed: " + (parts[4] || "network error"));
      const headers = new Headers();
      if (parts[3]) {
        for (const pair of parts[3].split("\u0002")) {
          const i = pair.indexOf("\u0001");
          if (i > 0) headers.append(pair.slice(0, i), pair.slice(i + 1));
        }
      }
      if (parts[1] && !headers.has("content-type")) headers.set("content-type", parts[1]);
      return new Response(parts.slice(4).join("\u0003"), {
        status, headers, url: parts[2] || req.url
      });
    });
  };
  globalThis.XMLHttpRequest = class {
    constructor() {
      this.readyState = 0; this.status = 0; this.statusText = "";
      this.responseText = ""; this.response = ""; this.responseType = "";
      this.responseURL = ""; this.timeout = 0; this.withCredentials = false;
      this._headers = new Headers(); this._listeners = {};
      this.onreadystatechange = null; this.onload = null; this.onerror = null;
      this.onloadend = null; this.onprogress = null; this.onabort = null; this.ontimeout = null;
      this.upload = { addEventListener() {}, removeEventListener() {} };
    }
    open(method, url, asyncFlag) {
      this.method = String(method).toUpperCase();
      this.url = String(url);
      this.readyState = 1;
      this._fire("readystatechange");
    }
    setRequestHeader(k, v) { this._headers.set(k, v); }
    getResponseHeader(k) { return this._responseHeaders ? this._responseHeaders.get(k) : null; }
    getAllResponseHeaders() {
      if (!this._responseHeaders) return "";
      return Array.from(this._responseHeaders.entries()).map(([k, v]) => k + ": " + v).join("\r\n") + "\r\n";
    }
    overrideMimeType() {}
    addEventListener(type, fn) { (this._listeners[type] = this._listeners[type] || []).push(fn); }
    removeEventListener(type, fn) { this._listeners[type] = (this._listeners[type] || []).filter(f => f !== fn); }
    _fire(type) {
      const ev = new Event(type);
      ev.target = this;
      const handler = this["on" + type];
      if (typeof handler === "function") { try { handler.call(this, ev); } catch (e) { __H.log("XHR handler error: " + e); } }
      for (const fn of this._listeners[type] || []) { try { fn.call(this, ev); } catch (e) { __H.log("XHR listener error: " + e); } }
    }
    send(body) {
      const { text, type } = bodyToString(body);
      const raw = __H.fetch2(this.method || "GET", this.url, text, headersToRaw(this._headers), type, this.withCredentials ? "include" : "same-origin");
      const parts = raw.split("\u0003");
      this.status = parseInt(parts[0], 10) || 0;
      this.responseURL = parts[2] || this.url;
      this._responseHeaders = new Headers();
      if (parts[3]) {
        for (const pair of parts[3].split("\u0002")) {
          const i = pair.indexOf("\u0001");
          if (i > 0) this._responseHeaders.append(pair.slice(0, i), pair.slice(i + 1));
        }
      }
      this.responseText = parts.slice(4).join("\u0003");
      if (this.responseType === "json") {
        try { this.response = JSON.parse(this.responseText); } catch (e) { this.response = null; }
      } else if (this.responseType === "document") {
        this.response = new DOMParser().parseFromString(this.responseText, "text/html");
      } else {
        this.response = this.responseText;
      }
      this.readyState = 4;
      this._fire("readystatechange");
      if (this.status === 0) this._fire("error");
      else this._fire("load");
      this._fire("loadend");
    }
    abort() { this.readyState = 0; this._fire("abort"); }
  };
  __driver.fire_load = function () {
    fire("document", new Event("DOMContentLoaded"), documentObj);
    fire("window", new Event("DOMContentLoaded"), globalThis);
    fire("window", new Event("load"), globalThis);
    if (typeof globalThis.onload === "function") { try { globalThis.onload(new Event("load")); } catch (e) {} }
  };
})();
