// Automated DOM tests for internal/web/static/app.js.
// Run with: node --test internal/web/app_test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const appSource = readFileSync(new URL('./static/app.js', import.meta.url), 'utf8');

class FakeTextNode {
  constructor(text) {
    this.nodeType = 3;
    this.textContent = String(text);
    this.parentNode = null;
  }
  cloneNode() {
    return new FakeTextNode(this.textContent);
  }
}

class FakeClassList {
  constructor(el) {
    this._el = el;
  }
  _tokens() {
    return new Set((this._el.className || '').split(/\s+/).filter(Boolean));
  }
  _save(set) {
    this._el.className = Array.from(set).join(' ');
  }
  add(...names) {
    const s = this._tokens();
    for (const n of names) s.add(n);
    this._save(s);
  }
  remove(...names) {
    const s = this._tokens();
    for (const n of names) s.delete(n);
    this._save(s);
  }
  toggle(name, force) {
    const s = this._tokens();
    const on = force === undefined ? !s.has(name) : !!force;
    if (on) s.add(name);
    else s.delete(name);
    this._save(s);
    return on;
  }
  contains(name) {
    return this._tokens().has(name);
  }
}

class FakeElement {
  constructor(tagName, ownerDocument) {
    this.nodeType = 1;
    this.tagName = tagName.toUpperCase();
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.children = [];
    this.childNodes = [];
    this.attributes = new Map();
    this.dataset = {};
    this.listeners = new Map();
    this.style = {};
    this.className = '';
    this.classList = new FakeClassList(this);
    this.disabled = false;
    this.checked = false;
    this._value = '';
    this._selectedIndex = 0;
    this._innerHTML = '';
    this.focused = false;
  }

  get id() {
    return this.attributes.get('id') || '';
  }
  set id(v) {
    this.attributes.set('id', String(v));
  }

  get type() {
    return this.attributes.get('type') || '';
  }
  set type(v) {
    this.attributes.set('type', String(v));
  }

  get value() {
    if (this.tagName === 'SELECT') {
      const opts = this.children.filter((c) => c.tagName === 'OPTION');
      if (this._selectedIndex >= 0 && this._selectedIndex < opts.length) {
        return opts[this._selectedIndex].value;
      }
      return '';
    }
    return this._value;
  }
  set value(v) {
    const str = String(v);
    if (this.tagName === 'SELECT') {
      const opts = this.children.filter((c) => c.tagName === 'OPTION');
      const idx = opts.findIndex((o) => o.value === str);
      this._selectedIndex = idx;
      this._value = idx >= 0 ? str : '';
      return;
    }
    this._value = str;
  }

  get selectedIndex() {
    return this._selectedIndex;
  }
  set selectedIndex(idx) {
    this._selectedIndex = idx;
    if (this.tagName === 'SELECT') {
      const opts = this.children.filter((c) => c.tagName === 'OPTION');
      this._value = (idx >= 0 && idx < opts.length) ? opts[idx].value : '';
    }
  }

  get textContent() {
    return this.childNodes.map((c) => c.textContent).join('');
  }
  set textContent(v) {
    this.children = [];
    this.childNodes = [new FakeTextNode(v)];
    this.childNodes[0].parentNode = this;
  }

  get innerHTML() {
    return this._innerHTML;
  }
  set innerHTML(v) {
    this._innerHTML = String(v);
    this.children = [];
    this.childNodes = [];
    if (this._innerHTML.includes('<svg')) {
      const svg = new FakeElement('svg', this.ownerDocument);
      this.appendChild(svg);
    }
  }

  get firstElementChild() {
    return this.children[0] || null;
  }

  get isConnected() {
    let cur = this;
    while (cur.parentNode) cur = cur.parentNode;
    return cur === this.ownerDocument.body || cur === this.ownerDocument.documentElement;
  }

  setAttribute(k, v) {
    const str = String(v);
    this.attributes.set(k, str);
    if (k === 'class') this.className = str;
    if (k === 'value') this._value = str;
    if (k === 'disabled') this.disabled = true;
    if (k === 'checked') this.checked = true;
    if (k.startsWith('data-')) {
      const prop = k.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      this.dataset[prop] = str;
    }
  }
  getAttribute(k) {
    return this.attributes.has(k) ? this.attributes.get(k) : null;
  }
  removeAttribute(k) {
    this.attributes.delete(k);
    if (k === 'disabled') this.disabled = false;
  }

  appendChild(child) {
    child.parentNode = this;
    this.childNodes.push(child);
    if (child.nodeType === 1) this.children.push(child);
    if (this.tagName === 'SELECT' && child.tagName === 'OPTION' && child.selected) {
      this._selectedIndex = this.children.filter((c) => c.tagName === 'OPTION').length - 1;
    }
    return child;
  }
  append(...nodes) {
    for (const n of nodes) this.appendChild(typeof n === 'string' ? new FakeTextNode(n) : n);
  }
  remove() {
    if (!this.parentNode) return;
    const p = this.parentNode;
    p.childNodes = p.childNodes.filter((n) => n !== this);
    p.children = p.children.filter((n) => n !== this);
    this.parentNode = null;
  }
  replaceWith(next) {
    const p = this.parentNode;
    if (!p) return;
    const ci = p.childNodes.indexOf(this);
    if (ci >= 0) p.childNodes[ci] = next;
    const ei = p.children.indexOf(this);
    if (ei >= 0) p.children[ei] = next;
    next.parentNode = p;
    this.parentNode = null;
  }

  cloneNode(deep = false) {
    const copy = new FakeElement(this.tagName, this.ownerDocument);
    copy.className = this.className;
    copy.attributes = new Map(this.attributes);
    copy.dataset = { ...this.dataset };
    copy.disabled = this.disabled;
    copy.checked = this.checked;
    copy._value = this._value;
    copy._selectedIndex = this._selectedIndex;
    if (deep) {
      for (const ch of this.childNodes) copy.appendChild(ch.cloneNode(true));
    }
    return copy;
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const list = this.listeners.get(type);
    if (!list) return;
    this.listeners.set(type, list.filter((f) => f !== fn));
  }
  dispatchEvent(ev) {
    const event = { target: this, currentTarget: this, preventDefault() {}, stopPropagation() {}, ...ev };
    for (const fn of (this.listeners.get(event.type) || []).slice()) fn(event);
  }
  click() {
    this.dispatchEvent({ type: 'click' });
  }
  focus() {
    this.ownerDocument.activeElement = this;
    this.focused = true;
    this.dispatchEvent({ type: 'focus' });
  }
  setSelectionRange() {}

  contains(node) {
    if (!node) return false;
    if (node === this) return true;
    return this.children.some((c) => c.contains(node));
  }

  matches(selector) {
    return selector.split(',').some((part) => {
      const s = part.trim();
      if (s === 'input' || s === 'select' || s === 'section' || s === 'tbody' || s === 'tr' || s === 'button' || s === 'svg') {
        return this.tagName === s.toUpperCase();
      }
      if (s.startsWith('.')) {
        const m = s.match(/^\.([a-zA-Z0-9_-]+)(?:\[([a-zA-Z0-9_-]+)\])?$/);
        if (m) {
          if (!this.classList.contains(m[1])) return false;
          if (m[2]) return this.attributes.has(m[2]);
          return true;
        }
      }
      const attrMatch = s.match(/^([a-z]+)\[([a-z-]+)="([^"]+)"\]$/);
      if (attrMatch) {
        return this.tagName === attrMatch[1].toUpperCase() && this.getAttribute(attrMatch[2]) === attrMatch[3];
      }
      return false;
    });
  }

  querySelectorAll(selector) {
    const out = [];
    const walk = (node) => {
      for (const ch of node.children) {
        if (ch.matches(selector)) out.push(ch);
        walk(ch);
      }
    };
    walk(this);
    return out;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

function createHarness(initialData) {
  const data = structuredClone(initialData);
  const calls = [];
  const intervals = [];
  const docListeners = new Map();
  let hidden = false;

  const doc = {
    documentElement: null,
    body: null,
    activeElement: null,
    get hidden() {
      return hidden;
    },
    createElement(tag) {
      return new FakeElement(tag, doc);
    },
    createTextNode(t) {
      return new FakeTextNode(t);
    },
    getElementById(id) {
      return byId.get(id) || null;
    },
    querySelector(sel) {
      return doc.body.querySelector(sel);
    },
    querySelectorAll(sel) {
      return doc.body.querySelectorAll(sel);
    },
    contains(node) {
      return doc.body.contains(node);
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = docListeners.get(type);
      if (!list) return;
      docListeners.set(type, list.filter((f) => f !== fn));
    },
    dispatchEvent(ev) {
      for (const fn of (docListeners.get(ev.type) || []).slice()) fn(ev);
    },
  };

  doc.documentElement = new FakeElement('html', doc);
  doc.body = new FakeElement('body', doc);
  doc.documentElement.appendChild(doc.body);

  const byId = new Map();
  for (const id of ['app', 'modal-root', 'theme-btn', 'refresh-btn', 'logout-btn']) {
    const node = new FakeElement(id === 'app' ? 'main' : id.endsWith('btn') ? 'button' : 'div', doc);
    node.id = id;
    if (id === 'theme-btn') node.appendChild(new FakeElement('svg', doc));
    doc.body.appendChild(node);
    byId.set(id, node);
  }

  const fetchMock = async (path) => {
    calls.push(path);
    const jsonResp = (obj, status = 200) => ({
      ok: status >= 200 && status < 300,
      status,
      text: async () => JSON.stringify(obj),
    });
    if (path === '/api/v1/keys') return jsonResp(data.keys);
    if (path === '/api/v1/upstreams') return jsonResp(data.upstreams);
    if (path === '/api/v1/manual-proxies') return jsonResp(data.upstreams.filter((u) => u.source === 'manual'));
    if (path === '/api/v1/users') return jsonResp(data.users);
    if (path === '/api/v1/settings') return jsonResp(data.settings);
    if (path === '/api/v1/proxy/status') return jsonResp(data.proxy);
    if (path === '/api/v1/settings/universal-password') return jsonResp(data.uniPw);
    if (path.startsWith('/api/v1/users/') && path.endsWith('/password')) {
      return jsonResp({ password: 'secret-user-pw' });
    }
    if (path === '/api/v1/subscription-url') {
      return jsonResp({ enabled: false, url: '' });
    }
    return jsonResp({ error: 'not found' }, 404);
  };

  const sandbox = {
    document: doc,
    window: { addEventListener() {}, removeEventListener() {} },
    location: { href: '/app' },
    navigator: {},
    localStorage: { setItem() {}, getItem() { return null; } },
    fetch: fetchMock,
    console,
    Date,
    Map,
    Set,
    URL,
    JSON,
    Math,
    Object,
    Array,
    String,
    Number,
    Boolean,
    Promise,
    Error,
    parseInt,
    encodeURIComponent,
    decodeURIComponent,
    setInterval(fn, ms) {
      intervals.push({ fn, ms });
      return intervals.length;
    },
    setTimeout(fn, ms) {
      return { fn, ms };
    },
    clearTimeout() {},
  };

  vm.runInNewContext(appSource, sandbox);

  const flush = () => new Promise((r) => setImmediate(r));

  return {
    doc,
    sandbox,
    data,
    calls,
    intervals,
    flush,
    setHidden(v) {
      hidden = v;
      doc.dispatchEvent({ type: 'visibilitychange' });
    },
    getSections() {
      return doc.getElementById('app').querySelectorAll('section');
    },
  };
}

function sampleData() {
  return {
    keys: [
      { id: 1, label: 'Key-A', last_synced_at: new Date(Date.now() - 35_000).toISOString(), last_sync_error: '' },
      { id: 2, label: 'Key-B', last_synced_at: '', last_sync_error: '' },
    ],
    upstreams: [
      { id: 'default', source: 'default', source_api_key_id: null, display_name: 'default', host: '127.0.0.1', port: 0 },
      { id: 'm1', source: 'manual', source_api_key_id: null, display_name: 'Alpha', manual_name: 'Alpha', host: '10.0.0.1', port: 1080, protocol: 'socks5' },
      { id: 'm2', source: 'manual', source_api_key_id: null, display_name: 'Beta', manual_name: 'Beta', host: '10.0.0.2', port: 1081, protocol: 'http' },
      { id: 'w1', source: 'webshare', source_api_key_id: 1, display_name: 'US-01', country_code: 'US', host: '1.2.3.4', port: 8000, last_latency_ms: 120 },
    ],
    users: [
      { username: 'alice', upstream_proxy_id: 'm1', broken: false, rules: [] },
      { username: 'bob', upstream_proxy_id: 'missing-id', broken: true, rules: [] },
    ],
    settings: {
      sync_interval_minutes: 60,
      proxy_port: 8080,
      proxy_bind: '127.0.0.1',
      proxy_enabled: true,
      universal_proxy_password_set: true,
      subscription_enabled: false,
      subscription_host: 'proxy.example.com',
    },
    proxy: { running: true, proxy_addr: '127.0.0.1:8080' },
    uniPw: { password: 'uni-secret', set: true },
  };
}

test('derives manual proxies from /api/v1/upstreams and makes 6 API calls per refresh', async () => {
  const h = createHarness(sampleData());
  await h.flush();

  assert.equal(h.calls.length, 6);
  assert.equal(h.calls.includes('/api/v1/manual-proxies'), false);

  const sections = h.getSections();
  assert.equal(sections.length, 5);

  const manualRows = sections[3].querySelectorAll('tr');
  // 1 thead row + 2 manual proxy rows
  assert.equal(manualRows.length, 3);
  assert.ok(sections[3].textContent.includes('Alpha'));
  assert.ok(sections[3].textContent.includes('Beta'));

  // Missing upstream ID on bob falls back to index 0 (unmapped)
  const selects = sections[4].querySelectorAll('select');
  assert.equal(selects.length, 2);
  assert.equal(selects[0].value, 'm1');
  assert.equal(selects[1].selectedIndex, 0);
  assert.equal(selects[1].value, '');
});

test('gates polling while document.hidden is true and resumes on visibilitychange', async () => {
  const h = createHarness(sampleData());
  await h.flush();
  h.calls.length = 0;

  assert.equal(h.intervals.length, 1);
  assert.equal(h.intervals[0].ms, 30000);

  // Hidden tab: interval ticks do not poll
  h.setHidden(true);
  h.intervals[0].fn();
  h.intervals[0].fn();
  await h.flush();
  assert.equal(h.calls.length, 0);

  // Returning to visible triggers a single background refresh (6 endpoints)
  h.setHidden(false);
  await h.flush();
  assert.equal(h.calls.length, 6);

  // Spurious visibilitychange while already visible and fresh does not re-fetch
  h.calls.length = 0;
  h.doc.dispatchEvent({ type: 'visibilitychange' });
  await h.flush();
  assert.equal(h.calls.length, 0);
});

test('unchanged background poll skips DOM section rebuild and updates relative timestamps in place', async () => {
  const h = createHarness(sampleData());
  await h.flush();

  const before = h.getSections();
  const tsNode = h.doc.querySelector('.timestamp[data-ts]');
  assert.ok(tsNode);
  tsNode.dataset.ts = new Date(Date.now() - 185_000).toISOString();
  tsNode.textContent = 'old-text';

  h.intervals[0].fn();
  await h.flush();

  const after = h.getSections();
  for (let i = 0; i < 5; i++) {
    assert.strictEqual(before[i], after[i], `section ${i} should not be replaced on unchanged poll`);
  }
  assert.equal(tsNode.textContent, '3m ago');
});

test('local UI toggles and midEdit() scope DOM updates and protect active edits', async () => {
  const h = createHarness(sampleData());
  await h.flush();

  // 1. peekPassword only rebuilds Users section
  const beforePeek = h.getSections();
  const revealBtn = beforePeek[4].querySelector('button[aria-label="Reveal password"]');
  assert.ok(revealBtn);
  revealBtn.click();
  await h.flush();

  const afterPeek = h.getSections();
  for (let i = 0; i < 4; i++) {
    assert.strictEqual(beforePeek[i], afterPeek[i], `section ${i} should stay untouched on peekPassword`);
  }
  assert.notStrictEqual(beforePeek[4], afterPeek[4], 'users section should rebuild on peekPassword');
  assert.ok(afterPeek[4].textContent.includes('secret-user-pw'));

  // 2. Universal password Show/Hide and edit mode only rebuild System section and restore focus
  const beforeUni = h.getSections();
  const showBtn = beforeUni[0].querySelectorAll('button').find((b) => b.textContent === 'Show');
  assert.ok(showBtn);
  showBtn.dispatchEvent({ type: 'mousedown' });

  const afterReveal = h.getSections();
  assert.notStrictEqual(beforeUni[0], afterReveal[0], 'system section should rebuild on Show');
  for (let i = 1; i < 5; i++) {
    assert.strictEqual(beforeUni[i], afterReveal[i], `section ${i} should stay untouched on Show`);
  }

  // Focus universal password input -> enters edit mode, rebuilds system, restores focus
  const uniInput = afterReveal[0].querySelectorAll('input').find((inp) => inp.getAttribute('readonly') === '');
  assert.ok(uniInput);
  uniInput.focus();
  const afterEdit = h.getSections();
  assert.notStrictEqual(afterReveal[0], afterEdit[0]);
  assert.equal(h.doc.activeElement.tagName, 'INPUT');
  assert.equal(h.doc.activeElement.focused, true);

  // 3. midEdit() blocks both interval polling and visibilitychange resume while editing
  h.calls.length = 0;
  h.intervals[0].fn();
  h.setHidden(true);
  h.setHidden(false);
  await h.flush();
  assert.equal(h.calls.length, 0);
});
