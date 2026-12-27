// Unit tests for popup.html and popup.js. Run with: node extension/test/popup.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const popupHtml = readFileSync(new URL('../popup.html', import.meta.url), 'utf8');

test('popup.html declares English document language', () => {
  assert.match(popupHtml, /<html\s+lang="en">/);
  assert.doesNotMatch(popupHtml, /lang="zh-CN"/);
});

// Minimal DOM harness that mirrors browser focus loss when a focused element
// is detached via replaceChildren() or hidden via .hidden = true.
function createPopupEnv({
  subscription = null,
  activeProxy = null,
  fetchImpl = async () => ({ ok: true, status: 200, text: async () => '' }),
  onMessage = null,
} = {}) {
  const storage = { subscription, activeProxy };
  const doc = { activeElement: null, body: null };

  function matchesSelector(el, sel) {
    if (sel === '[hidden]') return el._hidden || el.attrs.has('hidden');
    if (sel.startsWith('#')) return el.id === sel.slice(1);
    if (sel.startsWith('.')) return el.classList.contains(sel.slice(1));
    const attrEq = /^\[([^=\]]+)="([^"]*)"\]$/.exec(sel);
    if (attrEq) return el.getAttribute(attrEq[1]) === attrEq[2];
    const attrOnly = /^\[([^\]]+)\]$/.exec(sel);
    if (attrOnly) return el.attrs.has(attrOnly[1]);
    return false;
  }

  class El {
    constructor(tag, { id = '', className = '', attrs = {}, hidden = false } = {}) {
      this.tagName = tag.toUpperCase();
      this.id = id;
      this.attrs = new Map(Object.entries(attrs));
      this._classes = new Set(className ? className.split(/\s+/).filter(Boolean) : []);
      this._hidden = Boolean(hidden);
      if (this._hidden) this.attrs.set('hidden', '');
      this.children = [];
      this.parentElement = null;
      this.textContent = '';
      this.value = '';
      this.dataset = {};
      this.listeners = new Map();
      this.classList = {
        add: (...cs) => cs.forEach((c) => this._classes.add(c)),
        remove: (...cs) => cs.forEach((c) => this._classes.delete(c)),
        contains: (c) => this._classes.has(c),
      };
    }

    get className() {
      return [...this._classes].join(' ');
    }

    set className(val) {
      this._classes = new Set(String(val).split(/\s+/).filter(Boolean));
    }

    get hidden() {
      return this._hidden;
    }

    set hidden(val) {
      this._hidden = Boolean(val);
      if (this._hidden) {
        this.attrs.set('hidden', '');
        if (this.contains(doc.activeElement)) doc.activeElement = doc.body;
      } else {
        this.attrs.delete('hidden');
      }
    }

    get firstElementChild() {
      return this.children[0] || null;
    }

    set innerHTML(html) {
      this.replaceChildren();
      if (html.includes('data-act="refresh"')) {
        const meta = new El('div', { className: 'sub-meta' });
        meta.appendChild(new El('span', { className: 'sub-host', attrs: { 'data-host': '' } }));
        meta.appendChild(new El('span', { className: 'sub-count', attrs: { 'data-count': '' } }));
        const actions = new El('div', { className: 'sub-actions' });
        actions.appendChild(new El('button', { className: 'btn btn-icon', attrs: { 'data-act': 'refresh' } }));
        actions.appendChild(new El('button', { className: 'btn btn-icon', attrs: { 'data-act': 'remove' } }));
        this.appendChild(meta);
        this.appendChild(actions);
      }
    }

    contains(node) {
      let cur = node;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentElement;
      }
      return false;
    }

    appendChild(child) {
      child.parentElement = this;
      this.children.push(child);
      return child;
    }

    replaceChildren(...next) {
      if (this.contains(doc.activeElement) && doc.activeElement !== this) {
        doc.activeElement = doc.body;
      }
      for (const c of this.children) c.parentElement = null;
      this.children = [];
      for (const c of next) this.appendChild(c);
    }

    cloneNode(deep = false) {
      const copy = new El(this.tagName, {
        id: this.id,
        className: this.className,
        attrs: Object.fromEntries(this.attrs),
        hidden: this._hidden,
      });
      copy.textContent = this.textContent;
      copy.value = this.value;
      copy.dataset = { ...this.dataset };
      if (deep) {
        for (const c of this.children) copy.appendChild(c.cloneNode(true));
      }
      return copy;
    }

    setAttribute(name, val) {
      this.attrs.set(name, String(val));
      if (name === 'hidden') this.hidden = true;
    }

    getAttribute(name) {
      return this.attrs.has(name) ? this.attrs.get(name) : null;
    }

    querySelectorAll(sel) {
      const out = [];
      const walk = (node) => {
        for (const c of node.children) {
          if (matchesSelector(c, sel)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    }

    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    }

    closest(sel) {
      let cur = this;
      while (cur) {
        if (matchesSelector(cur, sel)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }

    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }

    focus() {
      doc.activeElement = this;
    }

    async click() {
      this.focus();
      for (const fn of this.listeners.get('click') || []) {
        await fn({ preventDefault() {} });
      }
    }

    async submit() {
      for (const fn of this.listeners.get('submit') || []) {
        await fn({ preventDefault() {} });
      }
    }
  }

  const body = new El('body');
  doc.body = body;
  doc.activeElement = body;

  const statusPill = new El('span', { id: 'status-pill', className: 'pill pill-direct' });
  const activeName = new El('span', { id: 'active-name', className: 'active-name' });
  const btnDirect = new El('button', { id: 'btn-direct', className: 'btn btn-ghost', hidden: true });
  const subForm = new El('section', { className: 'sub-form' });
  const addForm = new El('form', { id: 'add-form' });
  const subUrl = new El('input', { id: 'sub-url', className: 'input' });
  const saveBtn = new El('button', { className: 'btn btn-primary' });
  const addError = new El('p', { id: 'add-error', className: 'error', hidden: true });
  addForm.appendChild(subUrl);
  addForm.appendChild(saveBtn);
  subForm.appendChild(addForm);
  subForm.appendChild(addError);
  const subs = new El('main', { id: 'subs', className: 'subs' });

  const tplLi = new El('li', { className: 'proxy', attrs: { 'data-proxy': '' } });
  const tplBtn = new El('button', { className: 'proxy-btn', attrs: { type: 'button' } });
  tplBtn.appendChild(new El('span', { className: 'proxy-name', attrs: { 'data-name': '' } }));
  tplBtn.appendChild(new El('span', { className: 'check', attrs: { 'data-check': '', 'aria-hidden': 'true' } }));
  tplLi.appendChild(tplBtn);
  const proxyTpl = new El('template', { id: 'proxy-template' });
  proxyTpl.content = { firstElementChild: tplLi };

  body.appendChild(statusPill);
  body.appendChild(activeName);
  body.appendChild(btnDirect);
  body.appendChild(subForm);
  body.appendChild(subs);
  body.appendChild(proxyTpl);

  doc.getElementById = (id) => body.querySelector(`#${id}`);
  doc.querySelector = (sel) => body.querySelector(sel);
  doc.querySelectorAll = (sel) => body.querySelectorAll(sel);
  doc.createElement = (tag) => new El(tag);

  const chromeMock = {
    storage: {
      local: {
        get: async (keys) => {
          const list = Array.isArray(keys) ? keys : [keys];
          const out = {};
          for (const k of list) {
            if (storage[k] !== undefined) out[k] = storage[k];
          }
          return out;
        },
        set: async (patch) => {
          Object.assign(storage, patch);
        },
      },
    },
    runtime: {
      sendMessage: async (msg) => {
        if (onMessage) return onMessage(msg, storage);
        if (msg.type === 'applyProxy') {
          storage.activeProxy = msg.proxy;
          return { ok: true };
        }
        if (msg.type === 'setDirect') {
          storage.activeProxy = null;
          return { ok: true };
        }
        return { ok: false, error: 'unknown message' };
      },
    },
  };

  return {
    doc,
    storage,
    chromeMock,
    fetchImpl,
    els: { btnDirect, subForm, addForm, subUrl, saveBtn, addError, subs },
  };
}

let importSeq = 0;

async function flush() {
  for (let i = 0; i < 6; i++) {
    await new Promise((r) => setImmediate(r));
  }
}

async function mountPopup(opts) {
  const env = createPopupEnv(opts);
  const prev = {
    document: globalThis.document,
    chrome: globalThis.chrome,
    fetch: globalThis.fetch,
  };
  globalThis.document = env.doc;
  globalThis.chrome = env.chromeMock;
  globalThis.fetch = env.fetchImpl;
  try {
    await import(`../popup.js?case=${++importSeq}`);
    await flush();
  } catch (e) {
    globalThis.document = prev.document;
    globalThis.chrome = prev.chrome;
    globalThis.fetch = prev.fetch;
    throw e;
  }
  return {
    ...env,
    cleanup() {
      globalThis.document = prev.document;
      globalThis.chrome = prev.chrome;
      globalThis.fetch = prev.fetch;
    },
  };
}

const SAMPLE_PROXIES = [
  { id: 'http://US-01@p.example:8080', name: 'share-US-01' },
  { id: 'http://DE-02"quote@p.example:8080', name: 'share-DE-02' },
];

test('renderProxy sets aria-pressed and dataset.proxyId and initial render does not steal focus', async () => {
  const popup = await mountPopup({
    subscription: { url: 'https://pio.example/subscription?password=pw', proxies: SAMPLE_PROXIES, error: '' },
    activeProxy: SAMPLE_PROXIES[1],
  });
  try {
    const btns = popup.doc.querySelectorAll('.proxy-btn');
    assert.equal(btns.length, 2);
    assert.equal(btns[0].getAttribute('aria-pressed'), 'false');
    assert.equal(btns[0].dataset.proxyId, SAMPLE_PROXIES[0].id);
    assert.equal(btns[1].getAttribute('aria-pressed'), 'true');
    assert.equal(btns[1].dataset.proxyId, SAMPLE_PROXIES[1].id);
    assert.equal(popup.doc.activeElement, popup.doc.body);
  } finally {
    popup.cleanup();
  }
});

test('selectProxy restores focus to the matching proxy button and updates aria-pressed', async () => {
  const popup = await mountPopup({
    subscription: { url: 'https://pio.example/subscription?password=pw', proxies: SAMPLE_PROXIES, error: '' },
    activeProxy: null,
  });
  try {
    const secondBtn = popup.doc.querySelectorAll('.proxy-btn')[1];
    await secondBtn.click();
    await flush();

    const btns = popup.doc.querySelectorAll('.proxy-btn');
    assert.equal(btns[0].getAttribute('aria-pressed'), 'false');
    assert.equal(btns[1].getAttribute('aria-pressed'), 'true');
    assert.equal(popup.doc.activeElement, btns[1]);
    assert.equal(popup.doc.activeElement.dataset.proxyId, SAMPLE_PROXIES[1].id);
  } finally {
    popup.cleanup();
  }
});

test('refreshSubscription restores focus to the refresh button', async () => {
  const popup = await mountPopup({
    subscription: { url: 'https://pio.example/subscription?password=pw', proxies: SAMPLE_PROXIES, error: '' },
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      text: async () => 'http://US-01:pw@p.example:8080#share-US-01\n',
    }),
  });
  try {
    const refreshBtn = popup.doc.querySelector('[data-act="refresh"]');
    await refreshBtn.click();
    await flush();

    const nextRefresh = popup.doc.querySelector('[data-act="refresh"]');
    assert.notEqual(nextRefresh, refreshBtn);
    assert.equal(popup.doc.activeElement, nextRefresh);
  } finally {
    popup.cleanup();
  }
});

test('disableProxy restores focus to the first proxy button', async () => {
  const popup = await mountPopup({
    subscription: { url: 'https://pio.example/subscription?password=pw', proxies: SAMPLE_PROXIES, error: '' },
    activeProxy: SAMPLE_PROXIES[0],
  });
  try {
    await popup.els.btnDirect.click();
    await flush();

    const firstBtn = popup.doc.querySelector('.proxy-btn');
    assert.equal(popup.els.btnDirect.hidden, true);
    assert.equal(firstBtn.getAttribute('aria-pressed'), 'false');
    assert.equal(popup.doc.activeElement, firstBtn);
  } finally {
    popup.cleanup();
  }
});

test('disableProxy falls back to refresh button when subscription has no proxies', async () => {
  const popup = await mountPopup({
    subscription: { url: 'https://pio.example/subscription?password=pw', proxies: [], error: 'No proxies in this subscription.' },
    activeProxy: SAMPLE_PROXIES[0],
  });
  try {
    await popup.els.btnDirect.click();
    await flush();

    assert.equal(popup.doc.activeElement, popup.doc.querySelector('[data-act="refresh"]'));
  } finally {
    popup.cleanup();
  }
});

test('disableProxy falls back to #sub-url when no subscription is configured', async () => {
  const popup = await mountPopup({
    subscription: null,
    activeProxy: SAMPLE_PROXIES[0],
  });
  try {
    await popup.els.btnDirect.click();
    await flush();

    assert.equal(popup.doc.activeElement, popup.els.subUrl);
  } finally {
    popup.cleanup();
  }
});

test('removeSubscription restores focus to #sub-url', async () => {
  const popup = await mountPopup({
    subscription: { url: 'https://pio.example/subscription?password=pw', proxies: SAMPLE_PROXIES, error: '' },
  });
  try {
    const removeBtn = popup.doc.querySelector('[data-act="remove"]');
    await removeBtn.click();
    await flush();

    assert.equal(popup.els.subForm.hidden, false);
    assert.equal(popup.doc.activeElement, popup.els.subUrl);
  } finally {
    popup.cleanup();
  }
});

test('addSubscription restores focus to first proxy button when proxies load', async () => {
  const popup = await mountPopup({
    subscription: null,
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      text: async () =>
        'http://US-01:pw@p.example:8080#share-US-01\nhttp://DE-02:pw@p.example:8080#share-DE-02\n',
    }),
  });
  try {
    popup.els.subUrl.value = 'https://pio.example/subscription?password=pw';
    popup.els.saveBtn.focus();
    await popup.els.addForm.submit();
    await flush();

    const firstBtn = popup.doc.querySelector('.proxy-btn');
    assert.equal(popup.els.subForm.hidden, true);
    assert.equal(popup.doc.activeElement, firstBtn);
  } finally {
    popup.cleanup();
  }
});

test('addSubscription falls back to refresh button when subscription returns empty or error', async () => {
  const popup = await mountPopup({
    subscription: null,
    fetchImpl: async () => ({ ok: false, status: 404, text: async () => '' }),
  });
  try {
    popup.els.subUrl.value = 'https://pio.example/subscription?password=pw';
    popup.els.saveBtn.focus();
    await popup.els.addForm.submit();
    await flush();

    assert.equal(popup.doc.activeElement, popup.doc.querySelector('[data-act="refresh"]'));
  } finally {
    popup.cleanup();
  }
});

test('addSubscription keeps focus on #sub-url when URL is invalid', async () => {
  const popup = await mountPopup({ subscription: null });
  try {
    popup.els.subUrl.value = 'not-a-valid-url';
    popup.els.saveBtn.focus();
    await popup.els.addForm.submit();
    await flush();

    assert.equal(popup.els.addError.hidden, false);
    assert.equal(popup.doc.activeElement, popup.els.subUrl);
  } finally {
    popup.cleanup();
  }
});

