'use strict';

// --- State ---

const state = {
  keys: [],
  upstreams: [],
  manualProxies: [],
  users: [],
  settings: null,
  proxy: { running: false, proxy_addr: '' },
  revealedPasswords: {}, // username -> {plaintext, timerId}
  listenerError: '',

  // Universal-password inline-edit control (rendered from state so a re-render
  // reconstructs it faithfully without clobbering an in-progress edit).
  universalPassword: '',       // current value (fetched)
  universalPasswordSet: false, // whether one is set
  _uniPwEditing: false,        // edit mode active
  _uniPwReveal: false,         // view-mode: show plaintext instead of dots
  _uniPwDraft: '',             // working copy while editing
  _uniPwInput: null,           // live input node (for focus/caret restore)

  // System-settings baseline for dirty tracking. JSON of the 3 editable fields
  // captured on each refresh; Start is gated until edits are Applied.
  _settingsBaseline: '',
  // All of `settings` as last loaded, to spot unsaved edits in either card.
  _settingsLoaded: '',

  // Inline errors keyed by where they show: 'manual:<id>', 'key:<id>',
  // 'user:<username>', 'webshare', 'subscription'. Kept in state so the render
  // after every action (and the background refresh) keeps them; the next
  // attempt in the same place or the dismiss button clears them.
  errors: {},
};

// --- API helpers ---

async function api(method, path, body) {
  const opts = { method, headers: {}, credentials: 'same-origin' };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  if (r.status === 401) {
    location.href = '/login';
    throw new Error('unauthorized');
  }
  const text = await r.text();
  let data;
  try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }
  if (!r.ok) {
    const err = new Error((data && data.error) || ('HTTP ' + r.status));
    err.status = r.status;
    err.data = data;
    throw err;
  }
  return data;
}

const apiGET = (p) => api('GET', p);
const apiPOST = (p, b) => api('POST', p, b ?? {});
const apiPATCH = (p, b) => api('PATCH', p, b);
const apiPUT = (p, b) => api('PUT', p, b);
const apiDELETE = (p) => api('DELETE', p);

// --- Refresh ---

const POLL_INTERVAL_MS = 30000;

let refreshSeq = 0;
let lastPayloadSnapshot = null;
let lastRefreshAt = 0;

async function refreshAll({ background = false } = {}) {
  const seq = ++refreshSeq;
  try {
    const [keys, upstreams, users, settings, proxy, uniPw] = await Promise.all([
      apiGET('/api/v1/keys').catch(() => []),
      apiGET('/api/v1/upstreams').catch(() => []),
      apiGET('/api/v1/users').catch(() => []),
      apiGET('/api/v1/settings').catch(() => null),
      apiGET('/api/v1/proxy/status').catch(() => ({ running: false })),
      apiGET('/api/v1/settings/universal-password').catch(() => ({ password: '', set: false })),
    ]);
    // An edit begun, a newer refresh sent, or the tab hiding while these
    // requests were out wins over a background refresh.
    if (background && (seq !== refreshSeq || midEdit() || document.hidden)) return;
    lastRefreshAt = Date.now();

    const nextKeys = keys || [];
    const nextUpstreams = upstreams || [];
    const nextUsers = users || [];
    const nextProxy = proxy || { running: false };
    const nextUniPw = (uniPw && uniPw.password) || '';
    const nextUniPwSet = !!(uniPw && uniPw.set);

    const payloadSnapshot = JSON.stringify([
      nextKeys,
      nextUpstreams,
      nextUsers,
      settings || null,
      nextProxy,
      nextUniPw,
      nextUniPwSet,
    ]);

    if (background && payloadSnapshot === lastPayloadSnapshot) {
      updateRelativeTimestamps();
      return;
    }

    const hadUnsavedSettings = !background
      && state.settings
      && JSON.stringify(state.settings) !== state._settingsLoaded;

    lastPayloadSnapshot = payloadSnapshot;
    state.keys = nextKeys;
    state.upstreams = nextUpstreams;
    state.manualProxies = nextUpstreams.filter((u) => u.source === 'manual');
    state.users = nextUsers;
    if (settings) {
      state.settings = settings;
      state._settingsBaseline = settingsFingerprint(settings);
      state._settingsLoaded = JSON.stringify(settings);
    }
    state.proxy = nextProxy;
    state.universalPassword = nextUniPw;
    state.universalPasswordSet = nextUniPwSet;

    if (hadUnsavedSettings) {
      sectionSnapshots.system = null;
      sectionSnapshots.subscription = null;
    }
    render();
  } catch (e) {
    // If the very first call returned 401 we already redirected.
    console.error('refresh failed', e);
  }
}

// settingsFingerprint serializes only the three editable System fields, so we
// can detect when the form is dirty relative to what the daemon persisted.
function settingsFingerprint(s) {
  return JSON.stringify({
    proxy_bind: s.proxy_bind,
    proxy_port: s.proxy_port,
    sync_interval_minutes: s.sync_interval_minutes,
  });
}

// --- Render ---

const $app = document.getElementById('app');

let sectionNodes = null;
const sectionSnapshots = {
  system: null,
  subscription: null,
  webshare: null,
  manualProxies: null,
  users: null,
};

function getSectionErrors(prefix) {
  const out = [];
  for (const [k, v] of Object.entries(state.errors)) {
    if (k === prefix || k.startsWith(prefix + ':')) out.push([k, v]);
  }
  if (out.length > 1) out.sort((a, b) => a[0].localeCompare(b[0]));
  return out;
}

function upstreamOptionsFingerprint(upstreams) {
  return JSON.stringify(upstreams.map((u) => [u.id, u.display_name, u.source]));
}

function updateRelativeTimestamps() {
  const nodes = $app.querySelectorAll('.timestamp[data-ts]');
  for (const node of nodes) {
    const next = formatRelative(node.dataset.ts);
    if (node.textContent !== next) node.textContent = next;
  }
}

function render() {
  const optionsKey = upstreamOptionsFingerprint(state.upstreams);
  const nextSnapshots = {
    system: JSON.stringify([
      state.settings ? [
        state.settings.proxy_bind,
        state.settings.proxy_port,
        state.settings.sync_interval_minutes,
      ] : null,
      state._settingsBaseline,
      state.proxy,
      state.universalPassword,
      state.universalPasswordSet,
      state._uniPwEditing,
      state._uniPwReveal,
      state.listenerError,
    ]),
    subscription: JSON.stringify([
      state.settings ? [
        state.settings.universal_proxy_password_set,
        state.settings.subscription_enabled,
        state.settings.subscription_host,
      ] : null,
      state.errors.subscription || '',
    ]),
    webshare: JSON.stringify([
      state.keys,
      state.upstreams.filter((u) => u.source_api_key_id != null),
      state.errors.webshare || '',
      getSectionErrors('key'),
    ]),
    manualProxies: JSON.stringify([
      state.manualProxies,
      getSectionErrors('manual'),
    ]),
    users: JSON.stringify([
      state.users,
      optionsKey,
      Object.entries(state.revealedPasswords)
        .map(([u, info]) => [u, info.value])
        .sort((a, b) => a[0].localeCompare(b[0])),
      getSectionErrors('user'),
    ]),
  };

  if (!sectionNodes) {
    sectionNodes = {
      system: systemSection(),
      subscription: subscriptionSection(),
      webshare: webshareSection(),
      manualProxies: manualProxiesSection(),
      users: usersSection(optionsKey),
    };
    $app.innerHTML = '';
    $app.appendChild(el('div', { class: 'config-row' }, sectionNodes.system, sectionNodes.subscription));
    $app.appendChild(sectionNodes.webshare);
    $app.appendChild(sectionNodes.manualProxies);
    $app.appendChild(sectionNodes.users);
    Object.assign(sectionSnapshots, nextSnapshots);
  } else {
    const builders = {
      system: () => systemSection(),
      subscription: () => subscriptionSection(),
      webshare: () => webshareSection(),
      manualProxies: () => manualProxiesSection(),
      users: () => usersSection(optionsKey),
    };
    let webshareRebuilt = false;
    let systemRebuilt = false;
    for (const key of Object.keys(builders)) {
      if (nextSnapshots[key] !== sectionSnapshots[key]) {
        const nextNode = builders[key]();
        sectionNodes[key].replaceWith(nextNode);
        sectionNodes[key] = nextNode;
        sectionSnapshots[key] = nextSnapshots[key];
        if (key === 'webshare') webshareRebuilt = true;
        if (key === 'system') systemRebuilt = true;
      }
    }
    if (!webshareRebuilt) updateRelativeTimestamps();
    if (!systemRebuilt) return;
  }

  // After a render while editing the universal password, restore focus + caret
  // to its input so an explicit render() (e.g. toggling reveal) is non-destructive.
  if (state._uniPwEditing && state._uniPwInput) {
    const inp = state._uniPwInput;
    inp.focus();
    const len = inp.value.length;
    try { inp.setSelectionRange(len, len); } catch (_) {}
  }
}

function manualProxiesSection() {
  return el('section', { class: 'section-card' },
    el('div', { class: 'section-bar' },
      el('h2', {}, 'Manual Proxies'),
      el('div', { class: 'actions' },
        el('button', { class: 'icon', title: 'Add manual proxy', 'aria-label': 'Add manual proxy', onclick: () => openManualProxyModal() }, icon('add')),
      ),
    ),
    el('div', { class: 'section-body flush' },
      state.manualProxies.length === 0
        ? el('div', { class: 'empty' }, 'No manual proxies yet. Click + to add one.')
        : renderManualProxiesTable(),
    ),
  );
}

function renderManualProxiesTable() {
  const tbody = el('tbody', {}, ...state.manualProxies.map((p) => [
    el('tr', {},
      el('td', {}, p.manual_name || p.display_name),
      el('td', {}, el('span', { class: 'code-chip' }, `${p.host}:${p.port}`)),
      el('td', {},
        el('span', { class: 'proto-pill' }, (p.protocol || '').toUpperCase()),
        capabilityText(p) ? el('span', { class: 'muted cap-text' }, capabilityText(p)) : null,
      ),
      el('td', {}, p.username || el('span', { class: 'muted' }, '—')),
      el('td', { class: 'num' }, latencyCell(p.last_latency_ms)),
      el('td', { class: 'actions' },
        el('div', { class: 'action-group' },
          el('button', { class: 'test-latency-btn icon', title: 'Test connectivity', 'aria-label': 'Test connectivity', onclick: (e) => testUpstreamLatency(p.id, e.currentTarget) }, icon('clock')),
          el('button', { class: 'icon', title: 'Edit', 'aria-label': 'Edit', onclick: () => openManualProxyModal(p) }, icon('edit')),
          el('button', { class: 'icon danger-icon', title: 'Delete', 'aria-label': 'Delete', onclick: (e) => armConfirm(e.currentTarget, () => deleteManualProxy(p)) }, icon('close')),
        ),
      ),
    ),
    errorRow('manual:' + p.id, 6),
  ]));
  return el('div', { class: 'table-wrap' },
    el('table', { class: 'user-table' },
      el('thead', {}, el('tr', {},
        el('th', {}, 'Name'),
        el('th', {}, 'Host:Port'),
        el('th', {}, 'Protocol'),
        el('th', {}, 'Username'),
        el('th', { class: 'num' }, 'Latency'),
        el('th', { class: 'actions' }, 'Actions'),
      )),
      tbody,
    ),
  );
}

// capabilityText lists the extra SOCKS5 commands an upstream supports, e.g.
// "UDP · BIND"; empty when it only does CONNECT.
function capabilityText(p) {
  return [p.udp_supported && 'UDP', p.bind_supported && 'BIND'].filter(Boolean).join(' · ');
}

async function deleteManualProxy(p) {
  const name = p.manual_name || p.display_name;
  const scope = 'manual:' + p.id;
  delete state.errors[scope];
  try {
    await apiDELETE(`/api/v1/manual-proxies/${encodeURIComponent(p.id)}`);
  } catch (e) {
    if (e.status === 409 && e.data && e.data.referencing_users) {
      const lines = e.data.referencing_users.map((r) => `• ${r.username}`).join('\n');
      state.errors[scope] = `"${name}" is in use by:\n${lines}\nRemap or delete those users first.`;
    } else {
      state.errors[scope] = 'Delete failed: ' + e.message;
    }
  }
  await refreshAll();
}

// Schemes accepted in a pasted proxy URL, mapped onto the three protocols the
// daemon stores. socks/socks5h are common spellings of the same SOCKS5 dial.
const PROXY_URL_SCHEMES = {
  http: 'http', https: 'https', socks: 'socks5', socks5: 'socks5', socks5h: 'socks5',
};
const PROXY_URL_DEFAULT_PORTS = { http: 80, https: 443 };

// parseProxyURL turns "socks5://user:pass@host:port" into the manual-proxy
// fields. Returns null for anything it doesn't fully recognise so the caller
// leaves the form alone rather than half-filling it from a bad paste.
function parseProxyURL(text) {
  const raw = (text || '').trim();
  if (!raw.includes('://')) return null; // bare "host:port" would parse as a scheme
  let u;
  try { u = new URL(raw); } catch (_) { return null; }
  const protocol = PROXY_URL_SCHEMES[u.protocol.replace(/:$/, '').toLowerCase()];
  if (!protocol) return null;
  // URL keeps IPv6 literals bracketed; the daemon stores a bare host and lets
  // net.JoinHostPort re-add the brackets when dialling.
  const host = u.hostname.replace(/^\[/, '').replace(/\]$/, '');
  // The URL parser drops a port that equals the scheme default (http 80 /
  // https 443), so put it back — the daemon has no per-protocol default.
  const port = parseInt(u.port, 10) || PROXY_URL_DEFAULT_PORTS[protocol] || 0;
  if (!host || !port) return null;
  return {
    protocol, host, port,
    username: decodeURIComponentSafe(u.username),
    password: decodeURIComponentSafe(u.password),
  };
}

// Credentials come back percent-encoded; a malformed sequence must not throw
// away an otherwise good paste, so fall back to the raw text.
function decodeURIComponentSafe(s) {
  try { return decodeURIComponent(s); } catch (_) { return s; }
}

// openManualProxyModal handles both add (existing=undefined) and edit modes.
function openManualProxyModal(existing) {
  const root = document.getElementById('modal-root');
  root.innerHTML = '';
  const isEdit = !!existing;

  const nameInput = inputEl({ autofocus: isEdit ? '' : null, value: isEdit ? (existing.manual_name || existing.display_name) : '' });
  const hostInput = inputEl({ value: isEdit ? existing.host : '' });
  const portInput = inputEl({ type: 'number', class: 'input-port', value: isEdit ? existing.port : '8080' });
  const protocolSelect = selectEl({}, [
    { value: 'http', label: 'HTTP' },
    { value: 'https', label: 'HTTPS' },
    { value: 'socks5', label: 'SOCKS5' },
  ], isEdit ? existing.protocol : 'http');
  // Only a socks5 upstream can relay UDP or accept BIND; for http/https the
  // boxes are cleared and locked, matching what the daemon enforces.
  const udpBox = inputEl({ type: 'checkbox', checked: isEdit && existing.udp_supported ? '' : null });
  const bindBox = inputEl({ type: 'checkbox', checked: isEdit && existing.bind_supported ? '' : null });
  const udpLabel = el('label', { class: 'checkbox-row' }, udpBox, 'UDP ASSOCIATE');
  const bindLabel = el('label', { class: 'checkbox-row' }, bindBox, 'BIND');
  const syncCapabilityBoxes = () => {
    const socks = protocolSelect.value === 'socks5';
    for (const [box, label] of [[udpBox, udpLabel], [bindBox, bindLabel]]) {
      box.disabled = !socks;
      if (!socks) box.checked = false;
      label.classList.toggle('disabled', !socks);
    }
  };
  protocolSelect.addEventListener('change', syncCapabilityBoxes);
  syncCapabilityBoxes();
  const usernameInput = inputEl({ value: isEdit ? (existing.username || '') : '' });
  const passwordInput = inputEl({
    type: 'password',
    placeholder: isEdit ? 'leave blank to keep current password' : '',
  });
  const errEl = el('div', { class: 'banner error', style: 'display:none' });
  const submitBtn = el('button', { class: 'primary' }, isEdit ? 'Save' : 'Add');

  let closeModal = () => { root.innerHTML = ''; };
  const close = () => closeModal();
  const showErr = (msg) => { errEl.textContent = msg; errEl.style.display = ''; };

  // --- Paste-a-URL shortcut (add mode only; edit keeps "blank password = keep
  // current", which a paste-fill would quietly break). ---
  const urlInput = isEdit ? null : inputEl({
    autofocus: '', class: 'mono',
    placeholder: 'socks5://user:pass@host:port',
  });
  const urlHintEl = isEdit ? null : el('div', { class: 'muted field-hint' },
    'Optional — paste a proxy URL to fill the fields below.');

  const applyParsedURL = (p) => {
    hostInput.value = p.host;
    portInput.value = String(p.port);
    protocolSelect.value = p.protocol;
    syncCapabilityBoxes();
    usernameInput.value = p.username;
    passwordInput.value = p.password;
    // Only seed the name when the operator hasn't typed one — never clobber it.
    if (!nameInput.value.trim()) nameInput.value = `${p.host}:${p.port}`;
  };

  if (!isEdit) {
    urlInput.addEventListener('input', () => {
      const raw = urlInput.value.trim();
      const parsed = raw ? parseProxyURL(raw) : null;
      if (parsed) {
        applyParsedURL(parsed);
        urlHintEl.textContent = 'Filled in below — edit anything before adding.';
      } else {
        urlHintEl.textContent = raw
          ? 'Not a recognised proxy URL. Expected scheme://[user:pass@]host:port with http, https, or socks5.'
          : 'Optional — paste a proxy URL to fill the fields below.';
      }
    });
    // Pasting the URL straight into Host is the other natural gesture; parsing
    // it there too avoids a dead end where the paste just fails validation.
    hostInput.addEventListener('input', () => {
      const parsed = parseProxyURL(hostInput.value);
      if (parsed) applyParsedURL(parsed);
    });
  }

  const submit = async () => {
    const payload = {
      name: nameInput.value.trim(),
      host: hostInput.value.trim(),
      port: parseInt(portInput.value || '0', 10),
      protocol: protocolSelect.value,
      username: usernameInput.value,
      password: passwordInput.value,
      udp_supported: udpBox.checked,
      bind_supported: bindBox.checked,
    };
    if (!payload.name) return showErr('Name is required');
    if (!payload.host) return showErr('Host is required');
    if (!payload.port) return showErr('Port is required');

    submitBtn.disabled = true; submitBtn.textContent = isEdit ? 'Saving…' : 'Adding…';
    errEl.style.display = 'none';
    try {
      if (isEdit) {
        await apiPATCH(`/api/v1/manual-proxies/${encodeURIComponent(existing.id)}`, payload);
      } else {
        await apiPOST('/api/v1/manual-proxies', payload);
      }
      close();
      await refreshAll();
    } catch (e) {
      if (e.status === 409 && e.data && e.data.error === 'manual_name_in_use') {
        showErr(`Name "${payload.name}" is already used by another manual proxy.`);
      } else {
        showErr(e.message);
      }
      submitBtn.disabled = false;
      submitBtn.textContent = isEdit ? 'Save' : 'Add';
    }
  };
  submitBtn.addEventListener('click', submit);

  closeModal = mountModal(root,
    el('div', { class: 'modal-backdrop' },
      el('div', { class: 'modal' },
        el('h3', {}, isEdit ? 'Edit manual proxy' : 'Add manual proxy'),
        isEdit ? null : el('div', { class: 'field' }, el('label', {}, 'Proxy URL'), urlInput, urlHintEl),
        el('div', { class: 'field' }, el('label', {}, 'Name (unique)'), nameInput),
        el('div', { class: 'field' }, el('label', {}, 'Host'), hostInput),
        el('div', { class: 'row' },
          el('div', { class: 'field' }, el('label', {}, 'Port'), portInput),
          el('div', { class: 'field' }, el('label', {}, 'Protocol'), selectWrap(protocolSelect)),
        ),
        el('div', { class: 'field' }, el('label', {}, 'Username (optional)'), usernameInput),
        el('div', { class: 'field' }, el('label', {}, 'Password (optional)'), passwordInput),
        el('div', { class: 'field' },
          el('label', {}, 'Supported SOCKS5 commands', infoTip('What this upstream itself supports. Clients routed to it may use these; others get "command not supported". SOCKS5 only.')),
          el('div', { class: 'checkbox-group' }, udpLabel, bindLabel),
        ),
        errEl,
        el('div', { class: 'buttons' },
          el('button', { onclick: close }, 'Cancel'),
          submitBtn,
        ),
      ),
    ),
  );
}

function systemSection() {
  const s = state.settings || {
    sync_interval_minutes: 60,
    proxy_port: 8080,
    proxy_bind: '127.0.0.1',
    proxy_enabled: false,
    universal_proxy_password_set: false,
    subscription_enabled: false,
    subscription_host: '',
  };
  const running = state.proxy.running;

  // Running ⇒ only the listen addr/port are locked (a bind change needs a
  // stop); Sync + Apply stay live, and the header offers Stop instead of Start.
  // Stopped ⇒ all fields editable; Apply persists, then Start (gated while dirty).
  const dirty = settingsFingerprint(s) !== state._settingsBaseline;

  // The Start button is held in a ref so the field handlers can flip its
  // disabled state live as the user edits, without a full re-render.
  const startBtn = el('button', {
    class: 'primary',
    disabled: dirty ? '' : null,
    onclick: () => startProxy(),
  }, 'Start proxy');
  const refreshStartGate = () => {
    if (running) return;
    if (settingsFingerprint(s) !== state._settingsBaseline) startBtn.setAttribute('disabled', '');
    else startBtn.removeAttribute('disabled');
  };

  const section = el('section', {},
    el('div', { class: 'config-head' },
      el('div', { class: 'config-head-left' },
        el('h2', { class: 'caps' }, 'System'),
        el('span', { class: 'status-pill ' + (running ? 'running' : 'stopped') },
          el('span', { class: 'status-dot ' + (running ? 'running' : 'stopped') }),
          running ? 'Running' : 'Stopped',
        ),
      ),
      running
        ? el('button', { onclick: () => stopProxy() }, 'Stop proxy')
        : startBtn,
    ),
    card(
      el('div', { class: 'row aligned' },
        field('Listen addr', selectWrap(selectEl(
          {
            disabled: running ? '' : null,
            onchange: (e) => { s.proxy_bind = e.target.value; refreshStartGate(); },
          },
          [
            { value: '127.0.0.1', label: '127.0.0.1' },
            { value: '0.0.0.0', label: '0.0.0.0' },
            { value: '[::1]', label: '[::1]' },
          ],
          s.proxy_bind,
        ))),
        field('Mixed Port', inputEl({
          type: 'number', class: 'input-port', value: s.proxy_port,
          disabled: running ? '' : null,
          oninput: (e) => { s.proxy_port = parseInt(e.target.value || '0', 10); refreshStartGate(); },
        })),
        field('Sync (min)', inputEl({
          type: 'number', class: 'input-sync', value: s.sync_interval_minutes,
          oninput: (e) => { s.sync_interval_minutes = parseInt(e.target.value || '0', 10); refreshStartGate(); },
        })),
        el('div', { class: 'grow' }),
        el('button', {
          onclick: () => applySettings(s),
        }, 'Apply'),
      ),
      universalPasswordRow(),
      state.listenerError ? el('div', { class: 'banner error' }, state.listenerError) : null,
    ),
  );
  return section;
}

// universalPasswordRow renders the universal-password control entirely from
// `state`, so any re-render (including the 30s refresh) reconstructs the
// in-progress edit faithfully. It is intentionally exempt from the running-state
// field gating: it uses its own listener-free endpoint and is safe while running.
function universalPasswordRow() {
  const editing = state._uniPwEditing;
  const isSet = state.universalPasswordSet;

  // The input value: draft while editing, otherwise the fetched value.
  const input = inputEl({
    type: editing ? 'text' : (state._uniPwReveal ? 'text' : 'password'),
    value: editing ? state._uniPwDraft : state.universalPassword,
    placeholder: (!isSet && !editing) ? 'not set — click to set' : '',
    readonly: editing ? null : '',
    oninput: editing ? (e) => { state._uniPwDraft = e.target.value; } : null,
    onfocus: !editing ? () => beginEditUniversalPassword() : null,
    onblur: editing ? () => discardEditUniversalPassword() : null,
    onkeydown: editing ? (e) => {
      if (e.isComposing) return;
      if (e.key === 'Enter') applyUniversalPassword();
      else if (e.key === 'Escape') discardEditUniversalPassword();
    } : null,
  });
  // Track the live input node so render() can restore focus + caret while editing.
  state._uniPwInput = input;

  // The action button: "Apply" while editing; "Show" reveals in view mode (only
  // when a password is set). Bound via onmousedown+preventDefault so the click
  // lands before the input's blur discards the draft.
  let actionBtn = null;
  if (editing) {
    actionBtn = el('button', {
      onmousedown: (e) => { e.preventDefault(); applyUniversalPassword(); },
    }, 'Apply');
  } else if (isSet) {
    actionBtn = el('button', {
      class: 'subtle',
      onmousedown: (e) => { e.preventDefault(); state._uniPwReveal = !state._uniPwReveal; render(); },
    }, state._uniPwReveal ? 'Hide' : 'Show');
  }

  return el('div', { class: 'row aligned' },
    el('div', { class: 'field' },
      el('label', {},
        'Universal password',
        infoTip('When set, a client can connect using a proxy’s display name as the username and this password to route through that proxy — no dedicated per-proxy user needed.'),
        el('span', { class: 'tag ' + (isSet ? 'tag-on' : 'tag-off') },
          isSet ? 'set' : 'not set'),
      ),
      input,
    ),
    el('div', { class: 'grow' }),
    actionBtn,
  );
}

function subscriptionSection() {
  const s = state.settings || {
    sync_interval_minutes: 60,
    proxy_port: 8080,
    proxy_bind: '127.0.0.1',
    proxy_enabled: false,
    universal_proxy_password_set: false,
    subscription_enabled: false,
    subscription_host: '',
  };
  const hasUniversal = s.universal_proxy_password_set;
  const enableTip = hasUniversal
    ? 'Serves a public /subscription endpoint listing your routable proxies for client apps; authenticated by the universal password.'
    : 'Set a Universal password in the System card first — the subscription endpoint authenticates with it.';
  return el('section', {},
    el('div', { class: 'config-head' },
      el('h2', { class: 'caps' }, 'Subscription'),
      el('label', { class: 'toggle' + (hasUniversal ? '' : ' disabled') },
        inputEl({
          type: 'checkbox',
          checked: s.subscription_enabled ? '' : null,
          disabled: hasUniversal ? null : '',
          onchange: (e) => { s.subscription_enabled = e.target.checked; },
        }),
        el('span', { class: 'slider' }),
        'Enable',
        infoTip(enableTip),
      ),
    ),
    card(
      el('div', { class: 'field' },
        el('label', {},
          'Subscription host',
          infoTip('The public ip or domain clients use to reach the proxy. It fills the host:port of every generated subscription line.'),
        ),
        inputEl({
          class: 'mono',
          value: s.subscription_host,
          placeholder: 'e.g. 192.168.2.241 or proxy.example.com',
          oninput: (e) => { s.subscription_host = e.target.value; },
        }),
      ),
      el('div', { class: 'grow' }),
      inlineError('subscription'),
      el('div', { class: 'row' },
        el('button', { class: 'outline', onclick: () => copySubscriptionURL() }, icon('content_copy'), 'Copy link'),
        el('div', { class: 'grow' }),
        el('button', { class: 'primary', onclick: () => applySettings(s) }, 'Apply'),
      ),
    ),
  );
}

async function copySubscriptionURL() {
  delete state.errors.subscription;
  try {
    const r = await apiGET('/api/v1/subscription-url');
    if (!r || !r.enabled || !r.url) {
      state.errors.subscription = 'Subscription is not active. Enable it and set a universal password first, then Apply.';
    } else {
      await copyText(r.url);
    }
  } catch (e) { state.errors.subscription = 'Copy failed: ' + e.message; }
  render();
}

async function copyText(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch (_) {}
  }
  // Fallback for plain-http LAN contexts where async clipboard API is blocked.
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  document.execCommand('copy');
  document.body.removeChild(ta);
}

async function testLatency() {
  const btns = document.querySelectorAll('.test-latency-btn');
  btns.forEach(b => { b.disabled = true; b.classList.add('spinning'); });
  delete state.errors.webshare;
  try { await apiPOST('/api/v1/upstreams/test-latency'); }
  catch (e) { state.errors.webshare = 'Latency test failed: ' + e.message; }
  finally { btns.forEach(b => { b.disabled = false; b.classList.remove('spinning'); }); }
  await refreshAll();
}

// testUpstreamLatency probes a single upstream. Only the clicked button spins —
// the batch button's document-wide disable would be wrong here, since the rest
// of the table is untouched by a one-proxy probe.
async function testUpstreamLatency(id, btn) {
  if (btn) { btn.disabled = true; btn.classList.add('spinning'); }
  delete state.errors['manual:' + id];
  try { await apiPOST(`/api/v1/upstreams/${encodeURIComponent(id)}/test-latency`); }
  catch (e) { state.errors['manual:' + id] = 'Connectivity test failed: ' + e.message; }
  finally { if (btn) { btn.disabled = false; btn.classList.remove('spinning'); } }
  await refreshAll();
}

function latencyCell(ms) {
  if (ms === undefined || ms === null) return el('span', { class: 'muted' }, '—');
  if (ms < 0) return el('span', { class: 'lat-bad' }, 'failed');
  const cls = ms < 300 ? 'lat-good' : ms < 800 ? 'lat-ok' : 'lat-bad';
  return el('span', { class: cls }, ms + ' ms');
}

function webshareSection() {
  const upstreamsByKey = new Map();
  for (const u of state.upstreams) {
    if (u.source_api_key_id == null) continue;
    let list = upstreamsByKey.get(u.source_api_key_id);
    if (!list) {
      list = [];
      upstreamsByKey.set(u.source_api_key_id, list);
    }
    list.push(u);
  }
  return el('section', { class: 'section-card' },
    el('div', { class: 'section-bar' },
      el('h2', {}, 'Webshare Proxies'),
      el('div', { class: 'actions' },
        el('button', { class: 'test-latency-btn icon', title: 'Test latency for all proxies', 'aria-label': 'Test latency for all proxies', onclick: () => testLatency() }, icon('clock')),
        el('button', { class: 'subtle', title: 'Add API key', onclick: () => openAddKeyModal() }, icon('key'), 'Add API Key'),
      ),
    ),
    el('div', { class: 'section-body flush' },
      inlineErrorSlot('webshare'),
      state.keys.length === 0
        ? el('div', { class: 'empty' }, 'No API keys configured. Click “Add API Key” to add one.')
        : el('div', {}, ...state.keys.map((key) => renderKeyCard(key, upstreamsByKey.get(key.id) || []))),
    ),
  );
}

function renderKeyCard(key, owned) {
  return el('div', { class: 'key-card' },
    el('div', { class: 'header' },
      el('span', { class: 'label' }, key.label),
      key.last_sync_error
        ? el('span', { class: 'err-badge', title: key.last_sync_error }, el('span', { class: 'status-dot' }), 'Sync error')
        : null,
      key.last_synced_at
        ? el('span', { class: 'timestamp', 'data-ts': key.last_synced_at }, formatRelative(key.last_synced_at))
        : el('span', { class: 'timestamp' }, 'never synced'),
      el('button', { class: 'icon', title: 'Sync', 'aria-label': 'Sync', onclick: () => syncKey(key.id) }, icon('refresh')),
      el('button', { class: 'icon danger-icon', title: 'Delete', 'aria-label': 'Delete', onclick: (e) => armConfirm(e.currentTarget, () => deleteKey(key.id)) }, icon('close')),
    ),
    inlineErrorSlot('key:' + key.id),
    owned.length === 0
      ? el('div', { class: 'empty compact' }, 'No upstreams synced yet. Click Sync to fetch proxies for this key.')
      : renderUpstreams(owned),
  );
}

function renderUpstreams(rows) {
  return el('div', { class: 'upstreams' },
    el('div', { class: 'upstream-row head' },
      el('div', {}, 'Country'),
      el('div', {}, 'Display Name'),
      el('div', { class: 'col-host' }, 'Node Address'),
      el('div', { class: 'col-lat' }, 'Latency'),
      el('div', { class: 'col-act' }, 'Actions'),
    ),
    ...rows.map((u) =>
      el('div', { class: 'upstream-row' },
        el('div', {}, u.country_code || '—'),
        el('div', {}, u.display_name),
        el('div', { class: 'col-host' }, el('span', { class: 'code-chip' }, `${u.host}:${u.port}`)),
        el('div', { class: 'col-lat' }, latencyCell(u.last_latency_ms)),
        el('div', { class: 'col-act' },
          el('button', { class: 'icon', title: 'Replace proxy', 'aria-label': 'Replace proxy', onclick: () => openReplaceProxyModal(u) }, icon('swap_horiz')),
        ),
      ),
    ),
  );
}

function openReplaceProxyModal(u) {
  const root = document.getElementById('modal-root');
  root.innerHTML = '';

  const resultEl = el('div', { class: 'banner', style: 'display:none' });
  const proxySelectEl = el('select', {});

  const radioCountry = el('input', { type: 'radio', name: 'replacewith', value: 'country' });
  radioCountry.checked = true;
  const radioAsn = el('input', { type: 'radio', name: 'replacewith', value: 'asn' });

  const previewBtn = el('button', {}, 'Preview');
  const replaceBtn = el('button', { class: 'primary' }, 'Replace');

  let closeModal = () => { root.innerHTML = ''; };
  const close = () => closeModal();

  const showResult = (msg, isError) => {
    resultEl.textContent = msg;
    resultEl.className = 'banner ' + (isError ? 'error' : 'note');
    resultEl.style.display = '';
  };

  const setLoading = (loading) => {
    previewBtn.disabled = loading;
    replaceBtn.disabled = loading;
  };

  let opts = null;

  const fillSelect = (mode) => {
    proxySelectEl.innerHTML = '';
    if (!opts) return;
    if (mode === 'country') {
      for (const c of opts.countries) {
        const o = document.createElement('option');
        o.value = c.code;
        o.textContent = `${c.code} — ${c.available} available`;
        if (c.code === u.country_code) o.selected = true;
        proxySelectEl.appendChild(o);
      }
    } else {
      for (const a of opts.asns) {
        const o = document.createElement('option');
        o.value = a.number;
        o.textContent = `${a.name} (${a.number}) — ${a.available} available`;
        proxySelectEl.appendChild(o);
      }
    }
  };

  const getMode = () => radioCountry.checked ? 'country' : 'asn';

  const buildBody = (dryRun) => {
    const mode = getMode();
    if (mode === 'country') {
      return { replace_with: 'country', country_code: proxySelectEl.value, dry_run: dryRun };
    }
    return { replace_with: 'asn', asn_numbers: [parseInt(proxySelectEl.value, 10)], dry_run: dryRun };
  };

  const doReplace = async (dryRun) => {
    setLoading(true);
    resultEl.style.display = 'none';
    try {
      const r = await apiPOST(`/api/v1/upstreams/${encodeURIComponent(u.id)}/replace`, buildBody(dryRun));
      if (dryRun) {
        showResult(`Would remove ${r.proxies_removed}, add ${r.proxies_added}`, false);
        setLoading(false);
      } else {
        close();
        await refreshAll();
      }
    } catch (e) {
      const msg = (e.data && e.data.error) ? e.data.error : e.message;
      showResult(msg, true);
      setLoading(false);
    }
  };

  radioCountry.addEventListener('change', () => fillSelect('country'));
  radioAsn.addEventListener('change', () => fillSelect('asn'));
  previewBtn.addEventListener('click', () => doReplace(true));
  replaceBtn.addEventListener('click', () => doReplace(false));

  const modal = el('div', { class: 'modal' },
    el('h3', {}, `Replace ${u.display_name}`),
    el('div', { class: 'field' },
      el('label', {}, 'Current proxy'),
      el('div', {},
        el('span', { class: 'mono' }, `${u.host}:${u.port}`),
        ' ',
        el('span', { class: 'muted' }, u.country_code || '—'),
      ),
    ),
    el('div', { class: 'field' },
      el('label', {}, 'Replace with'),
      el('div', { class: 'row checkbox-group' },
        el('label', { class: 'checkbox-row' }, radioCountry, 'Country'),
        el('label', { class: 'checkbox-row' }, radioAsn, 'ASN'),
      ),
    ),
    el('div', { class: 'field' },
      el('label', {}, 'Selection'),
      selectWrap(proxySelectEl),
    ),
    resultEl,
    el('div', { class: 'buttons' },
      el('button', { onclick: close }, 'Cancel'),
      previewBtn,
      replaceBtn,
    ),
  );

  setLoading(true);
  proxySelectEl.disabled = true;

  closeModal = mountModal(root,
    el('div', { class: 'modal-backdrop' },
      modal,
    ),
  );

  apiGET('/api/v1/keys/' + u.source_api_key_id + '/replace-options')
    .then((data) => {
      opts = data;
      proxySelectEl.disabled = false;
      fillSelect(getMode());
      setLoading(false);
    })
    .catch((e) => {
      const msg = (e.data && e.data.error) ? e.data.error : e.message;
      showResult('Failed to load options: ' + msg, true);
      proxySelectEl.disabled = true;
    });
}

let cachedUpstreamSelectKey = '';
let cachedUpstreamSelectTemplate = null;

function getUpstreamSelectTemplate(optionsKey) {
  if (cachedUpstreamSelectTemplate && cachedUpstreamSelectKey === optionsKey) {
    return cachedUpstreamSelectTemplate;
  }
  const select = document.createElement('select');
  const blank = document.createElement('option');
  blank.value = '';
  blank.textContent = '— (unmapped)';
  select.appendChild(blank);
  for (const u of state.upstreams) {
    const o = document.createElement('option');
    o.value = String(u.id);
    o.textContent = u.source === 'manual' ? `${u.display_name} (manual)` : u.display_name;
    select.appendChild(o);
  }
  cachedUpstreamSelectKey = optionsKey;
  cachedUpstreamSelectTemplate = select;
  return select;
}

function usersSection(optionsKey) {
  return el('section', { class: 'section-card' },
    el('div', { class: 'section-bar' },
      el('h2', {}, 'Users'),
      el('div', { class: 'actions' },
        el('button', { class: 'icon', title: 'Add user', 'aria-label': 'Add user', onclick: () => openAddUserModal() }, icon('add')),
      ),
    ),
    el('div', { class: 'section-body flush' },
      state.users.length === 0
        ? el('div', { class: 'empty' }, 'No users yet. Click + to add one.')
        : renderUsersTable(optionsKey),
    ),
  );
}

function renderUsersTable(optionsKey) {
  const selectTemplate = getUpstreamSelectTemplate(optionsKey || upstreamOptionsFingerprint(state.upstreams));

  const tbody = el('tbody', {}, ...state.users.map((user, idx) => {
    const revealed = state.revealedPasswords[user.username];
    const select = selectTemplate.cloneNode(true);
    const targetVal = user.upstream_proxy_id == null ? '' : String(user.upstream_proxy_id);
    select.value = targetVal;
    if (select.value !== targetVal) select.selectedIndex = 0;
    select.addEventListener('change', (e) => setMapping(user.username, e.target.value || null));

    return [el('tr', {},
      el('td', {}, user.username),
      el('td', {}, selectWrap(select)),
      el('td', {}, rulesButton(user)),
      el('td', {},
        el('div', { class: 'row password-cell' },
          revealed ? el('span', { class: 'mono' }, revealed.value) : el('span', { class: 'muted' }, '••••••'),
          el('button', {
            class: 'icon', title: revealed ? 'Hide' : 'Reveal', 'aria-label': revealed ? 'Hide password' : 'Reveal password',
            onclick: () => peekPassword(user.username),
          }, revealed ? icon('visibility_off') : icon('visibility')),
        ),
      ),
      el('td', {},
        user.broken
          ? el('span', { class: 'status-inline broken', title: 'Mapping broken — upstream missing or stale' }, el('span', { class: 'status-dot' }), 'Broken')
          : el('span', { class: 'status-inline ok' }, el('span', { class: 'status-dot' }), 'OK'),
      ),
      el('td', { class: 'actions' },
        el('div', { class: 'action-group' },
          el('button', {
            class: 'icon', title: 'Move up', 'aria-label': 'Move up',
            disabled: idx === 0 ? '' : null,
            onclick: () => moveUser(idx, -1),
          }, icon('arrow_upward')),
          el('button', {
            class: 'icon', title: 'Move down', 'aria-label': 'Move down',
            disabled: idx === state.users.length - 1 ? '' : null,
            onclick: () => moveUser(idx, +1),
          }, icon('arrow_downward')),
          el('button', {
            class: 'icon danger-icon', title: 'Delete', 'aria-label': 'Delete',
            onclick: (e) => armConfirm(e.currentTarget, () => deleteUser(user.username)),
          }, icon('close')),
        ),
      ),
    ), errorRow('user:' + user.username, 6)];
  }));

  return el('div', { class: 'table-wrap' },
    el('table', { class: 'user-table' },
      el('thead', {}, el('tr', {},
        el('th', {}, 'Username'),
        el('th', {}, 'Mapped Proxy'),
        el('th', {}, 'Rules'),
        el('th', {}, 'Password'),
        el('th', {}, 'Status'),
        el('th', { class: 'actions' }, 'Actions'),
      )),
      tbody,
    ),
  );
}

// rulesButton opens the user's domain-rules editor; it shows the rule count
// and flags rules whose proxy was deleted.
function rulesButton(user) {
  const rules = user.rules || [];
  const broken = rules.some((r) => !r.upstream_proxy_id);
  return el('button', {
    class: 'rules-btn' + (broken ? ' broken' : ''), title: broken ? 'A rule\'s proxy was deleted' : 'Edit domain rules',
    onclick: () => openRulesModal(user),
  }, broken ? icon('alert', 14) : null, rules.length === 0 ? 'None' : `${rules.length}`);
}

// openRulesModal edits a user's domain rules. A rule sends a domain and all
// its subdomains to another proxy; the user's mapped proxy stays the default.
// Save replaces the whole set. A rule whose proxy was deleted must get a new
// proxy or be removed before Save.
function openRulesModal(user) {
  const root = document.getElementById('modal-root');
  root.innerHTML = '';

  const upstreamOptions = state.upstreams.map((u) => ({
    value: u.id,
    label: u.source === 'manual' ? `${u.display_name} (manual)` : u.display_name,
  }));
  const rows = [];
  const list = el('div', { class: 'rules-list' });
  const errEl = el('div', { class: 'banner error', style: 'display:none' });
  const saveBtn = el('button', { class: 'primary' }, 'Save');

  const addRow = (rule) => {
    const domain = inputEl({ placeholder: 'example.com', value: rule ? rule.domain : '', 'aria-label': 'Domain' });
    const options = rule && !rule.upstream_proxy_id
      ? [{ value: '', label: '— (proxy deleted)' }].concat(upstreamOptions)
      : [{ value: '', label: '— choose proxy' }].concat(upstreamOptions);
    const upstream = selectEl({ 'aria-label': 'Proxy' }, options, rule ? (rule.upstream_proxy_id || '') : '');
    const row = { domain, upstream };
    const node = el('div', { class: 'rule-row' },
      domain, selectWrap(upstream),
      el('button', {
        class: 'icon danger-icon', title: 'Remove rule', 'aria-label': 'Remove rule',
        onclick: () => { rows.splice(rows.indexOf(row), 1); node.remove(); },
      }, icon('close')),
    );
    rows.push(row);
    list.appendChild(node);
  };
  (user.rules || []).forEach(addRow);

  let closeModal = () => { root.innerHTML = ''; };
  const close = () => closeModal();
  const showErr = (msg) => { errEl.textContent = msg; errEl.style.display = ''; };
  saveBtn.addEventListener('click', async () => {
    const rules = [];
    for (const r of rows) {
      const domain = r.domain.value.trim();
      if (!domain && !r.upstream.value) continue; // an untouched new row
      if (!domain || !r.upstream.value) {
        showErr('Each rule needs a domain and a proxy.');
        return;
      }
      rules.push({ domain, upstream_proxy_id: r.upstream.value });
    }
    saveBtn.disabled = true; saveBtn.textContent = 'Saving…';
    errEl.style.display = 'none';
    try {
      await apiPUT(`/api/v1/users/${encodeURIComponent(user.username)}/rules`, { rules });
      close();
      await refreshAll();
    } catch (e) {
      showErr(e.message);
      saveBtn.disabled = false; saveBtn.textContent = 'Save';
    }
  });

  closeModal = mountModal(root,
    el('div', { class: 'modal-backdrop' },
      el('div', { class: 'modal' },
        el('h3', {}, `Domain rules — ${user.username}`),
        el('p', { class: 'modal-desc' },
          'A rule sends a domain and all its subdomains through another proxy. The longest matching domain wins; everything else uses the mapped proxy.'),
        list,
        el('button', { onclick: () => addRow(null) }, icon('add', 14), ' Add rule'),
        errEl,
        el('div', { class: 'buttons' },
          el('button', { onclick: close }, 'Cancel'),
          saveBtn,
        ),
      ),
    ),
  );
}

// --- Actions ---

async function applySettings(s) {
  try {
    state.listenerError = '';
    await apiPUT('/api/v1/settings', {
      sync_interval_minutes: s.sync_interval_minutes,
      proxy_port: s.proxy_port,
      proxy_bind: s.proxy_bind,
      subscription_enabled: s.subscription_enabled,
      subscription_host: s.subscription_host,
    });
  } catch (e) {
    // The UI gates System edits to the stopped state, so this 409 should be
    // unreachable — handle it gracefully if it ever slips through.
    if (e.status === 409 && e.data && e.data.error === 'proxy_running') {
      state.listenerError = 'Stop the proxy before changing settings.';
    } else {
      state.listenerError = e.message;
    }
  }
  await refreshAll();
}

// beginEditUniversalPassword switches the masked view input into an editable
// draft seeded with the current value.
function beginEditUniversalPassword() {
  if (state._uniPwEditing) return;
  state._uniPwEditing = true;
  state._uniPwReveal = false;
  state._uniPwDraft = state.universalPassword;
  render();
}

// discardEditUniversalPassword exits edit mode without saving (blur / click-out),
// dropping the draft and re-masking.
function discardEditUniversalPassword() {
  if (!state._uniPwEditing) return;
  state._uniPwEditing = false;
  state._uniPwDraft = '';
  state._uniPwReveal = false;
  render();
}

// applyUniversalPassword persists the draft (empty string clears it), then
// refetches and leaves edit mode. Bound via onmousedown so it beats the blur race.
async function applyUniversalPassword() {
  const draft = state._uniPwDraft;
  state._uniPwEditing = false;
  state._uniPwReveal = false;
  state._uniPwDraft = '';
  try {
    state.listenerError = '';
    await apiPUT('/api/v1/settings/universal-password', { password: draft });
  } catch (e) {
    state.listenerError = e.message;
  }
  await refreshAll();
}

async function startProxy() {
  try {
    state.listenerError = '';
    await apiPOST('/api/v1/proxy/start');
  } catch (e) {
    state.listenerError = e.message;
  }
  await refreshAll();
}

async function stopProxy() {
  try {
    state.listenerError = '';
    await apiPOST('/api/v1/proxy/stop');
  } catch (e) {
    state.listenerError = e.message;
  }
  await refreshAll();
}

async function syncKey(id) {
  delete state.errors['key:' + id];
  try { await apiPOST(`/api/v1/keys/${id}/sync`); }
  catch (e) { state.errors['key:' + id] = 'Sync failed: ' + e.message; }
  await refreshAll();
}

async function deleteKey(id) {
  const scope = 'key:' + id;
  delete state.errors[scope];
  try { await apiDELETE(`/api/v1/keys/${id}`); }
  catch (e) {
    if (e.status === 409 && e.data && e.data.referencing_users) {
      const lines = e.data.referencing_users
        .map((r) => `• ${r.username} → ${r.display_name}`).join('\n');
      state.errors[scope] = 'Key is in use by:\n' + lines + '\nRemap or delete those users first.';
    } else {
      state.errors[scope] = 'Delete failed: ' + e.message;
    }
  }
  await refreshAll();
}

async function setMapping(username, upstreamId) {
  delete state.errors['user:' + username];
  try { await apiPATCH(`/api/v1/users/${encodeURIComponent(username)}`, { upstream_proxy_id: upstreamId }); }
  catch (e) { state.errors['user:' + username] = 'Set mapping failed: ' + e.message; }
  await refreshAll();
}

async function peekPassword(username) {
  if (state.revealedPasswords[username]) {
    clearTimeout(state.revealedPasswords[username].timerId);
    delete state.revealedPasswords[username];
    render();
    return;
  }
  delete state.errors['user:' + username];
  try {
    const r = await apiGET(`/api/v1/users/${encodeURIComponent(username)}/password`);
    const timerId = setTimeout(() => {
      delete state.revealedPasswords[username];
      render();
    }, 5000);
    state.revealedPasswords[username] = { value: r.password, timerId };
    render();
  } catch (e) {
    state.errors['user:' + username] = 'Peek failed: ' + e.message;
    render();
  }
}

async function deleteUser(username) {
  delete state.errors['user:' + username];
  try { await apiDELETE(`/api/v1/users/${encodeURIComponent(username)}`); }
  catch (e) { state.errors['user:' + username] = 'Delete failed: ' + e.message; }
  await refreshAll();
}

async function moveUser(idx, delta) {
  const j = idx + delta;
  if (j < 0 || j >= state.users.length) return;
  const next = state.users.slice();
  [next[idx], next[j]] = [next[j], next[idx]];
  const usernames = next.map((u) => u.username);
  const scope = 'user:' + state.users[idx].username;
  delete state.errors[scope];
  try { await apiPOST('/api/v1/users/reorder', usernames); }
  catch (e) { state.errors[scope] = 'Reorder failed: ' + e.message; }
  await refreshAll();
}

// --- Modals ---

function openAddKeyModal() {
  const root = document.getElementById('modal-root');
  root.innerHTML = '';

  const labelInput = inputEl({ autofocus: '' });
  const keyInput = inputEl({ type: 'password' });
  const errEl = el('div', { class: 'banner error', style: 'display:none' });
  const submitBtn = el('button', { class: 'primary' }, 'Add');

  let closeModal = () => { root.innerHTML = ''; };
  const close = () => closeModal();
  const submit = async () => {
    if (!labelInput.value || !keyInput.value) {
      errEl.textContent = 'Label and key are required'; errEl.style.display = '';
      return;
    }
    submitBtn.disabled = true; submitBtn.textContent = 'Adding…';
    errEl.style.display = 'none';
    try {
      await apiPOST('/api/v1/keys', { Label: labelInput.value, APIKey: keyInput.value });
      close();
      await refreshAll();
    } catch (e) {
      errEl.textContent = e.message; errEl.style.display = '';
      submitBtn.disabled = false; submitBtn.textContent = 'Add';
    }
  };
  submitBtn.addEventListener('click', submit);

  closeModal = mountModal(root,
    el('div', { class: 'modal-backdrop' },
      el('div', { class: 'modal' },
        el('h3', {}, 'Add API key'),
        el('div', { class: 'field' }, el('label', {}, 'Label'), labelInput),
        el('div', { class: 'field' }, el('label', {}, 'API key (sk_…)'), keyInput),
        errEl,
        el('div', { class: 'buttons' },
          el('button', { onclick: close }, 'Cancel'),
          submitBtn,
        ),
      ),
    ),
  );
}

function openAddUserModal() {
  const root = document.getElementById('modal-root');
  root.innerHTML = '';

  const usernameInput = inputEl({ autofocus: '' });
  const passwordInput = inputEl({ type: 'password' });
  const upstreamOptions = [{ value: '', label: '— (no mapping)' }]
    .concat(state.upstreams.map((u) => ({
      value: u.id,
      label: u.source === 'manual' ? `${u.display_name} (manual)` : u.display_name,
    })));
  const upstreamSelect = selectEl({}, upstreamOptions, '');
  const errEl = el('div', { class: 'banner error', style: 'display:none' });
  const submitBtn = el('button', { class: 'primary' }, 'Add');

  let closeModal = () => { root.innerHTML = ''; };
  const close = () => closeModal();
  const submit = async () => {
    const username = usernameInput.value;
    const password = passwordInput.value;
    if (!username || !password) {
      errEl.textContent = 'Username and password are required'; errEl.style.display = '';
      return;
    }
    submitBtn.disabled = true; submitBtn.textContent = 'Adding…';
    errEl.style.display = 'none';
    try {
      await apiPOST('/api/v1/users', { Username: username, Password: password });
      if (upstreamSelect.value) {
        await apiPATCH(`/api/v1/users/${encodeURIComponent(username)}`, { upstream_proxy_id: upstreamSelect.value });
      }
      close();
      await refreshAll();
    } catch (e) {
      errEl.textContent = e.message; errEl.style.display = '';
      submitBtn.disabled = false; submitBtn.textContent = 'Add';
    }
  };
  submitBtn.addEventListener('click', submit);

  closeModal = mountModal(root,
    el('div', { class: 'modal-backdrop' },
      el('div', { class: 'modal' },
        el('h3', {}, 'Add user'),
        el('div', { class: 'field' }, el('label', {}, 'Username'), usernameInput),
        el('div', { class: 'field' }, el('label', {}, 'Password'), passwordInput),
        el('div', { class: 'field' }, el('label', {}, 'Mapped Proxy'), selectWrap(upstreamSelect)),
        errEl,
        el('div', { class: 'buttons' },
          el('button', { onclick: close }, 'Cancel'),
          submitBtn,
        ),
      ),
    ),
  );
}

// --- DOM helpers ---

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined) continue;
      if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
      else if (k === 'class') node.className = v;
      else if (k === 'disabled' || k === 'autofocus' || k === 'checked' || k === 'readonly') {
        if (v !== null && v !== false) node.setAttribute(k, '');
      } else node.setAttribute(k, v);
    }
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
  }
  return node;
}

function card(...children) {
  return el('div', { class: 'card' }, ...children);
}

function field(label, input) {
  return el('div', { class: 'field' }, el('label', {}, label), input);
}

// --- Inline SVG icons (Feather, MIT) ---
// Static, developer-authored path strings — no user input is interpolated, so
// building the <svg> via innerHTML is safe. el() can't be used: it calls
// createElement (HTML namespace), which would yield a non-rendering <svg>.
const ICONS = {
  refresh: '<polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
  swap_horiz: '<polyline points="17 1 21 5 17 9"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><polyline points="7 23 3 19 7 15"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/>',
  edit: '<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>',
  close: '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
  visibility: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
  visibility_off: '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>',
  arrow_upward: '<line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/>',
  arrow_downward: '<line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/>',
  check: '<polyline points="20 6 9 17 4 12"/>',
  content_copy: '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  key: '<circle cx="8" cy="15" r="4"/><line x1="10.85" y1="12.15" x2="19" y2="4"/><line x1="18" y1="5" x2="20" y2="7"/><line x1="15" y1="8" x2="17" y2="10"/>',
  add: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
  info: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
  alert: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
  clock: '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
};

// icon builds a Feather-style inline SVG node from the trusted ICONS map.
function icon(name, size) {
  const s = size || 16;
  const wrap = document.createElement('span');
  wrap.innerHTML = `<svg class="icon-svg" width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || ''}</svg>`;
  return wrap.firstElementChild;
}

// selectWrap pairs a native <select> with an inline currentColor SVG chevron
// so dropdowns match input styling across light and dark themes.
function selectWrap(select) {
  const wrap = document.createElement('span');
  wrap.className = 'select-wrap';
  wrap.appendChild(select);
  const svgWrap = document.createElement('span');
  svgWrap.innerHTML = '<svg class="select-chevron" aria-hidden="true" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>';
  wrap.appendChild(svgWrap.firstElementChild);
  return wrap;
}

// armConfirm swaps a delete button for "Confirm delete" + "Cancel" in place;
// only "Confirm delete" runs action. Cancel, Esc, a click elsewhere, focus
// moving away or the window losing focus puts the button back, but not once
// the delete is in flight. Focus lands on Cancel, never on Confirm.
function armConfirm(trigger, action) {
  const group = el('div', { class: 'inline-confirm' });
  const onOutside = (e) => {
    if (!group.contains(e.target)) restore(false);
  };
  const onWindowBlur = () => restore(false);
  function stopListening() {
    document.removeEventListener('pointerdown', onOutside, true);
    window.removeEventListener('blur', onWindowBlur);
  }
  function restore(refocus) {
    stopListening();
    if (!group.isConnected) return;
    group.replaceWith(trigger);
    if (refocus) trigger.focus();
  }
  const ok = el('button', { class: 'danger' }, 'Confirm delete');
  const cancel = el('button', { class: 'subtle', onclick: () => restore(true) }, 'Cancel');
  ok.addEventListener('click', async () => {
    stopListening();
    ok.disabled = true; ok.textContent = 'Deleting…';
    cancel.disabled = true;
    await action();
    restore(false);
  });
  group.append(ok, cancel);
  group.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    e.preventDefault();
    restore(true);
  });
  group.addEventListener('focusout', (e) => {
    if (e.relatedTarget && !group.contains(e.relatedTarget)) restore(false);
  });
  document.addEventListener('pointerdown', onOutside, true);
  window.addEventListener('blur', onWindowBlur);
  trigger.replaceWith(group);
  cancel.focus();
}

// inlineError renders state.errors[scope] as an error banner with a dismiss
// button; multi-line messages (e.g. an in-use list) show in full.
function inlineError(scope) {
  const msg = state.errors[scope];
  if (!msg) return null;
  return el('div', { class: 'banner error inline-error' },
    el('span', { class: 'msg' }, msg),
    el('button', {
      class: 'icon', title: 'Dismiss', 'aria-label': 'Dismiss',
      onclick: () => { delete state.errors[scope]; render(); },
    }, icon('close', 14)),
  );
}

// inlineErrorSlot pads the banner inside a flush section body or key card.
function inlineErrorSlot(scope) {
  const banner = inlineError(scope);
  return banner && el('div', { class: 'inline-error-slot' }, banner);
}

// errorRow puts the banner in a full-width row right under its table row.
function errorRow(scope, colspan) {
  const banner = inlineError(scope);
  return banner && el('tr', { class: 'row-error' }, el('td', { colspan: String(colspan) }, banner));
}

// mountModal attaches a modal backdrop, closes on Escape or backdrop click, and
// restores focus.
function mountModal(root, backdrop) {
  const prevFocus = document.activeElement;
  const onKey = (e) => {
    if (e.key === 'Escape') close();
  };
  const close = () => {
    document.removeEventListener('keydown', onKey);
    root.innerHTML = '';
    if (prevFocus && typeof prevFocus.focus === 'function' && document.contains(prevFocus)) {
      prevFocus.focus();
    }
  };
  document.addEventListener('keydown', onKey);
  // A drag between the dialog (e.g. selecting text in an input) and the backdrop,
  // either way, also fires click on the backdrop, so require press and release there.
  let pressedBackdrop = false;
  backdrop.addEventListener('mousedown', (e) => { pressedBackdrop = e.target === backdrop; });
  backdrop.addEventListener('mouseup', (e) => { if (e.target !== backdrop) pressedBackdrop = false; });
  backdrop.addEventListener('click', (e) => { if (e.target === backdrop && pressedBackdrop) close(); });
  root.appendChild(backdrop);
  const first = backdrop.querySelector('[autofocus], input, select, button');
  if (first && typeof first.focus === 'function') first.focus();
  return close;
}

// infoTip renders a small info icon that reveals a help bubble on hover or
// click. Used next to field labels so explanatory text doesn't have to live
// in placeholders.
function infoTip(text) {
  return el('span', {
    class: 'info-tip',
    tabindex: '0',
    role: 'button',
    'aria-label': text,
    onclick: (e) => { e.preventDefault(); e.stopPropagation(); e.currentTarget.classList.toggle('open'); },
  }, icon('info', 14), el('span', { class: 'info-bubble' }, text));
}

function inputEl(attrs) {
  return el('input', attrs);
}

function selectEl(attrs, options, currentValue) {
  const select = el('select', attrs);
  for (const opt of options) {
    const o = document.createElement('option');
    o.value = opt.value;
    o.textContent = opt.label;
    if (String(opt.value) === String(currentValue)) o.selected = true;
    select.appendChild(o);
  }
  return select;
}

function formatRelative(iso) {
  const t = new Date(iso).getTime();
  const diff = Date.now() - t;
  const s = Math.floor(diff / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return new Date(iso).toLocaleString();
}

// --- Theme ---

// One click moves to the next choice; the icon shows the current one.
const THEMES = {
  system: { next: 'light', label: 'Theme: System', icon: '<rect x="2" y="3" width="12" height="8" rx="1.5"/><path d="M5.5 13.5h5M8 11v2.5"/>' },
  light: { next: 'dark', label: 'Theme: Light', icon: '<circle cx="8" cy="8" r="3"/><path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1.05 1.05M11.55 11.55l1.05 1.05M12.6 3.4l-1.05 1.05M4.45 11.55L3.4 12.6"/>' },
  dark: { next: 'system', label: 'Theme: Dark', icon: '<path d="M13.2 9.8A5.5 5.5 0 0 1 6.2 2.8a5.5 5.5 0 1 0 7 7z"/>' },
};

function initTheme() {
  const root = document.documentElement;
  const btn = document.getElementById('theme-btn');
  // A saved choice was already put on data-theme by theme.js.
  let theme = root.dataset.theme || 'system';

  const show = () => {
    btn.querySelector('svg').innerHTML = THEMES[theme].icon;
    btn.title = THEMES[theme].label;
    btn.setAttribute('aria-label', THEMES[theme].label);
  };

  btn.addEventListener('click', () => {
    theme = THEMES[theme].next;
    if (theme === 'system') delete root.dataset.theme;
    else root.dataset.theme = theme;
    try {
      localStorage.setItem('theme', theme);
    } catch {
      // Not remembered for the next visit; this one still switches.
    }
    show();
  });
  show();
}

// --- Boot ---

initTheme();

document.getElementById('refresh-btn').addEventListener('click', () => refreshAll());

document.getElementById('logout-btn').addEventListener('click', async () => {
  try { await apiPOST('/web/api/logout'); } catch (_) {}
  location.href = '/login';
});

refreshAll();
// Don't let the background refresh rebuild the DOM mid-edit and clobber a field
// being typed in, unsaved settings, or an armed delete confirmation.
function midEdit() {
  const focused = document.activeElement;
  return state._uniPwEditing
    || document.querySelector('.inline-confirm')
    || (state.settings && JSON.stringify(state.settings) !== state._settingsLoaded)
    || !!(focused && $app.contains(focused) && focused.matches('input, select'));
}
setInterval(() => {
  if (!document.hidden && !midEdit()) refreshAll({ background: true });
}, POLL_INTERVAL_MS);

let wasHidden = !!document.hidden;
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    wasHidden = true;
    return;
  }
  const stale = Date.now() - lastRefreshAt >= POLL_INTERVAL_MS;
  const shouldRefresh = wasHidden || stale;
  wasHidden = false;
  if (shouldRefresh && !midEdit()) {
    refreshAll({ background: true });
  }
});
