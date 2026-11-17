/* Carmentis KMS — admin dashboard (single page, no framework).
   All data comes from the JSON API (cookie session). DOM is built with h(): user data is never
   injected as HTML. */
(() => {
  'use strict';

  // ---------- helpers ----------
  const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const NS = 'http://www.w3.org/2000/svg';
  const ICONS = {
    overview: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
    users: 'M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7ZM2.5 20c.6-3.4 3.2-5.5 6.5-5.5s5.9 2.1 6.5 5.5M16 4.3a3.5 3.5 0 0 1 0 6.4M18 14.8c1.9.7 3.1 2.4 3.5 5.2',
    plugins: 'M12 3 3.5 7.5v9L12 21l8.5-4.5v-9L12 3ZM3.5 7.5 12 12l8.5-4.5M12 12v9',
    key: 'M15.5 8.5a4 4 0 1 1-3.4 6.1L9 17.7V20H6.7v-2.3H4.5v-2.2l5.9-5.9A4 4 0 0 1 15.5 8.5Z',
    plus: 'M12 5v14M5 12h14',
    close: 'M6 6l12 12M18 6 6 18',
    copy: 'M9 9h10v11H9zM5 15V4h10',
    trash: 'M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3',
  };

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (k === 'value') el.value = v;
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  function icon(name) {
    const s = document.createElementNS(NS, 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('class', 'icon');
    s.setAttribute('aria-hidden', 'true');
    const p = document.createElementNS(NS, 'path');
    p.setAttribute('d', ICONS[name]);
    s.append(p);
    return s;
  }
  const $ = (sel, root = document) => root.querySelector(sel);
  const fmtDate = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—');
  const shortKey = (k) => (k && k.length > 30 ? `${k.slice(0, 18)}…${k.slice(-8)}` : k || '');

  async function api(method, url, body, form) {
    const res = await fetch(url, {
      method,
      credentials: 'same-origin',
      headers: body !== undefined && !form ? { 'Content-Type': 'application/json' } : undefined,
      body: form ? body : body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401) {
      location.href = '/admin/login?next=' + encodeURIComponent('/admin');
      throw new Error('Session expired');
    }
    if (res.status === 204) return null;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(Array.isArray(data.message) ? data.message.join(', ') : data.message || `Request failed (${res.status})`);
    return data;
  }

  function toast(message, kind) {
    const el = h('div', { class: 'toast' + (kind === 'error' ? ' error' : ''), text: message });
    $('#toasts').append(el);
    setTimeout(() => {
      el.classList.add('leaving');
      setTimeout(() => el.remove(), 220);
    }, kind === 'error' ? 5000 : 2400);
  }
  async function copy(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast('Copied to clipboard');
    } catch {
      toast('Copy failed: select the text manually', 'error');
    }
  }
  async function busy(btn, fn) {
    btn.classList.add('loading');
    btn.disabled = true;
    try {
      return await fn();
    } finally {
      btn.classList.remove('loading');
      btn.disabled = false;
    }
  }
  const btn = (label, cls, onclick, extra) =>
    h('button', { class: 'btn ' + (cls || ''), type: 'button', onclick, ...extra }, h('span', { class: 'label' }, label), h('span', { class: 'spinner', 'aria-hidden': 'true' }));

  function field(label, control, opts = {}) {
    const el = h('div', { class: 'field' });
    el.append(h('label', { class: opts.required ? 'req' : '' }, label));
    el.append(control);
    if (opts.hint) el.append(h('span', { class: 'hint', text: opts.hint }));
    const err = h('span', { class: 'error-text', role: 'alert', hidden: true });
    el.append(err);
    el.setError = (msg) => {
      el.classList.toggle('invalid', !!msg);
      err.hidden = !msg;
      err.textContent = msg || '';
    };
    control.addEventListener('input', () => el.setError(''));
    return el;
  }
  function parseJsonObject(text) {
    if (!text.trim()) return undefined;
    const v = JSON.parse(text);
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('Must be a JSON object');
    return v;
  }

  // ---------- sheets ----------
  function openSheet({ title, content, footer, drawer, onClose }) {
    const dlg = h('dialog', { class: drawer ? 'drawer' : '', 'aria-label': title });
    const close = () => {
      if (dlg.classList.contains('closing')) return;
      dlg.classList.add('closing');
      setTimeout(() => {
        dlg.close();
        dlg.remove();
        onClose && onClose();
      }, reduceMotion ? 0 : 170);
    };
    const body = h('div', { class: 'sheet-body' }, content);
    dlg.append(
      h('div', { class: 'sheet-head' }, h('h2', { class: 'title', text: title }), h('button', { class: 'btn icon-btn quiet', type: 'button', 'aria-label': 'Close', onclick: close }, icon('close'))),
      body,
    );
    if (footer) dlg.append(h('div', { class: 'sheet-foot' }, footer(close)));
    dlg.addEventListener('cancel', (e) => {
      e.preventDefault();
      close();
    });
    dlg.addEventListener('click', (e) => {
      if (e.target === dlg) close();
    });
    document.body.append(dlg);
    dlg.showModal();
    return { dlg, body, close };
  }

  function confirmSheet({ title, message, confirmLabel, danger = true }) {
    return new Promise((resolve) => {
      let answer = false;
      openSheet({
        title,
        content: h('p', { class: 'secondary', style: 'margin:0', text: message }),
        footer: (close) => [
          btn('Cancel', '', close),
          btn(confirmLabel, danger ? 'danger' : 'primary', () => {
            answer = true;
            close();
          }),
        ],
        onClose: () => resolve(answer),
      });
    });
  }

  // ---------- state ----------
  const state = { overview: null, plugins: null };
  const getPlugins = async () => (state.plugins ??= await api('GET', '/api/plugins'));
  async function refreshOverview() {
    state.overview = await api('GET', '/api/admin/overview');
    $('#admin-chip').textContent = shortKey(state.overview.admin) || 'administrator';
    $('#admin-chip').title = state.overview.admin || '';
    const counts = { userspaces: state.overview.userspaces, plugins: state.overview.plugins, 'api-keys': state.overview.apiKeys };
    for (const [id, n] of Object.entries(counts)) {
      const c = $(`#nav a[data-view="${id}"] .count`);
      if (c) c.textContent = n;
    }
    return state.overview;
  }

  // ---------- views ----------
  const VIEWS = {
    overview: { title: 'Overview', icon: 'overview', render: renderOverview },
    userspaces: { title: 'Userspaces', icon: 'users', render: renderUserspaces },
    plugins: { title: 'Plugins', icon: 'plugins', render: renderPlugins },
    'api-keys': { title: 'API keys', icon: 'key', render: renderApiKeys },
  };
  let currentView = null;

  function buildNav() {
    const nav = $('#nav');
    for (const [id, v] of Object.entries(VIEWS)) {
      nav.append(h('a', { href: `#/${id}`, 'data-view': id }, icon(v.icon), h('span', { text: v.title }), id === 'overview' ? null : h('span', { class: 'count' })));
    }
  }
  async function route() {
    const id = (location.hash.match(/^#\/([\w-]+)/) || [])[1];
    const name = VIEWS[id] ? id : 'overview';
    currentView = name;
    for (const a of document.querySelectorAll('#nav a')) {
      if (a.dataset.view === name) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
    $('#view-title').textContent = VIEWS[name].title;
    document.title = `${VIEWS[name].title} · Carmentis KMS`;
    const actions = $('#toolbar-actions');
    actions.replaceChildren();
    const root = h('div', { class: 'view' });
    $('#content').replaceChildren(root);
    try {
      await VIEWS[name].render(root, actions);
    } catch (e) {
      root.replaceChildren(h('div', { class: 'banner error', role: 'alert', text: e.message }));
    }
  }
  const rerender = () => route();

  // --- Overview
  async function renderOverview(root) {
    root.append(h('div', { class: 'grid stats' }, ...[1, 2, 3, 4].map(() => h('div', { class: 'card' }, h('div', { class: 'skeleton', style: 'width:60%' })))));
    const [o, userspaces] = await Promise.all([refreshOverview(), api('GET', '/api/userspaces')]);
    const stat = (value, name, view) =>
      h('button', { class: 'card stat', type: 'button', onclick: () => (location.hash = `#/${view}`) }, h('span', { class: 'value', text: value }), h('span', { class: 'name', text: name }));
    root.replaceChildren(
      h('div', { class: 'page-head' }, h('div', {}, h('h2', { class: 'large-title', text: 'Overview' }), h('p', { class: 'secondary', text: 'Keys, userspaces and plugins at a glance.' }))),
      h('div', { class: 'grid stats' }, stat(o.userspaces, 'Userspaces', 'userspaces'), stat(o.signingKeys, 'Signing keys', 'userspaces'), stat(o.plugins, 'Plugins installed', 'plugins'), stat(o.apiKeys, 'Active API keys', 'api-keys')),
      publicModeCard(o),
      h(
        'div',
        { class: 'card section' },
        h('div', { class: 'row between' }, h('h3', { class: 'h3', text: 'Recent userspaces' }), h('a', { href: '#/userspaces', text: 'See all' })),
        userspaces.length
          ? h(
              'ul',
              { class: 'list' },
              userspaces.slice(0, 5).map((u) =>
                h(
                  'li',
                  {},
                  h('div', { class: 'meta' }, h('div', { class: 'name truncate', text: u.label || 'Untitled userspace' }), h('div', { class: 'caption mono truncate', text: u.id })),
                  h('span', { class: 'caption', text: fmtDate(u.createdAt) }),
                  btn('Open', 'sm', () => openUserspace(u.id)),
                ),
              ),
            )
          : h('p', { class: 'secondary', text: 'No userspace yet.' }),
      ),
    );
  }

  function publicModeCard(o) {
    const sw = h('button', { class: 'switch', role: 'switch', type: 'button', 'aria-checked': String(o.publicCreationEnabled), 'aria-label': 'Public userspace creation' });
    const badge = h('span', {});
    const paint = (on) => {
      sw.setAttribute('aria-checked', String(on));
      badge.className = 'badge ' + (on ? 'ok' : '');
      badge.replaceChildren(h('span', { class: 'dot' }), on ? 'Open to everyone' : 'Administrators only');
    };
    paint(o.publicCreationEnabled);
    sw.addEventListener('click', async () => {
      const next = sw.getAttribute('aria-checked') !== 'true';
      paint(next); // optimistic, reverted on failure
      try {
        await api('PUT', '/api/admin/settings/public-mode', { enabled: next });
        toast(next ? 'Public creation enabled' : 'Public creation disabled');
      } catch (e) {
        paint(!next);
        toast(e.message, 'error');
      }
    });
    return h(
      'div',
      { class: 'card' },
      h(
        'div',
        { class: 'row between' },
        h('div', { class: 'grow' }, h('h3', { class: 'h3', text: 'Public userspace creation' }), h('p', { class: 'secondary', style: 'margin:4px 0 10px', text: 'Anyone can create a userspace by signing a one-time challenge with their own key. Rate limited. Administrators and API keys can always create userspaces.' }), badge),
        sw,
      ),
    );
  }

  // --- Userspaces
  async function renderUserspaces(root, actions) {
    actions.append(btn('New userspace', 'primary', () => newUserspaceSheet(), {}));
    actions.firstChild.prepend(icon('plus'));
    root.append(h('div', { class: 'card' }, h('div', { class: 'skeleton' })));
    const list = await api('GET', '/api/userspaces');
    refreshOverview().catch(() => {});
    const search = h('input', { class: 'input search', type: 'search', placeholder: 'Search', 'aria-label': 'Search userspaces' });
    const tableHost = h('div', {});
    const paint = () => {
      const q = search.value.trim().toLowerCase();
      const rows = list.filter((u) => !q || u.id.includes(q) || (u.label || '').toLowerCase().includes(q) || JSON.stringify(u.metadata).toLowerCase().includes(q));
      if (!list.length) {
        tableHost.replaceChildren(h('div', { class: 'card empty' }, h('div', { class: 'h3', text: 'No userspaces yet' }), h('div', { text: 'A userspace is required before any key can be created.' }), btn('Create your first userspace', 'primary', () => newUserspaceSheet())));
        return;
      }
      tableHost.replaceChildren(
        h(
          'div',
          { class: 'card table-card' },
          h(
            'table',
            { class: 'table' },
            h('thead', {}, h('tr', {}, ['Label', 'UUID', 'Created by', 'Created'].map((t) => h('th', { scope: 'col', text: t })))),
            h(
              'tbody',
              {},
              rows.map((u) =>
                h(
                  'tr',
                  { tabindex: '0', onclick: () => openUserspace(u.id), onkeydown: (e) => e.key === 'Enter' && openUserspace(u.id) },
                  h('td', { text: u.label || 'Untitled userspace', style: 'font-weight:550' }),
                  h('td', {}, h('code', { class: 'secondary', text: u.id.slice(0, 8) + '…' })),
                  h('td', {}, h('span', { class: 'badge' + (u.createdBy === 'public' ? ' accent' : ''), text: u.createdBy })),
                  h('td', { class: 'caption', text: fmtDate(u.createdAt) }),
                ),
              ),
            ),
          ),
          rows.length ? null : h('p', { class: 'empty', text: 'No match.' }),
        ),
      );
    };
    search.addEventListener('input', paint);
    root.replaceChildren(h('div', { class: 'page-head' }, h('div', {}, h('h2', { class: 'large-title', text: 'Userspaces' }), h('p', { class: 'secondary', text: 'Each userspace owns its access keys and signing keys.' })), list.length ? search : null), tableHost);
    paint();
  }

  function newUserspaceSheet() {
    const label = h('input', { class: 'input', maxlength: '200', placeholder: 'e.g. Acme production', autofocus: true });
    const pk = h('input', { class: 'input mono', placeholder: 'sig:secp256k1:pk:…', spellcheck: 'false', autocomplete: 'off' });
    const keyLabel = h('input', { class: 'input', maxlength: '200', placeholder: 'e.g. Alice’s Desk' });
    const meta = h('textarea', { class: 'textarea', placeholder: '{ "owner": "alice@example.com" }', spellcheck: 'false' });
    const fLabel = field('Label', label);
    const fPk = field('Access public key', pk, { required: true, hint: 'Authenticates the user for actions in this userspace. The server only keeps the public key.' });
    const fKeyLabel = field('Access key label', keyLabel);
    const fMeta = field('Free fields (JSON)', meta, { hint: 'Optional metadata to ease management.' });
    const banner = h('div', { class: 'banner error', role: 'alert', hidden: true });
    openSheet({
      title: 'New userspace',
      content: [banner, fLabel, fPk, fKeyLabel, fMeta],
      footer: (close) => {
        const create = btn('Create', 'primary', () =>
          busy(create, async () => {
            banner.hidden = true;
            let metadata;
            try {
              metadata = parseJsonObject(meta.value);
            } catch (e) {
              fMeta.setError(e.message === 'Must be a JSON object' ? e.message : 'Invalid JSON');
              return;
            }
            if (!pk.value.trim()) return fPk.setError('A public key is required');
            try {
              const u = await api('POST', '/api/userspaces', { label: label.value.trim(), metadata, accessKeys: [{ publicKey: pk.value.trim(), label: keyLabel.value.trim() }] });
              close();
              toast('Userspace created');
              await rerender();
              openUserspace(u.id);
            } catch (e) {
              banner.textContent = e.message;
              banner.hidden = false;
            }
          }),
        );
        return [btn('Cancel', '', close), create];
      },
    });
  }

  async function openUserspace(id) {
    let dirty = false;
    const container = h('div', { class: 'stack' }, h('div', { class: 'skeleton' }));
    const sheet = openSheet({ title: 'Userspace', content: container, drawer: true, onClose: () => dirty && rerender() });
    const mark = () => (dirty = true);
    async function load() {
      try {
        const [u, keys, plugins] = await Promise.all([api('GET', `/api/userspaces/${id}`), api('GET', `/api/userspaces/${id}/keys`), getPlugins()]);
        container.replaceChildren(...userspaceDetail(u, keys, plugins, { load, mark, close: sheet.close }));
      } catch (e) {
        container.replaceChildren(h('div', { class: 'banner error', role: 'alert', text: e.message }));
      }
    }
    await load();
  }

  function userspaceDetail(u, keys, plugins, ctx) {
    const label = h('input', { class: 'input', value: u.label, maxlength: '200' });
    const meta = h('textarea', { class: 'textarea', spellcheck: 'false' });
    meta.value = Object.keys(u.metadata || {}).length ? JSON.stringify(u.metadata, null, 2) : '';
    const fMeta = field('Free fields (JSON)', meta);
    const save = btn('Save changes', 'primary', () =>
      busy(save, async () => {
        let metadata;
        try {
          metadata = parseJsonObject(meta.value) ?? {};
        } catch {
          return fMeta.setError('Must be a valid JSON object');
        }
        try {
          await api('PATCH', `/api/userspaces/${u.id}`, { label: label.value.trim(), metadata });
          ctx.mark();
          toast('Saved');
        } catch (e) {
          toast(e.message, 'error');
        }
      }),
    );

    // access keys
    const newPk = h('input', { class: 'input mono', placeholder: 'sig:secp256k1:pk:…', spellcheck: 'false' });
    const newPkLabel = h('input', { class: 'input', placeholder: 'Label (optional)', maxlength: '200' });
    const fNewPk = field('Add an access key', newPk);
    const add = btn('Add', '', () =>
      busy(add, async () => {
        if (!newPk.value.trim()) return fNewPk.setError('A public key is required');
        try {
          await api('POST', `/api/userspaces/${u.id}/access-keys`, { publicKey: newPk.value.trim(), label: newPkLabel.value.trim() });
          ctx.mark();
          toast('Access key added');
          ctx.load();
        } catch (e) {
          fNewPk.setError(e.message);
        }
      }),
    );
    const accessList = h(
      'ul',
      { class: 'list' },
      u.accessKeys.map((k) =>
        h(
          'li',
          {},
          h('div', { class: 'meta' }, h('div', { class: 'name', text: k.label || 'Access key' }), h('div', { class: 'caption mono truncate', title: k.publicKey, text: k.publicKey })),
          h('button', { class: 'btn icon-btn quiet', type: 'button', 'aria-label': 'Copy public key', onclick: () => copy(k.publicKey) }, icon('copy')),
          h('button', {
            class: 'btn icon-btn danger', type: 'button', 'aria-label': 'Remove access key', disabled: u.accessKeys.length < 2, title: u.accessKeys.length < 2 ? 'A userspace must keep one access key' : 'Remove',
            onclick: async () => {
              if (!(await confirmSheet({ title: 'Remove access key?', message: 'This user will no longer be able to act in this userspace.', confirmLabel: 'Remove' }))) return;
              try {
                await api('DELETE', `/api/userspaces/${u.id}/access-keys/${k.id}`);
                ctx.mark();
                ctx.load();
              } catch (e) {
                toast(e.message, 'error');
              }
            },
          }, icon('trash')),
        ),
      ),
    );

    // signing keys
    const keyList = keys.length
      ? h(
          'ul',
          { class: 'list' },
          keys.map((k) =>
            h(
              'li',
              { style: 'align-items:flex-start' },
              h('div', { class: 'meta' }, h('div', { class: 'row wrap', style: 'gap:8px' }, h('span', { class: 'name', text: k.label || 'Signing key' }), h('span', { class: 'badge accent', text: k.pluginId }), (plugins.find((x) => x.id === k.pluginId)?.icon) ? h('img', { src: plugins.find((x) => x.id === k.pluginId).icon, alt: '', width: '18', height: '18', style: 'border-radius:4px' }) : null), h('div', { class: 'caption mono truncate', text: k.id }), h('details', { style: 'margin-top:8px' }, h('summary', { text: 'Public JWK' }), h('pre', { text: JSON.stringify(k.publicJwk, null, 2) }))),
              h('button', { class: 'btn icon-btn quiet', type: 'button', 'aria-label': 'Copy public JWK', onclick: () => copy(JSON.stringify(k.publicJwk)) }, icon('copy')),
              btn('Certificate…', 'sm', () => certificateSheet(u, k, ctx)),
              h('button', {
                class: 'btn icon-btn danger', type: 'button', 'aria-label': 'Delete signing key',
                onclick: async () => {
                  if (!(await confirmSheet({ title: 'Delete signing key?', message: 'The private key or access configuration is destroyed. This cannot be undone.', confirmLabel: 'Delete' }))) return;
                  try {
                    await api('DELETE', `/api/userspaces/${u.id}/keys/${k.id}`);
                    ctx.mark();
                    ctx.load();
                  } catch (e) {
                    toast(e.message, 'error');
                  }
                },
              }, icon('trash')),
            ),
          ),
        )
      : h('p', { class: 'secondary', text: 'No signing key yet.' });

    return [
      h('div', {}, h('h2', { class: 'h2', text: u.label || 'Untitled userspace' }), h('div', { class: 'row', style: 'margin-top:6px' }, h('code', { class: 'secondary truncate', text: u.id }), h('button', { class: 'btn icon-btn quiet', type: 'button', 'aria-label': 'Copy UUID', onclick: () => copy(u.id) }, icon('copy'))), h('p', { class: 'caption', style: 'margin:4px 0 0', text: `Created ${fmtDate(u.createdAt)} by ${u.createdBy}` })),
      h('div', { class: 'card' }, field('Label', label), fMeta, save),
      h('div', { class: 'card' }, h('h3', { class: 'h3', text: 'Access keys' }), h('p', { class: 'caption', style: 'margin:2px 0 8px', text: 'Public keys authenticating the users of this userspace.' }), accessList, h('div', { style: 'margin-top:12px' }, fNewPk, newPkLabel, h('div', { style: 'margin-top:10px' }, add))),
      h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h3', { class: 'h3', text: 'Signing keys' }), btn('New signing key', 'sm primary', () => newSigningKeySheet(u, plugins, ctx))), keyList),
      h('div', { class: 'card' }, h('h3', { class: 'h3', text: 'Delete userspace' }), h('p', { class: 'caption', text: 'Removes the userspace with all its access keys and signing keys.' }), btn('Delete userspace…', 'danger', async () => {
        if (!(await confirmSheet({ title: `Delete “${u.label || u.id.slice(0, 8)}”?`, message: 'All access keys and signing keys will be destroyed. This cannot be undone.', confirmLabel: 'Delete userspace' }))) return;
        try {
          await api('DELETE', `/api/userspaces/${u.id}`);
          ctx.mark();
          toast('Userspace deleted');
          ctx.close();
        } catch (e) {
          toast(e.message, 'error');
        }
      })),
    ];
  }

  // JSON Schema -> form
  function schemaForm(schema) {
    const props = schema && typeof schema.properties === 'object' ? schema.properties : {};
    const required = new Set(Array.isArray(schema?.required) ? schema.required : []);
    const box = h('div', {});
    const getters = [];
    const names = Object.keys(props);
    if (!names.length) {
      if (schema && schema.additionalProperties === false) {
        box.append(h('p', { class: 'secondary', text: 'This plugin needs no parameters.' }));
        getters.push(() => ({}));
      } else {
        const ta = h('textarea', { class: 'textarea', placeholder: '{}', spellcheck: 'false' });
        const f = field('Parameters (JSON)', ta);
        box.append(f);
        getters.push(() => {
          try {
            return parseJsonObject(ta.value) ?? {};
          } catch {
            f.setError('Must be a valid JSON object');
            throw new Error('invalid');
          }
        });
      }
    }
    for (const name of names) {
      const def = props[name] || {};
      const isReq = required.has(name);
      const title = def.title || name;
      let control;
      let get;
      if (Array.isArray(def.enum)) {
        control = h('select', { class: 'select' }, !isReq && def.default === undefined ? h('option', { value: '', text: '—' }) : null, def.enum.map((v) => h('option', { value: String(v), text: String(v), selected: v === def.default })));
        get = () => (control.value === '' ? undefined : control.value);
      } else if (def.type === 'boolean') {
        control = h('input', { type: 'checkbox', style: 'width:20px;height:20px', checked: def.default === true });
        get = () => control.checked;
      } else if (def.type === 'integer' || def.type === 'number') {
        control = h('input', { class: 'input', type: 'number', step: def.type === 'integer' ? '1' : 'any', min: def.minimum, max: def.maximum, value: def.default ?? '' });
        get = () => (control.value === '' ? undefined : Number(control.value));
      } else if (def.type === 'string' || def.type === undefined) {
        const secret = def.writeOnly || def.format === 'password';
        control = h('input', { class: 'input', type: secret ? 'password' : 'text', autocomplete: 'off', spellcheck: 'false', value: def.default ?? '', minlength: def.minLength, maxlength: def.maxLength });
        get = () => (control.value === '' ? undefined : control.value);
      } else {
        control = h('textarea', { class: 'textarea', spellcheck: 'false', placeholder: def.type === 'array' ? '[]' : '{}' });
        get = () => {
          if (!control.value.trim()) return undefined;
          try {
            return JSON.parse(control.value);
          } catch {
            f.setError('Invalid JSON');
            throw new Error('invalid');
          }
        };
      }
      const f = field(title, control, { required: isReq, hint: def.description });
      box.append(f);
      getters.push((out) => {
        const v = get();
        if (v === undefined && isReq) {
          f.setError(`${title} is required`);
          throw new Error('invalid');
        }
        if (v !== undefined) out[name] = v;
      });
    }
    return {
      node: box,
      get() {
        const out = {};
        for (const g of getters) {
          const r = g(out);
          if (r && typeof r === 'object') Object.assign(out, r);
        }
        return out;
      },
    };
  }

  // Self-signed X.509 certificate and CSR for one key (both computed by the key's plugin).
  async function certificateSheet(u, k, ctx) {
    const base = `/api/userspaces/${u.id}/keys/${k.id}`;
    const subject = h('input', { class: 'input', maxlength: '500', placeholder: 'CN=My key, O=Acme', value: k.label ? `CN=${k.label}` : '' });
    const san = h('input', { class: 'input', placeholder: 'example.org, www.example.org (optional)' });
    const days = h('input', { class: 'input', type: 'number', min: '1', max: '3650', value: '365' });
    const banner = h('div', { class: 'banner error', role: 'alert', hidden: true });
    const chainHost = h('div', {});
    const csrHost = h('div', {});
    const support = h('p', { class: 'caption', text: 'Checking what this key supports…' });
    let methods = null;

    const pem = (title, text) => h('div', { style: 'margin-top:12px' }, h('div', { class: 'row between' }, h('div', { class: 'eyebrow', text: title }), h('button', { class: 'btn icon-btn quiet', type: 'button', 'aria-label': `Copy ${title}`, onclick: () => copy(text) }, icon('copy'))), h('pre', { text }));
    const showChain = (chain) => chainHost.replaceChildren(...(chain?.length ? chain.map((c, i) => pem(i === 0 ? 'Certificate (leaf)' : `Chain ${i}`, c)) : [h('p', { class: 'secondary', text: 'No certificate attached yet.' })]));
    const names = () => san.value.split(',').map((x) => x.trim()).filter(Boolean);
    const params = () => ({ subject: subject.value.trim(), ...(names().length ? { san: names() } : {}) });

    api('GET', `${base}/certificates`).then((r) => showChain(r.chain)).catch(() => showChain(null));
    api('GET', `${base}/capabilities`)
      .then((r) => {
        methods = r.capabilities.map((c) => c.method);
        const ok = [methods.includes('cert/create-self-signed') && 'self-signed certificate', methods.includes('cert/csr') && 'CSR'].filter(Boolean);
        support.textContent = ok.length ? `This key's plugin can generate: ${ok.join(', ')}.` : 'This key’s plugin cannot generate certificates or CSRs.';
      })
      .catch((e) => (support.textContent = `Could not query the plugin: ${e.message}`));

    openSheet({
      title: `Certificate · ${k.label || 'Signing key'}`,
      content: [support, banner, field('Subject (distinguished name)', subject), field('DNS names (comma separated)', san), field('Validity (days, self-signed only)', days), h('div', { class: 'eyebrow', style: 'margin-top:8px', text: 'Attached certificate' }), chainHost, csrHost],
      footer: (close) => {
        const run = (button, fn) =>
          busy(button, async () => {
            banner.hidden = true;
            if (!subject.value.trim()) {
              banner.textContent = 'A subject is required.';
              banner.hidden = false;
              return;
            }
            try {
              await fn();
            } catch (e) {
              banner.textContent = e.message;
              banner.hidden = false;
            }
          });
        const selfSigned = btn('Generate self-signed', 'primary', () =>
          run(selfSigned, async () => {
            const r = await api('POST', `${base}/certificates`, { mode: 'self-signed', params: { ...params(), validityDays: Number(days.value) || 365 } });
            showChain(r.chain);
            k.certificates = r.chain;
            toast('Self-signed certificate attached');
          }),
        );
        const csr = btn('Generate CSR', '', () =>
          run(csr, async () => {
            const r = await api('POST', `${base}/csr`, { params: params() });
            csrHost.replaceChildren(pem('Certificate signing request', r.csr));
          }),
        );
        return [btn('Close', '', close), csr, selfSigned];
      },
    });
  }

  function newSigningKeySheet(u, plugins, ctx) {
    const select = h('select', { class: 'select' }, plugins.map((p) => h('option', { value: p.id, text: `${p.name} (${p.id})` })));
    const desc = h('p', { class: 'caption', style: 'margin:-8px 0 16px' });
    const label = h('input', { class: 'input', maxlength: '200', placeholder: 'e.g. Document signing' });
    const paramsHost = h('div', {});
    const banner = h('div', { class: 'banner error', role: 'alert', hidden: true });
    let form;
    const mount = () => {
      const p = plugins.find((x) => x.id === select.value);
      desc.textContent = p?.description || '';
      form = schemaForm(p?.capabilities?.find((c) => c.method === 'key/create')?.params);
      paramsHost.replaceChildren(h('div', { class: 'eyebrow', text: 'Key parameters' }), form.node);
    };
    select.addEventListener('change', mount);
    mount();
    openSheet({
      title: 'New signing key',
      content: [banner, field('Plugin', select), desc, field('Label', label), paramsHost],
      footer: (close) => {
        const create = btn('Create key', 'primary', () =>
          busy(create, async () => {
            banner.hidden = true;
            let params;
            try {
              params = form.get();
            } catch {
              return;
            }
            try {
              await api('POST', `/api/userspaces/${u.id}/keys`, { pluginId: select.value, label: label.value.trim(), params });
              close();
              toast('Signing key created');
              ctx.mark();
              ctx.load();
            } catch (e) {
              banner.textContent = e.message;
              banner.hidden = false;
            }
          }),
        );
        return [btn('Cancel', '', close), create];
      },
    });
  }

  // --- Plugins
  async function renderPlugins(root, actions) {
    root.append(h('div', { class: 'card' }, h('div', { class: 'skeleton' })));
    const [installed, catalog] = await Promise.all([api('GET', '/api/plugins'), api('GET', '/api/admin/plugins/catalog')]);
    state.plugins = installed;
    refreshOverview().catch(() => {});
    const reload = () => {
      state.plugins = null;
      return route();
    };
    const fileInput = h('input', { type: 'file', accept: '.tgz,.tar.gz,application/gzip', hidden: true });
    const upload = async (file) => {
      if (!file) return;
      const fd = new FormData();
      fd.append('archive', file);
      try {
        const p = await api('POST', '/api/admin/plugins/upload', fd, true);
        toast(`Installed ${p.name}`);
        reload();
      } catch (e) {
        toast(e.message, 'error');
      }
    };
    fileInput.addEventListener('change', () => upload(fileInput.files[0]));
    const drop = h('div', { class: 'dropzone', tabindex: '0', role: 'button', onclick: () => fileInput.click(), onkeydown: (e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), fileInput.click()) }, h('strong', { text: 'Install a plugin from an archive' }), h('span', { class: 'caption', text: 'Drop a .tgz here (from npm pack) or click to browse' }), fileInput);
    drop.addEventListener('dragover', (e) => (e.preventDefault(), drop.classList.add('over')));
    drop.addEventListener('dragleave', () => drop.classList.remove('over'));
    drop.addEventListener('drop', (e) => {
      e.preventDefault();
      drop.classList.remove('over');
      upload(e.dataTransfer.files[0]);
    });

    const pluginCard = (p, actionsNode) =>
      h(
        'div',
        { class: 'card' },
        h('div', { class: 'row between wrap' }, h('div', { class: 'row', style: 'gap:10px' }, p.icon ? h('img', { src: p.icon, alt: '', width: '28', height: '28', style: 'border-radius:7px;flex:none' }) : null, h('h3', { class: 'h3', text: p.name })), h('span', { class: 'row', style: 'gap:6px' }, p.builtin ? h('span', { class: 'badge ok', text: 'Built-in' }) : null, p.version ? h('span', { class: 'badge', text: `v${p.version}` }) : null)),
        h('div', { class: 'caption mono', text: p.id }),
        h('p', { class: 'secondary', style: 'margin:8px 0 12px', text: p.description || 'No description.' }),
        Array.isArray(p.capabilities)
          ? h('div', { class: 'stack', style: 'gap:6px' }, p.capabilities.map((c) => (c.params
              ? h('details', {}, h('summary', {}, h('span', { class: 'badge mono', text: c.method }), c.description ? h('span', { class: 'caption', style: 'margin-left:8px', text: c.description }) : null), h('pre', { text: JSON.stringify(c.params, null, 2) }))
              : h('div', {}, h('span', { class: 'badge mono', text: c.method }), c.description ? h('span', { class: 'caption', style: 'margin-left:8px', text: c.description }) : null))))
          : p.capabilities === null ? h('p', { class: 'caption', text: 'Capabilities unavailable (the plugin could not be queried).' }) : null,
        actionsNode ? h('div', { style: 'margin-top:12px' }, actionsNode) : null,
      );

    const available = catalog.filter((c) => !c.installed);
    root.replaceChildren(
      h('div', { class: 'page-head' }, h('div', {}, h('h2', { class: 'large-title', text: 'Plugins' }), h('p', { class: 'secondary', text: 'Plugins create or connect signing keys. External plugins run in an isolated process.' }))),
      h('h3', { class: 'h3', style: 'margin-bottom:12px', text: 'Installed' }),
      h('div', { class: 'grid', style: 'grid-template-columns:repeat(auto-fill,minmax(320px,1fr))' }, installed.map((p) =>
        pluginCard(p, p.builtin ? null : btn('Uninstall', 'danger sm', async () => {
          if (!(await confirmSheet({ title: `Uninstall ${p.name}?`, message: 'Keys already created with this plugin must be deleted first.', confirmLabel: 'Uninstall' }))) return;
          try {
            await api('DELETE', `/api/admin/plugins/${p.id}`);
            toast('Plugin uninstalled');
            reload();
          } catch (e) {
            toast(e.message, 'error');
          }
        })),
      )),
      h('div', { class: 'section' }, h('h3', { class: 'h3', style: 'margin-bottom:12px', text: 'Catalog' }), available.length
        ? h('div', { class: 'grid', style: 'grid-template-columns:repeat(auto-fill,minmax(320px,1fr))' }, available.map((p) => {
            const b = btn('Install', 'primary sm', () => busy(b, async () => {
              try {
                await api('POST', `/api/admin/plugins/${p.id}/install`);
                toast(`Installed ${p.name}`);
                reload();
              } catch (e) {
                toast(e.message, 'error');
              }
            }));
            return pluginCard(p, b);
          }))
        : h('p', { class: 'secondary', text: 'Every catalog plugin is installed.' })),
      h('div', { class: 'section' }, drop),
    );
  }

  // --- API keys
  async function renderApiKeys(root, actions) {
    actions.append(btn('New API key', 'primary', () => newApiKeySheet()));
    actions.firstChild.prepend(icon('plus'));
    root.append(h('div', { class: 'card' }, h('div', { class: 'skeleton' })));
    const keys = await api('GET', '/api/admin/api-keys');
    refreshOverview().catch(() => {});
    root.replaceChildren(
      h('div', { class: 'page-head' }, h('div', {}, h('h2', { class: 'large-title', text: 'API keys' }), h('p', { class: 'secondary', text: 'Programmatic access to manage userspaces. API keys cannot reach plugins, API keys or settings.' }))),
      keys.length
        ? h('div', { class: 'card table-card' }, h('table', { class: 'table', style: 'cursor:default' }, h('thead', {}, h('tr', {}, ['Label', 'Created', 'Status', ''].map((t) => h('th', { scope: 'col', text: t })))), h('tbody', {}, keys.map((k) => h('tr', { style: 'cursor:default' }, h('td', { text: k.label, style: 'font-weight:550' }), h('td', { class: 'caption', text: fmtDate(k.createdAt) }), h('td', {}, h('span', { class: 'badge ' + (k.revokedAt ? 'danger' : 'ok') }, h('span', { class: 'dot' }), k.revokedAt ? 'Revoked' : 'Active')), h('td', { style: 'text-align:right' }, k.revokedAt ? null : btn('Revoke', 'danger sm', async () => {
            if (!(await confirmSheet({ title: `Revoke “${k.label}”?`, message: 'Clients using this key will immediately lose access.', confirmLabel: 'Revoke' }))) return;
            try {
              await api('DELETE', `/api/admin/api-keys/${k.id}`);
              toast('API key revoked');
              route();
            } catch (e) {
              toast(e.message, 'error');
            }
          })))))))
        : h('div', { class: 'card empty' }, h('div', { class: 'h3', text: 'No API keys' }), h('div', { text: 'Create one to manage userspaces from your own backend.' }), btn('Create an API key', 'primary', () => newApiKeySheet())),
    );
  }

  function newApiKeySheet() {
    const label = h('input', { class: 'input', maxlength: '200', placeholder: 'e.g. Provisioning backend', autofocus: true });
    const fLabel = field('Label', label, { required: true, hint: 'Helps you recognise the key later.' });
    const sheet = openSheet({
      title: 'New API key',
      content: fLabel,
      footer: (close) => {
        const create = btn('Generate', 'primary', () =>
          busy(create, async () => {
            if (!label.value.trim()) return fLabel.setError('A label is required');
            try {
              const { key } = await api('POST', '/api/admin/api-keys', { label: label.value.trim() });
              sheet.body.replaceChildren(
                h('div', { class: 'banner ok', text: 'Copy this key now. For your security it will not be shown again.' }),
                h('div', { class: 'secret-box' }, h('code', { text: key }), btn('Copy', 'sm', () => copy(key))),
                h('p', { class: 'eyebrow', style: 'margin-top:20px', text: 'Usage' }),
                h('pre', { class: 'secret-box', style: 'white-space:pre-wrap;word-break:break-all', text: `curl -H "x-api-key: ${key}" ${location.origin}/api/userspaces` }),
              );
              create.closest('.sheet-foot').replaceChildren(btn('Done', 'primary', close));
              route();
            } catch (e) {
              fLabel.setError(e.message);
            }
          }),
        );
        return [btn('Cancel', '', close), create];
      },
    });
    label.addEventListener('keydown', (e) => e.key === 'Enter' && sheet.dlg.querySelector('.btn.primary')?.click());
  }

  // ---------- boot ----------
  $('#signout').addEventListener('click', async () => {
    await fetch('/admin/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
    location.href = '/admin/login';
  });
  buildNav();
  addEventListener('hashchange', route);
  refreshOverview().catch(() => {});
  route();
})();
