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
    wallet: 'M4 7.5A2.5 2.5 0 0 1 6.5 5H18v3M4 7.5V18a1.5 1.5 0 0 0 1.5 1.5H20V8H6.5A2.5 2.5 0 0 1 4 7.5ZM16 13.75h.01',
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
    const counts = { wallets: state.overview.wallets, plugins: state.overview.plugins, 'api-keys': state.overview.apiKeys };
    for (const [id, n] of Object.entries(counts)) {
      const c = $(`#nav a[data-view="${id}"] .count`);
      if (c) c.textContent = n;
    }
    return state.overview;
  }

  // ---------- views ----------
  const VIEWS = {
    overview: { title: 'Overview', icon: 'overview', render: renderOverview },
    wallets: { title: 'Wallets', icon: 'wallet', render: renderWallets },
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
    root.append(h('div', { class: 'grid stats' }, ...[1, 2, 3].map(() => h('div', { class: 'card' }, h('div', { class: 'skeleton', style: 'width:60%' })))));
    const [o, wallets] = await Promise.all([refreshOverview(), api('GET', '/api/manage/wallets')]);
    const stat = (value, name, view) =>
      h('button', { class: 'card stat', type: 'button', onclick: () => (location.hash = `#/${view}`) }, h('span', { class: 'value', text: value }), h('span', { class: 'name', text: name }));
    root.replaceChildren(
      h('div', { class: 'page-head' }, h('div', {}, h('h2', { class: 'large-title', text: 'Overview' }), h('p', { class: 'secondary', text: 'Wallets and plugins at a glance.' }))),
      h('div', { class: 'grid stats' }, stat(o.wallets, 'Wallets', 'wallets'), stat(o.plugins, 'Plugins installed', 'plugins'), stat(o.apiKeys, 'Active API keys', 'api-keys')),
      publicModeCard(o, await getPlugins().catch(() => [])),
      h(
        'div',
        { class: 'card section' },
        h('div', { class: 'row between' }, h('h3', { class: 'h3', text: 'Recent wallets' }), h('a', { href: '#/wallets', text: 'See all' })),
        wallets.length
          ? h(
              'ul',
              { class: 'list' },
              wallets.slice(0, 5).map((w) =>
                h(
                  'li',
                  {},
                  h('div', { class: 'meta' }, h('div', { class: 'name truncate', text: w.label || 'Untitled wallet' }), h('div', { class: 'caption mono truncate', text: w.id })),
                  h('span', { class: 'caption', text: fmtDate(w.createdAt) }),
                  btn('Open', 'sm', () => openWallet(w.id)),
                ),
              ),
            )
          : h('p', { class: 'secondary', text: 'No wallet yet.' }),
      ),
    );
  }

  function publicModeCard(o, plugins) {
    const sw = h('button', { class: 'switch', role: 'switch', type: 'button', 'aria-checked': String(o.publicCreationEnabled), 'aria-label': 'Public wallet creation' });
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
        h('div', { class: 'grow' }, h('h3', { class: 'h3', text: 'Public wallet creation' }), h('p', { class: 'secondary', style: 'margin:4px 0 10px', text: 'Anyone can create a wallet with a request signed by their own key, which becomes the wallet’s admin key. Rate limited. Administrators and API keys can always create wallets, with any plugin.' }), badge),
        sw,
      ),
      publicPluginsPicker(o.publicPlugins || [], plugins),
    );
  }

  /** Checkboxes choosing the plugins the public may create wallets with. Saved on each change. */
  function publicPluginsPicker(selected, plugins) {
    const open = new Set(selected);
    const boxes = plugins.map((p) => {
      const box = h('input', { type: 'checkbox', style: 'width:18px;height:18px', checked: open.has(p.id), 'aria-label': `Open ${p.name} to the public` });
      box.addEventListener('change', async () => {
        const next = boxes.filter((b) => b.box.checked).map((b) => b.id);
        box.disabled = true;
        try {
          const res = await api('PUT', '/api/admin/settings/public-plugins', { pluginIds: next });
          state.plugins = null; // the `public` flag of GET /api/plugins changed
          toast(box.checked ? `${p.name} open to the public` : `${p.name} closed to the public`);
          for (const b of boxes) b.box.checked = res.publicPlugins.includes(b.id);
        } catch (e) {
          box.checked = !box.checked;
          toast(e.message, 'error');
        } finally {
          box.disabled = false;
        }
      });
      return { id: p.id, box, row: h('label', { class: 'row', style: 'gap:10px;padding:6px 0;cursor:pointer' }, box, h('span', { text: p.name }), h('code', { class: 'caption', text: p.id })) };
    });
    return h(
      'div',
      { style: 'margin-top:16px;border-top:1px solid var(--separator, rgba(127,127,127,.2));padding-top:12px' },
      h('div', { class: 'eyebrow', text: 'Plugins open to the public' }),
      h('p', { class: 'caption', style: 'margin:2px 0 6px', text: 'Public requests can only create wallets with the plugins checked here.' }),
      boxes.length ? boxes.map((b) => b.row) : h('p', { class: 'secondary', text: 'No plugin installed.' }),
    );
  }

  /** Shows a wallet API key once, in place of a sheet's content. */
  function showWalletApiKey(sheet, walletId, apiKey, footerButton, close) {
    sheet.body.replaceChildren(
      h('div', { class: 'banner ok', text: 'Hand this wallet API key over to its owner now. It will not be shown again.' }),
      h('div', { class: 'secret-box' }, h('code', { text: apiKey }), btn('Copy', 'sm', () => copy(apiKey))),
      h('p', { class: 'eyebrow', style: 'margin-top:20px', text: 'Usage' }),
      h('pre', { class: 'secret-box', style: 'white-space:pre-wrap;word-break:break-all', text: `curl -X POST -H "x-api-key: ${apiKey}" -H "content-type: application/json" \\\n  -d '{"payload":{"hello":"world"},"context":{"purpose":"test"}}' \\\n  ${location.origin}/api/wallets/${walletId}/sign/json` }),
    );
    footerButton.closest('.sheet-foot').replaceChildren(btn('Done', 'primary', close));
  }

  // --- Wallets
  async function renderWallets(root, actions) {
    actions.append(btn('New wallet', 'primary', () => newWalletSheet(), {}));
    actions.firstChild.prepend(icon('plus'));
    root.append(h('div', { class: 'card' }, h('div', { class: 'skeleton' })));
    const list = await api('GET', '/api/manage/wallets');
    refreshOverview().catch(() => {});
    const search = h('input', { class: 'input search', type: 'search', placeholder: 'Search', 'aria-label': 'Search wallets' });
    const tableHost = h('div', {});
    const paint = () => {
      const q = search.value.trim().toLowerCase();
      const rows = list.filter((w) => !q || w.id.includes(q) || (w.label || '').toLowerCase().includes(q) || (w.adminPublicKey || '').toLowerCase().includes(q) || w.pluginId.includes(q));
      if (!list.length) {
        tableHost.replaceChildren(h('div', { class: 'card empty' }, h('div', { class: 'h3', text: 'No wallets yet' }), h('div', { text: 'A wallet holds one signing key and one actor seed, administered by a public key.' }), btn('Create the first wallet', 'primary', () => newWalletSheet())));
        return;
      }
      tableHost.replaceChildren(
        h(
          'div',
          { class: 'card table-card' },
          h(
            'table',
            { class: 'table' },
            h('thead', {}, h('tr', {}, ['Label', 'UUID', 'Plugin', 'Admin key', 'Created by', 'Created'].map((t) => h('th', { scope: 'col', text: t })))),
            h(
              'tbody',
              {},
              rows.map((w) =>
                h(
                  'tr',
                  { tabindex: '0', onclick: () => openWallet(w.id), onkeydown: (e) => e.key === 'Enter' && openWallet(w.id) },
                  h('td', { text: w.label || 'Untitled wallet', style: 'font-weight:550' }),
                  h('td', {}, h('code', { class: 'secondary', text: w.id.slice(0, 8) + '…' })),
                  h('td', {}, h('span', { class: 'badge accent', text: w.pluginId })),
                  h('td', {}, w.adminPublicKey ? h('code', { class: 'secondary', title: w.adminPublicKey, text: shortKey(w.adminPublicKey) }) : h('span', { class: 'secondary', text: 'None' })),
                  h('td', {}, h('span', { class: 'badge' + (w.createdBy === 'public' ? ' accent' : ''), text: w.createdBy })),
                  h('td', { class: 'caption', text: fmtDate(w.createdAt) }),
                ),
              ),
            ),
          ),
          rows.length ? null : h('p', { class: 'empty', text: 'No match.' }),
        ),
      );
    };
    search.addEventListener('input', paint);
    root.replaceChildren(h('div', { class: 'page-head' }, h('div', {}, h('h2', { class: 'large-title', text: 'Wallets' }), h('p', { class: 'secondary', text: 'Each wallet owns a signing key (generated by a plugin), an actor seed and an API key. Its admin key administers it with signed requests.' })), list.length ? search : null), tableHost);
    paint();
  }

  async function newWalletSheet() {
    const plugins = await getPlugins().catch((e) => (toast(e.message, 'error'), null));
    if (!plugins) return;
    const pk = h('input', { class: 'input mono', placeholder: 'sig:secp256k1:pk:…', spellcheck: 'false', autocomplete: 'off', autofocus: true });
    const label = h('input', { class: 'input', maxlength: '200', placeholder: 'e.g. Invoices' });
    const select = h('select', { class: 'select' }, plugins.map((p) => h('option', { value: p.id, text: `${p.name} (${p.id})` })));
    const desc = h('p', { class: 'caption', style: 'margin:-8px 0 16px' });
    const paramsHost = h('div', {});
    const banner = h('div', { class: 'banner error', role: 'alert', hidden: true });
    const fPk = field('Admin public key', pk, { hint: 'Optional. The owner’s key: it administers the wallet with signed requests. The server only keeps the public key.' });
    let form;
    const mount = () => {
      const p = plugins.find((x) => x.id === select.value);
      desc.textContent = p?.description || '';
      form = schemaForm(p?.capabilities?.find((c) => c.method === 'key/create')?.params);
      paramsHost.replaceChildren(h('div', { class: 'eyebrow', text: 'Key parameters' }), form.node);
    };
    select.addEventListener('change', mount);
    mount();
    const sheet = openSheet({
      title: 'New wallet',
      content: [banner, fPk, field('Label', label), field('Plugin', select), desc, paramsHost],
      footer: (close) => {
        const create = btn('Create wallet', 'primary', () =>
          busy(create, async () => {
            banner.hidden = true;
            let params;
            try {
              params = form.get();
            } catch {
              return;
            }
            try {
              const w = await api('POST', '/api/manage/wallets', { adminPublicKey: pk.value.trim() || undefined, label: label.value.trim(), pluginId: select.value, params });
              toast('Wallet created');
              showWalletApiKey(sheet, w.id, w.apiKey, create, close);
              rerender();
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

  async function openWallet(id) {
    let dirty = false;
    const container = h('div', { class: 'stack' }, h('div', { class: 'skeleton' }));
    const sheet = openSheet({ title: 'Wallet', content: container, drawer: true, onClose: () => dirty && rerender() });
    const mark = () => (dirty = true);
    async function load() {
      try {
        const [w, plugins] = await Promise.all([api('GET', `/api/manage/wallets/${id}`), getPlugins()]);
        container.replaceChildren(...walletDetail(w, plugins, { load, mark, close: sheet.close }));
      } catch (e) {
        container.replaceChildren(h('div', { class: 'banner error', role: 'alert', text: e.message }));
      }
    }
    await load();
  }

  function walletDetail(w, plugins, ctx) {
    const plugin = plugins.find((x) => x.id === w.pluginId);
    const pem = (title, text) => h('div', { style: 'margin-top:12px' }, h('div', { class: 'row between' }, h('div', { class: 'eyebrow', text: title }), h('button', { class: 'btn icon-btn quiet', type: 'button', 'aria-label': `Copy ${title}`, onclick: () => copy(text) }, icon('copy'))), h('pre', { text }));

    // admin key
    const newPk = h('input', { class: 'input mono', placeholder: 'sig:secp256k1:pk:…', spellcheck: 'false' });
    const fNewPk = field('New admin public key', newPk, { hint: 'The current admin key loses every right on this wallet at once.' });
    const change = btn('Change admin key', '', () =>
      busy(change, async () => {
        if (!newPk.value.trim()) return fNewPk.setError('A public key is required');
        if (!(await confirmSheet({ title: 'Change the admin key?', message: 'The current admin key will no longer be able to administer this wallet.', confirmLabel: 'Change' }))) return;
        try {
          await api('PUT', `/api/manage/wallets/${w.id}/admin-key`, { publicKey: newPk.value.trim() });
          ctx.mark();
          toast('Admin key changed');
          ctx.load();
        } catch (e) {
          fNewPk.setError(e.message);
        }
      }),
    );

    const rotate = async () => {
      if (!(await confirmSheet({ title: 'Regenerate the API key?', message: 'Clients using the current wallet API key will immediately lose access.', confirmLabel: 'Regenerate' }))) return;
      try {
        const { apiKey } = await api('POST', `/api/manage/wallets/${w.id}/api-key`);
        const sheet = openSheet({ title: 'New wallet API key', content: h('div', {}), footer: (close) => [btn('Done', 'primary', close)] });
        sheet.body.replaceChildren(
          h('div', { class: 'banner ok', text: 'Hand this wallet API key over to its owner now. It will not be shown again.' }),
          h('div', { class: 'secret-box' }, h('code', { text: apiKey }), btn('Copy', 'sm', () => copy(apiKey))),
        );
      } catch (e) {
        toast(e.message, 'error');
      }
    };

    return [
      h('div', {}, h('div', { class: 'row wrap', style: 'gap:8px' }, h('h2', { class: 'h2', text: w.label || 'Untitled wallet' }), h('span', { class: 'badge accent', text: w.pluginId }), plugin?.icon ? h('img', { src: plugin.icon, alt: '', width: '18', height: '18', style: 'border-radius:4px' }) : null), h('div', { class: 'row', style: 'margin-top:6px' }, h('code', { class: 'secondary truncate', text: w.id }), h('button', { class: 'btn icon-btn quiet', type: 'button', 'aria-label': 'Copy UUID', onclick: () => copy(w.id) }, icon('copy'))), h('p', { class: 'caption', style: 'margin:4px 0 0', text: `Created ${fmtDate(w.createdAt)} by ${w.createdBy}` })),
      h('div', { class: 'card' }, h('h3', { class: 'h3', text: 'Public key' }), h('p', { class: 'caption', style: 'margin:2px 0 8px' }, 'Public, also at ', h('code', { text: `/api/wallets/${w.id}/public-key` }), '.'), h('div', { class: 'row between' }, h('div', { class: 'eyebrow', text: 'JWK' }), h('button', { class: 'btn icon-btn quiet', type: 'button', 'aria-label': 'Copy public JWK', onclick: () => copy(JSON.stringify(w.publicJwk)) }, icon('copy'))), h('pre', { text: JSON.stringify(w.publicJwk, null, 2) })),
      h('div', { class: 'card' }, h('h3', { class: 'h3', text: 'Certificate' }), w.certificates?.length ? w.certificates.map((c, i) => pem(i === 0 ? 'Certificate (leaf)' : `Chain ${i}`, c)) : h('p', { class: 'secondary', text: 'No certificate attached. The wallet owner manages certificates with the wallet API key.' })),
      h('div', { class: 'card' }, h('h3', { class: 'h3', text: 'Admin key' }), (w.adminPublicKey ? h('div', { class: 'row', style: 'margin:4px 0 12px' }, h('code', { class: 'secondary truncate', title: w.adminPublicKey, text: w.adminPublicKey }), h('button', { class: 'btn icon-btn quiet', type: 'button', 'aria-label': 'Copy admin key', onclick: () => copy(w.adminPublicKey) }, icon('copy'))) : h('p', { class: 'caption', text: 'No admin key: this wallet cannot be administered with signed requests.' })), fNewPk, change),
      h('div', { class: 'card' }, h('h3', { class: 'h3', text: 'Wallet API key' }), h('p', { class: 'caption', text: 'Used to sign with this wallet. Only its hash is stored: a lost key can only be regenerated.' }), btn('Regenerate API key…', '', rotate)),
      h('div', { class: 'card' }, h('h3', { class: 'h3', text: 'Delete wallet' }), h('p', { class: 'caption', text: 'Destroys the private key (or access configuration), the actor seed and the API key.' }), btn('Delete wallet…', 'danger', async () => {
        if (!(await confirmSheet({ title: `Delete “${w.label || w.id.slice(0, 8)}”?`, message: 'The private key and the actor seed will be destroyed. This cannot be undone.', confirmLabel: 'Delete wallet' }))) return;
        try {
          await api('DELETE', `/api/manage/wallets/${w.id}`);
          ctx.mark();
          toast('Wallet deleted');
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
          : null,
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
      h('div', { class: 'page-head' }, h('div', {}, h('h2', { class: 'large-title', text: 'API keys' }), h('p', { class: 'secondary', text: 'Programmatic access to manage wallets (create, change admin key, regenerate API key, delete). API keys never sign and cannot reach plugins, API keys or settings.' }))),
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
        : h('div', { class: 'card empty' }, h('div', { class: 'h3', text: 'No API keys' }), h('div', { text: 'Create one to manage wallets from your own backend.' }), btn('Create an API key', 'primary', () => newApiKeySheet())),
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
                h('pre', { class: 'secret-box', style: 'white-space:pre-wrap;word-break:break-all', text: `curl -H "x-api-key: ${key}" ${location.origin}/api/manage/wallets` }),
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
