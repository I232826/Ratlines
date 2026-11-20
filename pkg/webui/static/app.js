'use strict';

const App = {
  token: sessionStorage.getItem('ratlines_token') || '',
  data: {},
  pollTimer: null,
  eventSource: null,

  async api(path, opts = {}) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.token) headers['Authorization'] = 'Bearer ' + this.token;
    const resp = await fetch(path, { ...opts, headers });
    if (resp.status === 401) {
      this.logout();
      throw new Error('unauthorized');
    }
    if (!resp.ok) throw new Error(await resp.text());
    if (resp.status === 200 || resp.status === 201) {
      const ct = resp.headers.get('content-type') || '';
      if (ct.includes('json')) return resp.json();
    }
    return null;
  },

  login(token) {
    this.token = token;
    sessionStorage.setItem('ratlines_token', token);
  },

  logout() {
    this.token = '';
    sessionStorage.removeItem('ratlines_token');
    this.stopLive();
    location.hash = '#/login';
    this.render();
  },

  stopLive() {
    if (this.pollTimer) { clearInterval(this.pollTimer); this.pollTimer = null; }
    if (this.eventSource) { this.eventSource.close(); this.eventSource = null; }
  },

  connectSSE(onEvent) {
    if (this.eventSource) this.eventSource.close();
    const url = '/v1/admin/events?token=' + encodeURIComponent(this.token);
    const es = new EventSource(url);
    ['announce', 'revoke', 'device_add', 'device_remove', 'quarantine', 'restore', 'hard_revoke'].forEach(type => {
      es.addEventListener(type, e => onEvent(type, JSON.parse(e.data)));
    });
    es.onerror = () => {
      es.close();
      this.eventSource = null;
    };
    this.eventSource = es;
  },

  el(tag, attrs, ...children) {
    const e = document.createElement(tag);
    if (attrs) Object.entries(attrs).forEach(([k, v]) => {
      if (k === 'className') e.className = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2).toLowerCase(), v);
      else e.setAttribute(k, v);
    });
    children.flat().forEach(c => {
      if (c == null) return;
      e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    });
    return e;
  },

  mount(el) {
    const root = document.getElementById('app');
    root.innerHTML = '';
    root.appendChild(el);
  },

  async render() {
    const hash = location.hash || '#/';
    if (!this.token && hash !== '#/login') {
      location.hash = '#/login';
      return this.renderLogin();
    }
    if (hash === '#/login') return this.renderLogin();
    if (hash === '#/nodes') return this.renderPage('nodes', renderNodes);
    if (hash === '#/roles') return this.renderPage('roles', renderRoles);
    if (hash === '#/profile') return this.renderPage('profile', renderProfile);
    if (hash === '#/netshares') return this.renderPage('netshares', renderNetshares);
    if (hash === '#/upkeep') return this.renderPage('upkeep', renderUpkeep);
    if (hash === '#/resources') return this.renderPage('resources', renderResources);
    if (hash === '#/revocations') return this.renderPage('revocations', renderRevocations);
    if (hash === '#/topology') return this.renderPage('topology', renderTopology);
    if (hash.startsWith('#/chats')) return this.renderPage('chats', renderChats);
    if (hash === '#/permissions') return this.renderPage('permissions', renderPermissions);
    return this.renderPage('dashboard', renderDashboard);
  },

  renderLogin() {
    this.stopLive();
    const { el, mount } = this;
    const errEl = el('div', { className: 'login-error' });
    const input = el('input', { type: 'password', placeholder: 'Bearer token' });
    const btn = el('button', { className: 'btn-primary', onClick: async () => {
      const tok = input.value.trim();
      if (!tok) return;
      this.login(tok);
      try {
        await this.api('/v1/admin/network');
        location.hash = '#/';
        this.render();
      } catch {
        errEl.textContent = 'Authentication failed';
        this.logout();
      }
    }}, 'Log in');
    input.addEventListener('keydown', e => { if (e.key === 'Enter') btn.click(); });
    mount(el('div', { className: 'login-wrap' },
      el('div', { className: 'login-box' },
        el('div', { className: 'login-logo' },
          el('div', { className: 'wordmark' },
            el('span', { className: 'wordmark-line' }),
            'RATLINES',
            el('span', { className: 'wordmark-line' })
          ),
          el('div', { className: 'tagline' }, 'SAFE NOT SECRET')
        ),
        input, btn, errEl
      )
    ));
  },

  async renderPage(name, renderFn) {
    const { el, mount } = this;
    const nav = [
      ['#/', 'Dashboard'],
      ['#/nodes', 'Nodes'],
      ['#/roles', 'Roles'],
      ['#/profile', 'Profile'],
      ['#/netshares', 'Netshares'],
      ['#/upkeep', 'Upkeep'],
      ['#/resources', 'Resources'],
      ['#/revocations', 'Revocations'],
      ['#/topology', 'Topology'],
      ['#/chats', 'Chats'],
      ['#/permissions', 'Permissions'],
    ];

    const sidebar = el('nav', { className: 'sidebar' },
      el('div', { className: 'sidebar-brand' },
        el('div', { className: 'wordmark' },
          el('span', { className: 'wordmark-line' }),
          'RATLINES',
          el('span', { className: 'wordmark-line' })
        ),
        el('span', { className: 'tagline' }, 'SAFE NOT SECRET')
      ),
      ...nav.map(([href, label]) =>
        el('a', {
          href,
          className: (location.hash || '#/') === href || (href !== '#/' && (location.hash || '').startsWith(href)) ? 'active' : ''
        }, label)
      ),
      el('button', { className: 'logout', onClick: () => this.logout() }, 'Log out')
    );

    const content = el('div', { className: 'main' });
    mount(el('div', { className: 'app' }, sidebar, content));

    try {
      await renderFn.call(this, content);
    } catch (err) {
      content.innerHTML = '<p style="color:var(--red)">Error: ' + err.message + '</p>';
    }

    this.stopLive();
    const livePage = (location.hash || '#/') === '#/' || location.hash === '#/nodes' || (location.hash || '').startsWith('#/chats');
    if (livePage) {
      this.connectSSE(() => {
        renderFn.call(this, content).catch(() => {});
      });
      this.pollTimer = setInterval(() => {
        renderFn.call(this, content).catch(() => {});
      }, 30000);
    }
  },

  confirm(title, msg) {
    return new Promise(resolve => {
      const { el } = this;
      const overlay = el('div', { className: 'confirm-overlay' },
        el('div', { className: 'confirm-box' },
          el('h3', null, title),
          el('p', null, msg),
          el('div', { className: 'actions' },
            el('button', { onClick: () => { overlay.remove(); resolve(false); } }, 'Cancel'),
            el('button', { className: 'btn-danger', onClick: () => { overlay.remove(); resolve(true); } }, 'Confirm')
          )
        )
      );
      document.body.appendChild(overlay);
    });
  }
};

async function renderDashboard(container) {
  const [devs, network] = await Promise.all([
    this.api('/v1/admin/devices'),
    this.api('/v1/admin/network')
  ]);

  const online = devs.filter(d => d.status === 'online').length;
  const idle = devs.filter(d => d.status === 'idle').length;
  const inactive = devs.filter(d => d.status === 'inactive').length;
  const revoked = (network.revoked || []).length;

  const { el } = this;
  container.innerHTML = '';
  container.appendChild(el('h1', null, 'Dashboard'));

  const statRow = el('div', { className: 'stat-row' },
    statCard(el, 'Total Devices', devs.length, ''),
    statCard(el, 'Online', online, 'color:var(--green)'),
    statCard(el, 'Idle', idle, 'color:var(--yellow)'),
    statCard(el, 'Inactive', inactive, ''),
    statCard(el, 'Revoked', revoked, revoked > 0 ? 'color:var(--red)' : '')
  );
  container.appendChild(statRow);

  // Charts row
  const chartsRow = el('div', { className: 'charts-row' });

  // Status donut chart
  const statusData = [
    { label: 'Online', value: online, color: '#7dba6a' },
    { label: 'Idle', value: idle, color: '#d4a932' },
    { label: 'Inactive', value: inactive, color: '#3a3a32' },
  ];
  const donutCard = el('div', { className: 'chart-card' },
    el('h3', null, 'Device Status')
  );
  donutCard.appendChild(donutChart(statusData, devs.length));
  chartsRow.appendChild(donutCard);

  // Role distribution bar chart
  const roleCounts = {};
  devs.forEach(d => (d.roles || []).forEach(r => { roleCounts[r] = (roleCounts[r] || 0) + 1; }));
  const roleColors = { owner: '#a088c0', server: '#7dba6a', desktop: '#d4c9a8', mobile: '#d4a932', guest: '#9e9a8e' };
  const roleEntries = Object.entries(roleCounts).sort((a, b) => b[1] - a[1]);
  const maxCount = Math.max(...roleEntries.map(e => e[1]), 1);

  const barCard = el('div', { className: 'chart-card' },
    el('h3', null, 'Role Distribution'),
    ...roleEntries.map(([role, count]) =>
      el('div', { className: 'bar-row' },
        el('span', { className: 'bar-label' }, role),
        el('div', { className: 'bar-track' },
          el('div', { className: 'bar-fill', style: 'width:' + (count / maxCount * 100) + '%;background:' + (roleColors[role] || '#9e9a8e') })
        ),
        el('span', { className: 'bar-value' }, String(count))
      )
    )
  );
  chartsRow.appendChild(barCard);
  container.appendChild(chartsRow);

  // Recent activity
  const seen = devs.filter(d => d.last_seen).sort((a, b) =>
    new Date(b.last_seen) - new Date(a.last_seen)
  ).slice(0, 10);
  if (seen.length > 0) {
    const actCard = el('div', { className: 'role-card' },
      el('h3', null, 'Recent Announcements'),
      ...seen.map(d => el('div', { style: 'display:flex;justify-content:space-between;padding:.25rem 0' },
        el('span', null, d.name),
        el('span', { className: 'mono', style: 'color:var(--text-dim)' }, timeAgo(d.last_seen))
      ))
    );
    container.appendChild(actCard);
  }
}

async function renderNodes(container) {
  const devs = await this.api('/v1/admin/devices');
  const { el } = this;
  container.innerHTML = '';

  const header = el('div', { className: 'section-header' },
    el('h1', null, 'Nodes')
  );
  container.appendChild(header);

  const post = async (path, d, reason) => {
    await this.api(path, { method: 'POST', body: JSON.stringify({ public_key: d.public_key, reason }) });
    renderNodes.call(this, container);
  };
  const actions = d => {
    if (d.revoked) return el('span', { style: 'color:var(--text-dim);font-size:.75rem' }, 'revoked for good');
    if (d.quarantine) {
      return el('button', { onClick: async () => {
        if (await this.confirm('Restore ' + d.name + '?',
          'It was quarantined: ' + d.quarantine.reason + '. Only restore it if you know where the device is.')) {
          post('/v1/admin/restore', d);
        }
      }}, 'Restore');
    }
    return el('span', { style: 'display:flex;gap:.3rem' },
      el('button', { onClick: async () => {
        if (await this.confirm('Quarantine ' + d.name + '?', 'It is cut off until you restore it.')) {
          post('/v1/admin/quarantine', d, 'quarantined via admin UI');
        }
      }}, 'Quarantine'),
      el('button', { className: 'btn-danger', onClick: async () => {
        if (await this.confirm('Revoke ' + d.name + '?', 'Permanent: the device must be re-enrolled. Public key: ' + d.public_key)) {
          post('/v1/admin/revoke', d, 'revoked via admin UI');
        }
      }}, 'Revoke'));
  };
  const state = d => {
    if (d.revoked) return el('span', { className: 'badge badge-revoked' }, 'revoked');
    if (d.quarantine) return el('span', { className: 'badge badge-quarantined', title: d.quarantine.reason }, 'quarantined');
    return statusBadge(el, d.status);
  };
  const deadman = d => {
    const sw = d.dead_mans_switch;
    if (!sw) return el('span', { style: 'color:var(--text-dim)' }, 'off');
    const what = sw.action === 'hard_revoke' ? 'revoke' : 'quarantine';
    if (!sw.fires_at) return el('span', { title: 'starts at first check-in' }, what + ' after ' + prettyDur(sw.grace));
    const left = new Date(sw.fires_at) - Date.now();
    return el('span', { title: what + ' after ' + prettyDur(sw.grace) + ' of silence', style: left < 3600e3 ? 'color:var(--yellow)' : '' },
      what + ' in ' + timeLeft(left));
  };

  const table = el('table', null,
    el('thead', null, el('tr', null,
      el('th', null, 'Name'), el('th', null, 'Owner'), el('th', null, 'Roles'), el('th', null, 'Mesh IP'),
      el('th', null, 'Endpoint'), el('th', null, 'Status'), el('th', null, 'Last Seen'),
      el('th', null, "Dead-man's switch"), el('th', null, '')
    )),
    el('tbody', null,
      ...devs.map(d => el('tr', d.revoked || d.quarantine ? { style: 'opacity:.75' } : null,
        el('td', null, el('strong', null, d.name)),
        el('td', { className: 'mono' }, d.owner_display || '—'),
        el('td', null, ...(d.roles || []).map(r => el('span', { className: 'badge badge-role' }, r))),
        el('td', { className: 'mono' }, d.mesh_ip),
        el('td', { className: 'mono' }, d.endpoint || '-'),
        el('td', null, state(d)),
        el('td', { className: 'mono' }, d.last_seen ? timeAgo(d.last_seen) : '-'),
        el('td', { className: 'mono' }, deadman(d)),
        el('td', null, actions(d))
      ))
    )
  );
  const wrap = el('div', { className: 'table-wrap' });
  wrap.appendChild(table);
  container.appendChild(wrap);
}

async function renderRoles(container) {
  const [policy, devs] = await Promise.all([
    this.api('/v1/admin/policy'),
    this.api('/v1/admin/devices')
  ]);

  const counts = {};
  devs.forEach(d => (d.roles || []).forEach(r => { counts[r] = (counts[r] || 0) + 1; }));

  const { el } = this;
  container.innerHTML = '';
  container.appendChild(el('h1', null, 'Roles'));

  (policy.roles || []).forEach(role => {
    const targets = (role.rules || []).flatMap(r => r.to || []);
    const caps = (role.capabilities || []);
    const channels = (role.channels || []);

    const card = el('div', { className: 'role-card' },
      el('h3', null,
        role.name,
        el('span', { style: 'font-weight:400;color:var(--text-dim);margin-left:.5rem;font-size:.85rem' },
          (counts[role.name] || 0) + ' devices'
        )
      ),
      el('div', { className: 'meta' },
        el('div', null, 'Reaches: ',
          targets.length ? targets.map(t =>
            el('span', { className: 'badge badge-role' }, t)
          ) : [el('span', { style: 'color:var(--text-dim)' }, 'none')]
        ),
        caps.length ? el('div', { style: 'margin-top:.3rem' }, 'Capabilities: ',
          ...caps.map(c => el('span', { className: 'badge', style: 'background:rgba(219,109,40,.15);color:var(--orange);margin-right:.25rem' }, c))
        ) : null,
        channels.length ? el('div', { style: 'margin-top:.3rem' }, 'Channels: ',
          ...channels.map(c => el('span', { className: 'badge', style: 'background:rgba(88,166,255,.12);color:var(--accent);margin-right:.25rem' }, c))
        ) : null
      ),
      autopanicEditor.call(this, policy, role)
    );
    container.appendChild(card);
  });
}

// --- Autopanic: what devices with a role do on their own when they look
// lost or seized. Edited here, saved with PUT /v1/admin/policy.
const AP_TRIGGERS = [
  ['unseen', 'Not seen by the network', 'after'],
  ['untrusted', 'Away from trusted devices / Wi-Fi', 'after'],
  ['no_unlock', 'Not unlocked (phones)', 'after'],
  ['sim_change', 'SIM removed or swapped (phones)', null],
  ['failed_unlocks', 'Failed unlocks (phones)', 'count'],
];
const AP_ACTIONS = ['', 'off', 'warn', 'quarantine', 'wipe', 'panic'];
const AP_PRESETS = ['', 'phone', 'laptop', 'desktop', 'server'];

function autopanicEditor(policy, role) {
  const { el } = this;
  const ap = role.autopanic || {};
  const box = el('details', { className: 'autopanic' });
  const summary = Object.keys(ap).filter(k => k !== 'trusted_devices' && k !== 'trusted_wifi').length
    ? 'Autopanic: ' + [ap.preset ? 'preset ' + ap.preset : null, ...AP_TRIGGERS.filter(t => ap[t[0]]).map(t => t[0] + ' → ' + ap[t[0]].action)].filter(Boolean).join(', ')
    : 'Autopanic: none';
  box.appendChild(el('summary', null, summary));

  const sel = (opts, value) => {
    const s = el('select');
    opts.forEach(o => { const op = el('option', { value: o }, o || '(preset / none)'); if (o === (value || '')) op.selected = true; s.appendChild(op); });
    return s;
  };
  const inp = (value, ph, w) => el('input', { value: value || '', placeholder: ph, style: 'width:' + (w || '6rem') });

  const preset = sel(AP_PRESETS, ap.preset);
  box.appendChild(el('div', { className: 'ap-row' }, el('label', null, 'Preset'), preset,
    el('span', { className: 'ap-hint' }, 'fills in triggers left empty below')));

  const rows = {};
  AP_TRIGGERS.forEach(([key, label, kind]) => {
    const t = ap[key] || {};
    const r = {
      action: sel(AP_ACTIONS, t.action),
      amount: kind === 'count' ? inp(t.count, 'count', '4rem') : kind === 'after' ? inp(t.after, 'e.g. 10h') : null,
      countdown: inp(t.countdown, 'countdown'),
      wipe: inp(t.wipe_after, 'wipe after'),
    };
    rows[key] = r;
    box.appendChild(el('div', { className: 'ap-row' }, el('label', null, label),
      r.amount || el('span', { style: 'width:6rem;display:inline-block' }), r.action, r.countdown, r.wipe));
  });
  const trustedDev = inp((ap.trusted_devices || []).join(', '), 'trusted devices, e.g. home-server', '18rem');
  const trustedWifi = inp((ap.trusted_wifi || []).join(', '), 'trusted Wi-Fi names', '18rem');
  box.appendChild(el('div', { className: 'ap-row' }, el('label', null, 'Trusted'), trustedDev, trustedWifi));

  const msg = el('span', { className: 'ap-hint' });
  const save = el('button', { className: 'btn' }, 'Save autopanic');
  save.onclick = async () => {
    const out = {};
    if (preset.value) out.preset = preset.value;
    AP_TRIGGERS.forEach(([key, , kind]) => {
      const r = rows[key];
      if (!r.action.value) return; // empty: the preset decides
      const t = { action: r.action.value };
      if (kind === 'count' && r.amount.value) t.count = parseInt(r.amount.value, 10);
      if (kind === 'after' && r.amount.value) t.after = r.amount.value.trim();
      if (r.countdown.value) t.countdown = r.countdown.value.trim();
      if (r.wipe.value) t.wipe_after = r.wipe.value.trim();
      out[key] = t;
    });
    const list = v => v.split(',').map(x => x.trim()).filter(Boolean);
    if (list(trustedDev.value).length) out.trusted_devices = list(trustedDev.value);
    if (list(trustedWifi.value).length) out.trusted_wifi = list(trustedWifi.value);
    const next = JSON.parse(JSON.stringify(policy));
    const target = next.roles.find(r => r.name === role.name);
    if (Object.keys(out).length) target.autopanic = out; else delete target.autopanic;
    try {
      await this.api('/v1/admin/policy', { method: 'PUT', body: JSON.stringify(next) });
      msg.textContent = 'Saved. Devices pick it up on their next sync.';
      setTimeout(() => this.render(), 1200);
    } catch (e) {
      msg.textContent = 'Not saved: ' + e.message;
    }
  };
  box.appendChild(el('div', { className: 'ap-row' }, save, msg));
  return box;
}

async function renderRevocations(container) {
  const [revoked, devs] = await Promise.all([
    this.api('/v1/admin/revoked'),
    this.api('/v1/admin/devices')
  ]);

  const { el } = this;
  container.innerHTML = '';

  container.appendChild(el('h1', null, 'Revocations'));

  // Revoke form
  const select = el('select', null,
    el('option', { value: '' }, '-- Select device --'),
    ...devs.map(d => el('option', { value: d.public_key }, d.name + ' (' + d.public_key.slice(0, 12) + '...)'))
  );
  const reasonInput = el('input', { type: 'text', placeholder: 'Reason for revocation' });
  const form = el('div', { className: 'role-card', style: 'margin-bottom:1.5rem' },
    el('h3', null, 'Revoke a Device'),
    el('div', { className: 'form-group' }, el('label', null, 'Device'), select),
    el('div', { className: 'form-group' }, el('label', null, 'Reason'), reasonInput),
    el('button', { className: 'btn-danger', onClick: async () => {
      const pk = select.value;
      if (!pk) return;
      const name = select.options[select.selectedIndex].textContent;
      if (await this.confirm('Revoke?', 'Revoke ' + name + '?')) {
        await this.api('/v1/admin/revoke', {
          method: 'POST',
          body: JSON.stringify({ public_key: pk, reason: reasonInput.value || 'no reason' })
        });
        renderRevocations.call(this, container);
      }
    }}, 'Revoke')
  );
  container.appendChild(form);

  // Current revocations
  if (revoked.length === 0) {
    container.appendChild(el('p', { style: 'color:var(--text-dim)' }, 'No revoked keys.'));
    return;
  }

  const keyToName = {};
  devs.forEach(d => { keyToName[d.public_key] = d.name; });

  const table = el('table', null,
    el('thead', null, el('tr', null,
      el('th', null, 'Public Key'), el('th', null, 'Device')
    )),
    el('tbody', null,
      ...revoked.map(key => el('tr', null,
        el('td', { className: 'mono' }, el('span', { className: 'truncate', title: key }, key)),
        el('td', null, keyToName[key] || '-')
      ))
    )
  );
  const tableWrap = el('div', { className: 'table-wrap' });
  tableWrap.appendChild(table);
  container.appendChild(tableWrap);
}

async function renderTopology(container) {
  const topo = await this.api('/v1/admin/topology');
  const { el } = this;
  container.innerHTML = '';
  container.appendChild(el('h1', null, 'Network Topology'));

  const W = 800, H = 500;
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
  svg.setAttribute('xmlns', 'http://www.w3.org/2000/svg');

  const defs = document.createElementNS('http://www.w3.org/2000/svg', 'defs');
  const marker = document.createElementNS('http://www.w3.org/2000/svg', 'marker');
  marker.setAttribute('id', 'arrow');
  marker.setAttribute('viewBox', '0 0 10 6');
  marker.setAttribute('refX', '28');
  marker.setAttribute('refY', '3');
  marker.setAttribute('markerWidth', '8');
  marker.setAttribute('markerHeight', '6');
  marker.setAttribute('orient', 'auto-start-reverse');
  const arrowPath = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  arrowPath.setAttribute('d', 'M0,0 L10,3 L0,6 Z');
  arrowPath.setAttribute('fill', '#3a3a32');
  marker.appendChild(arrowPath);
  defs.appendChild(marker);
  svg.appendChild(defs);

  const roleColors = {
    owner: '#a088c0', server: '#7dba6a', desktop: '#d4c9a8',
    mobile: '#d4a932', guest: '#9e9a8e'
  };

  const nodes = topo.nodes.map((n, i) => ({
    ...n,
    x: W / 2 + (Math.cos(i * 2 * Math.PI / topo.nodes.length)) * 150,
    y: H / 2 + (Math.sin(i * 2 * Math.PI / topo.nodes.length)) * 150,
    vx: 0, vy: 0
  }));

  const nameToIdx = {};
  nodes.forEach((n, i) => { nameToIdx[n.name] = i; });

  // Force simulation
  for (let iter = 0; iter < 200; iter++) {
    // Repulsion
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        let dx = nodes[j].x - nodes[i].x;
        let dy = nodes[j].y - nodes[i].y;
        let dist = Math.sqrt(dx * dx + dy * dy) || 1;
        let force = 8000 / (dist * dist);
        let fx = dx / dist * force;
        let fy = dy / dist * force;
        nodes[i].vx -= fx; nodes[i].vy -= fy;
        nodes[j].vx += fx; nodes[j].vy += fy;
      }
    }
    // Attraction along tunnels
    topo.tunnels.forEach(t => {
      const a = nodes[nameToIdx[t.from]], b = nodes[nameToIdx[t.to]];
      if (!a || !b) return;
      let dx = b.x - a.x, dy = b.y - a.y;
      let dist = Math.sqrt(dx * dx + dy * dy) || 1;
      let force = (dist - 160) * 0.05;
      let fx = dx / dist * force, fy = dy / dist * force;
      a.vx += fx; a.vy += fy;
      b.vx -= fx; b.vy -= fy;
    });
    // Center gravity
    nodes.forEach(n => {
      n.vx += (W / 2 - n.x) * 0.005;
      n.vy += (H / 2 - n.y) * 0.005;
    });
    // Apply + dampen
    nodes.forEach(n => {
      n.x += n.vx * 0.3;
      n.y += n.vy * 0.3;
      n.vx *= 0.7; n.vy *= 0.7;
      n.x = Math.max(40, Math.min(W - 40, n.x));
      n.y = Math.max(40, Math.min(H - 40, n.y));
    });
  }

  // Draw tunnels
  topo.tunnels.forEach(t => {
    const a = nodes[nameToIdx[t.from]], b = nodes[nameToIdx[t.to]];
    if (!a || !b) return;
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    line.setAttribute('x1', a.x); line.setAttribute('y1', a.y);
    line.setAttribute('x2', b.x); line.setAttribute('y2', b.y);
    line.setAttribute('stroke', '#3a3a32');
    line.setAttribute('stroke-width', '2');
    svg.appendChild(line);
  });

  // Draw reach arrows
  topo.reach.forEach(r => {
    const a = nodes[nameToIdx[r.from]], b = nodes[nameToIdx[r.to]];
    if (!a || !b) return;
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    line.setAttribute('x1', a.x); line.setAttribute('y1', a.y);
    line.setAttribute('x2', b.x); line.setAttribute('y2', b.y);
    line.setAttribute('stroke', 'none');
    line.setAttribute('stroke-width', '0');
    line.setAttribute('marker-end', 'url(#arrow)');
    svg.appendChild(line);
  });

  // Draw nodes
  nodes.forEach(n => {
    const color = roleColors[(n.roles || [])[0]] || '#8b949e';
    const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');

    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    circle.setAttribute('cx', n.x); circle.setAttribute('cy', n.y);
    circle.setAttribute('r', '18');
    circle.setAttribute('fill', color);
    circle.setAttribute('fill-opacity', '0.2');
    circle.setAttribute('stroke', color);
    circle.setAttribute('stroke-width', '2');
    g.appendChild(circle);

    const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    text.setAttribute('x', n.x); text.setAttribute('y', n.y + 30);
    text.setAttribute('text-anchor', 'middle');
    text.setAttribute('fill', '#e8e4da');
    text.setAttribute('font-size', '11');
    text.setAttribute('font-family', "'SF Mono', Consolas, monospace");
    text.textContent = n.name;
    g.appendChild(text);

    const roleText = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    roleText.setAttribute('x', n.x); roleText.setAttribute('y', n.y + 4);
    roleText.setAttribute('text-anchor', 'middle');
    roleText.setAttribute('fill', color);
    roleText.setAttribute('font-size', '10');
    roleText.setAttribute('font-weight', '600');
    roleText.setAttribute('font-family', "'SF Mono', Consolas, monospace");
    roleText.textContent = (n.roles || [])[0] || '';
    g.appendChild(roleText);

    svg.appendChild(g);
  });

  const wrap = el('div', { className: 'topo-wrap' });
  wrap.appendChild(svg);
  container.appendChild(wrap);
}

async function renderChats(container) {
  const { el } = this;
  container.innerHTML = '';

  const hash = location.hash || '#/chats';
  const roomMatch = hash.match(/^#\/chats\/(.+)$/);
  const activeRoom = roomMatch ? decodeURIComponent(roomMatch[1]) : null;

  const rooms = await this.api('/v1/admin/rooms');

  const chatLayout = el('div', { className: 'chat-layout' });

  // Room list
  const roomList = el('div', { className: 'chat-rooms' },
    el('div', { className: 'chat-rooms-header' },
      el('h3', null, 'Rooms'),
      el('button', { className: 'btn-sm', onClick: () => {
        const overlay = el('div', { className: 'confirm-overlay' });
        const nameInput = el('input', { type: 'text', placeholder: 'room-name' });
        const descInput = el('input', { type: 'text', placeholder: 'Description (optional)' });
        const errMsg = el('div', { className: 'login-error' });
        const box = el('div', { className: 'confirm-box' },
          el('h3', null, 'New Room'),
          el('div', { className: 'form-group' }, el('label', null, 'Name'), nameInput),
          el('div', { className: 'form-group' }, el('label', null, 'Description'), descInput),
          errMsg,
          el('div', { className: 'actions' },
            el('button', { onClick: () => overlay.remove() }, 'Cancel'),
            el('button', { className: 'btn-primary', onClick: async () => {
              const name = nameInput.value.trim();
              if (!name) { errMsg.textContent = 'Name required'; return; }
              try {
                await this.api('/v1/admin/rooms', {
                  method: 'POST',
                  body: JSON.stringify({ name, description: descInput.value.trim() })
                });
                overlay.remove();
                renderChats.call(this, container);
              } catch (e) { errMsg.textContent = e.message; }
            }}, 'Create')
          )
        );
        overlay.appendChild(box);
        document.body.appendChild(overlay);
        nameInput.focus();
      }}, '+')
    ),
    ...rooms.map(r => {
      const isActive = r.name === activeRoom;
      const isPinned = r.pinned;
      return el('a', {
        href: '#/chats/' + encodeURIComponent(r.name),
        className: 'chat-room-item' + (isActive ? ' active' : '')
      },
        el('span', { className: 'chat-room-name' },
          isPinned ? '★ ' : '',
          r.name
        ),
        el('span', { className: 'chat-room-count' }, r.message_count > 0 ? String(r.message_count) : '')
      );
    })
  );
  chatLayout.appendChild(roomList);

  // Message area
  const msgArea = el('div', { className: 'chat-messages-area' });
  chatLayout.appendChild(msgArea);
  container.appendChild(chatLayout);

  if (!activeRoom) {
    msgArea.appendChild(el('div', { className: 'chat-empty' },
      el('div', { className: 'chat-empty-icon' }, '✉'),
      el('p', null, 'Select a room to start chatting')
    ));
    return;
  }

  const messages = await this.api('/v1/admin/rooms/' + encodeURIComponent(activeRoom) + '/messages');
  const roomInfo = rooms.find(r => r.name === activeRoom);

  // Header
  const header = el('div', { className: 'chat-header' },
    el('h3', null, activeRoom),
    roomInfo && roomInfo.description ? el('span', { className: 'chat-desc' }, roomInfo.description) : null
  );
  msgArea.appendChild(header);

  // Messages
  const msgList = el('div', { className: 'chat-msg-list' });
  if (messages.length === 0) {
    msgList.appendChild(el('div', { className: 'chat-no-msgs' }, 'No messages yet. Start the conversation!'));
  } else {
    messages.forEach(m => {
      msgList.appendChild(el('div', { className: 'chat-msg' },
        el('div', { className: 'chat-msg-header' },
          el('span', { className: 'chat-msg-sender' }, m.sender),
          el('span', { className: 'chat-msg-time' }, timeAgo(m.sent_at))
        ),
        el('div', { className: 'chat-msg-body' }, m.body)
      ));
    });
  }
  msgArea.appendChild(msgList);
  msgList.scrollTop = msgList.scrollHeight;

  // Input
  const input = el('input', {
    type: 'text',
    placeholder: 'Type a message...',
    className: 'chat-input'
  });
  const sendBtn = el('button', { className: 'btn-primary chat-send', onClick: async () => {
    const body = input.value.trim();
    if (!body) return;
    input.value = '';
    try {
      await this.api('/v1/admin/rooms/' + encodeURIComponent(activeRoom) + '/messages', {
        method: 'POST',
        body: JSON.stringify({ sender: 'admin', body })
      });
    } catch (e) { alert(e.message); }
  }}, 'Send');
  input.addEventListener('keydown', e => { if (e.key === 'Enter') sendBtn.click(); });

  const inputRow = el('div', { className: 'chat-input-row' }, input, sendBtn);
  msgArea.appendChild(inputRow);

  // SSE re-render on new message in this room
  if (this.eventSource) {
    this.eventSource.addEventListener('message', (ev) => {
      const data = JSON.parse(ev.data);
      if (data.room === activeRoom) {
        renderChats.call(this, container);
      }
    });
  }
}

async function renderPermissions(container) {
  const [permsData, policy] = await Promise.all([
    this.api('/v1/admin/chat/permissions'),
    this.api('/v1/admin/policy')
  ]);

  const allRoles = (policy.roles || []).map(r => r.name);
  const { el } = this;
  container.innerHTML = '';
  container.appendChild(el('h1', null, 'Permissions'));

  // Capability overview
  const capCard = el('div', { className: 'role-card', style: 'margin-bottom:1.5rem' },
    el('h3', null, 'Chat Capabilities by Role')
  );
  const capTable = el('table', null,
    el('thead', null, el('tr', null,
      el('th', null, 'Role'),
      el('th', null, 'chat_post'),
      el('th', null, 'chat_manage'),
      el('th', null, 'admin')
    )),
    el('tbody', null,
      ...(policy.roles || []).map(role => {
        const caps = role.capabilities || [];
        return el('tr', null,
          el('td', null, el('strong', null, role.name)),
          el('td', null, capBadge(el, caps.includes('chat_post'))),
          el('td', null, capBadge(el, caps.includes('chat_manage'))),
          el('td', null, capBadge(el, caps.includes('admin')))
        );
      })
    )
  );
  const capWrap = el('div', { className: 'table-wrap' });
  capWrap.appendChild(capTable);
  capCard.appendChild(capWrap);
  container.appendChild(capCard);

  // Per-room permissions
  container.appendChild(el('h1', { style: 'margin-top:1.5rem' }, 'Room Permissions'));
  container.appendChild(el('p', { style: 'color:var(--text-dim);font-size:.8rem;margin-bottom:1rem' },
    'Empty = all roles allowed. Select roles to restrict access.'
  ));

  permsData.forEach(rp => {
    const perms = rp.permissions || {};
    const card = el('div', { className: 'role-card', style: 'margin-bottom:1rem' },
      el('h3', null, rp.room)
    );

    const actions = ['read', 'post', 'manage'];
    actions.forEach(action => {
      const current = perms[action] || [];
      const row = el('div', { style: 'margin-bottom:.6rem' },
        el('label', { style: 'display:block;font-size:.7rem;color:var(--text-dim);text-transform:uppercase;letter-spacing:.08em;margin-bottom:.3rem' },
          action
        )
      );

      const checkboxes = allRoles.map(role => {
        const id = rp.room + '-' + action + '-' + role;
        const checked = current.includes(role);
        const cb = el('input', { type: 'checkbox', id });
        if (checked) cb.checked = true;
        const lbl = el('label', { for: id, style: 'font-size:.8rem;color:var(--text);margin-right:.8rem;cursor:pointer' },
          ' ' + role
        );
        const wrap = el('span', { style: 'display:inline-flex;align-items:center;gap:.2rem' }, cb, lbl);
        return { role, cb, wrap };
      });

      const cbRow = el('div', { style: 'display:flex;flex-wrap:wrap;gap:.3rem;align-items:center' },
        ...checkboxes.map(c => c.wrap)
      );
      row.appendChild(cbRow);
      card.appendChild(row);
    });

    const saveBtn = el('button', { className: 'btn-primary', style: 'margin-top:.4rem', onClick: async () => {
      const newPerms = {};
      actions.forEach(action => {
        const selected = allRoles.filter(role => {
          const cb = card.querySelector('#' + CSS.escape(rp.room + '-' + action + '-' + role));
          return cb && cb.checked;
        });
        if (selected.length > 0) newPerms[action] = selected;
      });
      try {
        await this.api('/v1/admin/chat/permissions', {
          method: 'PUT',
          body: JSON.stringify({ room: rp.room, permissions: newPerms })
        });
        saveBtn.textContent = 'Saved';
        setTimeout(() => { saveBtn.textContent = 'Save'; }, 1500);
      } catch (e) {
        saveBtn.textContent = 'Error';
        setTimeout(() => { saveBtn.textContent = 'Save'; }, 2000);
      }
    }}, 'Save');
    card.appendChild(saveBtn);

    container.appendChild(card);
  });
}

function capBadge(el, has) {
  if (has) return el('span', { className: 'badge badge-online' }, 'yes');
  return el('span', { className: 'badge badge-inactive' }, 'no');
}

// Helpers
function statCard(el, label, value, style) {
  return el('div', { className: 'stat-card' },
    el('div', { className: 'label' }, label),
    el('div', { className: 'value', style: style || '' }, String(value))
  );
}

function statusBadge(el, status) {
  const cls = { online: 'badge-online', idle: 'badge-idle', inactive: 'badge-inactive' };
  return el('span', { className: 'badge ' + (cls[status] || 'badge-inactive') }, status);
}

// prettyDur turns a Go duration ("168h0m0s", "15m0s") into "7d" / "15m".
function prettyDur(go) {
  let secs = 0;
  for (const [, n, u] of String(go).matchAll(/([\d.]+)(h|m|s)/g)) {
    secs += parseFloat(n) * ({ h: 3600, m: 60, s: 1 })[u];
  }
  if (secs >= 86400 && secs % 86400 === 0) return (secs / 86400) + 'd';
  if (secs >= 3600 && secs % 3600 === 0) return (secs / 3600) + 'h';
  if (secs >= 60 && secs % 60 === 0) return (secs / 60) + 'm';
  return go;
}

function timeLeft(ms) {
  if (ms <= 0) return 'now';
  const s = Math.floor(ms / 1000);
  if (s < 3600) return Math.ceil(s / 60) + 'm';
  if (s < 86400) return Math.floor(s / 3600) + 'h';
  return Math.floor(s / 86400) + 'd';
}

function timeAgo(iso) {
  const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return s + 's ago';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ago';
  return Math.floor(s / 86400) + 'd ago';
}

function donutChart(segments, total) {
  const NS = 'http://www.w3.org/2000/svg';
  const size = 140, cx = size / 2, cy = size / 2, r = 52, stroke = 14;
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 ' + size + ' ' + size);
  svg.setAttribute('width', size);
  svg.setAttribute('height', size);
  svg.style.display = 'block';
  svg.style.margin = '.5rem auto';

  if (total === 0) {
    const c = document.createElementNS(NS, 'circle');
    c.setAttribute('cx', cx); c.setAttribute('cy', cy); c.setAttribute('r', r);
    c.setAttribute('fill', 'none'); c.setAttribute('stroke', '#3a3a32'); c.setAttribute('stroke-width', stroke);
    svg.appendChild(c);
  } else {
    const circ = 2 * Math.PI * r;
    let offset = 0;
    segments.forEach(seg => {
      if (seg.value === 0) return;
      const frac = seg.value / total;
      const c = document.createElementNS(NS, 'circle');
      c.setAttribute('cx', cx); c.setAttribute('cy', cy); c.setAttribute('r', r);
      c.setAttribute('fill', 'none');
      c.setAttribute('stroke', seg.color);
      c.setAttribute('stroke-width', stroke);
      c.setAttribute('stroke-dasharray', (frac * circ) + ' ' + circ);
      c.setAttribute('stroke-dashoffset', -offset);
      c.setAttribute('transform', 'rotate(-90 ' + cx + ' ' + cy + ')');
      svg.appendChild(c);
      offset += frac * circ;
    });
  }

  const label = document.createElementNS(NS, 'text');
  label.setAttribute('x', cx); label.setAttribute('y', cy + 5);
  label.setAttribute('text-anchor', 'middle');
  label.setAttribute('fill', '#e8e4da');
  label.setAttribute('font-size', '22');
  label.setAttribute('font-weight', '700');
  label.setAttribute('font-family', "'SF Mono', Consolas, monospace");
  label.textContent = String(total);
  svg.appendChild(label);

  const legend = document.createElement('div');
  legend.className = 'donut-legend';
  segments.forEach(seg => {
    const item = document.createElement('div');
    item.className = 'legend-item';
    const dot = document.createElement('span');
    dot.className = 'legend-dot';
    dot.style.background = seg.color;
    item.appendChild(dot);
    item.appendChild(document.createTextNode(seg.label + ' ' + seg.value));
    legend.appendChild(item);
  });

  const wrap = document.createElement('div');
  wrap.appendChild(svg);
  wrap.appendChild(legend);
  return wrap;
}

// Boot
window.addEventListener('hashchange', () => App.render());
App.render();

// --- Netshares: what devices share through the mesh, and plain WireGuard
// configs handed out for them.
async function renderNetshares(container) {
  const [policy, devs] = await Promise.all([this.api('/v1/admin/policy'), this.api('/v1/admin/devices')]);
  const { el } = this;
  const shares = policy.netshares || [];
  const handouts = policy.handouts || [];
  container.innerHTML = '';
  container.appendChild(el('h1', null, 'Netshares'));
  container.appendChild(el('p', { className: 'ap-hint' },
    'A device shares a host, ports on a host, a whole subnet, or its internet connection (exit). Users route only that share into the mesh; ' +
    'the gateway forwards exactly it and drops everything else. A device must agree: it refuses with -share=false, and is never an exit without -allow-exit.'));

  const save = async (next, msgEl) => {
    try {
      await this.api('/v1/admin/policy', { method: 'PUT', body: JSON.stringify(next) });
      this.render();
    } catch (e) { msgEl.textContent = 'Not saved: ' + e.message; }
  };

  // The shares
  const table = el('table', { className: 'table' },
    el('thead', null, el('tr', null, ...['Name', 'Via', 'Kind', 'Target', 'Reached at', 'For', ''].map(h => el('th', null, h)))),
    el('tbody', null, ...shares.map(sh => {
      const del = el('button', { className: 'btn' }, 'Remove');
      const msg = el('span', { className: 'ap-hint' });
      del.onclick = () => {
        if (!confirm('Remove share ' + sh.name + '? Its handed-out configs stop working too.')) return;
        const next = JSON.parse(JSON.stringify(policy));
        next.netshares = shares.filter(x => x.name !== sh.name);
        next.handouts = handouts.filter(h => h.share !== sh.name);
        save(next, msg);
      };
      return el('tr', null, el('td', null, sh.name), el('td', null, sh.via), el('td', null, sh.kind),
        el('td', null, (sh.target || '—') + (sh.ports ? ' : ' + sh.ports.join(', ') : '')),
        el('td', null, sh.kind === 'exit' ? 'internet' : sh.kind === 'subnet' ? sh.target : (sh.address || '(derived)')),
        el('td', null, (sh.for || []).join(', ')), el('td', null, del, msg));
    })));
  const wrap = el('div', { className: 'table-wrap' });
  wrap.appendChild(table);
  container.appendChild(wrap);

  // Add a share
  const f = {
    name: el('input', { placeholder: 'name, e.g. jellyfin' }),
    via: el('select', null, ...devs.map(d => el('option', { value: d.name }, d.name))),
    kind: el('select', null, ...['port', 'host', 'subnet', 'exit'].map(k => el('option', { value: k }, k))),
    target: el('input', { placeholder: 'IP, or CIDR for a subnet' }),
    ports: el('input', { placeholder: 'ports, e.g. 8096/tcp, 8920' }),
    forr: el('input', { placeholder: 'roles, e.g. mobile, desktop (or *)' }),
  };
  const addMsg = el('span', { className: 'ap-hint' });
  const add = el('button', { className: 'btn' }, 'Add share');
  add.onclick = () => {
    const list = v => v.split(',').map(x => x.trim()).filter(Boolean);
    const sh = { name: f.name.value.trim(), via: f.via.value, kind: f.kind.value, for: list(f.forr.value) };
    if (sh.kind !== 'exit') sh.target = f.target.value.trim();
    if (sh.kind === 'port') sh.ports = list(f.ports.value);
    const next = JSON.parse(JSON.stringify(policy));
    next.netshares = [...shares, sh];
    save(next, addMsg);
  };
  container.appendChild(el('h3', null, 'Add a share'));
  container.appendChild(el('div', { className: 'ap-row' }, f.name, f.via, f.kind, f.target, f.ports, f.forr, add, addMsg));

  // Handouts
  container.appendChild(el('h3', null, 'Handed-out WireGuard configs'));
  container.appendChild(el('p', { className: 'ap-hint' },
    'For devices without Ratlines (a TV, a friend\'s laptop, the WireGuard app). Each reaches one share and nothing else. The config is shown once.'));
  handouts.forEach(h => {
    const rev = el('button', { className: 'btn' }, 'Revoke');
    rev.onclick = async () => {
      if (!confirm('Revoke ' + h.name + '?')) return;
      await this.api('/v1/admin/handouts/' + encodeURIComponent(h.name), { method: 'DELETE' });
      this.render();
    };
    container.appendChild(el('div', { className: 'ap-row' }, el('label', null, h.name), el('span', null, h.share + ' · ' + h.address), rev));
  });
  const hName = el('input', { placeholder: 'name, e.g. living-room-tv' });
  const hShare = el('select', null, ...shares.map(sh => el('option', { value: sh.name }, sh.name)));
  const hMsg = el('span', { className: 'ap-hint' });
  const out = el('pre', { className: 'handout-config', style: 'display:none' });
  const hBtn = el('button', { className: 'btn' }, 'Hand out a config');
  hBtn.onclick = async () => {
    try {
      const r = await this.api('/v1/admin/handouts', { method: 'POST', body: JSON.stringify({ name: hName.value.trim(), share: hShare.value }) });
      out.textContent = r.config;
      out.style.display = 'block';
      const dl = el('a', { className: 'btn', download: r.name + '.conf', href: 'data:text/plain;charset=utf-8,' + encodeURIComponent(r.config) }, 'Download ' + r.name + '.conf');
      hMsg.textContent = 'Shown once — save it now. ';
      hMsg.appendChild(dl);
    } catch (e) { hMsg.textContent = 'Not created: ' + e.message; }
  };
  if (shares.length) container.appendChild(el('div', { className: 'ap-row' }, hName, hShare, hBtn, hMsg));
  container.appendChild(out);
}

// --- Upkeep: what each metered host costs this month, and who pays what.
async function renderUpkeep(container) {
  const hosts = (await this.api('/v1/admin/upkeep')) || [];
  const credits = await this.api('/v1/credits').catch(() => null);
  const { el } = this;
  container.innerHTML = '';
  container.appendChild(el('h1', null, 'Upkeep'));
  container.appendChild(el('p', { className: 'ap-hint' },
    'Hosts that measure their power (ratlines-agent -energy) report this month\'s statement. Money changes hands outside Ratlines.'));
  if (!hosts.length) {
    container.appendChild(el('p', null, 'No host measures its upkeep yet.'));
    return;
  }
  const money = (v, c) => v.toFixed(2) + ' ' + c;
  hosts.forEach(h => {
    const st = h.statement;
    const name = id => (h.names && h.names[id]) || id;
    const card = el('div', { className: 'role-card' },
      el('h3', null, h.host, el('span', { style: 'font-weight:400;color:var(--text-dim);margin-left:.5rem;font-size:.85rem' },
        (h.host_owner ? 'run by ' + name(h.host_owner) + ' · ' : '') + st.month)),
      el('div', { className: 'meta' },
        el('div', null, st.kwh.toFixed(2) + ' kWh (' + st.measured + ') · energy ' + money(st.energy, st.currency) +
          (st.wear ? ' · wear ' + money(st.wear, st.currency) : '') + (st.internet ? ' · internet ' + money(st.internet, st.currency) : '') +
          ' · total ' + money(st.total, st.currency)),
        el('div', { style: 'margin-top:.3rem' }, 'Split (' + st.split + '): ',
          ...(st.parts || []).map(p => el('span', { className: 'badge badge-role', style: 'margin-right:.3rem' },
            name(p.owner) + (p.host ? ' (host)' : '') + ': ' + money(p.amount, st.currency))))));
    container.appendChild(card);
  });
}

// --- Profile: what kind of network this is (friends / community), and
// each protection for strangers on its own (roles/profile.go).
const PROFILE_FEATURES = [
  ['verification', 'Verification', 'Verifiers vouch that owner keys are real, known people. Needed for shared purchases and hosting others\' hardware.'],
  ['onion', 'Onion routing', 'Services that don\'t need low latency go over three-hop circuits, so client and server don\'t learn each other\'s address.'],
  ['attestation', 'Address attestation', 'A node\'s real address counts only when servers of three verified people confirm it. Needs verification.'],
  ['credits', 'Prepaid credits', 'Others\' resources are paid for with credits topped up beforehand, with price ceilings. Empty means access stops.'],
  ['community_alerts', 'Community alerts', 'The owner of a lost device may alert others in the network. Off: alerts reach only the owner\'s own devices.'],
];

async function renderProfile(container) {
  const { el } = this;
  const cur = await this.api('/v1/admin/profile');
  container.innerHTML = '';
  container.appendChild(el('h1', null, 'Profile'));
  container.appendChild(el('p', { className: 'ap-hint' },
    'Friends: a private network of a few people, with none of these on. Community: strangers, with all of them on. ' +
    'Each can be set on its own on top. Identity by certificates only is always on.'));
  const prof = Object.assign({}, cur.profile || {});
  const preset = el('select', null, ...['friends', 'community'].map(p => el('option', { value: p }, p)));
  preset.value = cur.features.preset;
  const rows = [];
  const draw = () => {
    const base = preset.value === 'community';
    rows.forEach(({ key, box, note }) => {
      const set = prof[key];
      box.checked = set === undefined ? base : set;
      note.textContent = set === undefined ? '(from the preset)' : '(set here)';
    });
  };
  const card = el('div', { className: 'role-card' },
    el('div', { className: 'meta' }, el('label', null, 'Preset ', preset)));
  PROFILE_FEATURES.forEach(([key, title, hint]) => {
    const box = el('input', { type: 'checkbox' });
    const note = el('span', { style: 'color:var(--text-dim);margin-left:.4rem;font-size:.8rem' });
    box.addEventListener('change', () => { prof[key] = box.checked; draw(); });
    const reset = el('button', { className: 'btn btn-sm', onClick: () => { delete prof[key]; draw(); } }, 'Use preset');
    rows.push({ key, box, note });
    card.appendChild(el('div', { style: 'margin-top:.8rem' },
      el('label', { style: 'font-weight:600' }, box, ' ', title), note, ' ', reset,
      el('div', { style: 'color:var(--text-dim);font-size:.85rem;margin:.2rem 0 0 1.6rem' }, hint)));
  });
  const attesters = el('select', null, ...[2, 1].map(n => el('option', { value: n }, String(n))));
  attesters.value = String(cur.features.attesters_per_person);
  card.appendChild(el('div', { style: 'margin-top:.8rem' },
    el('label', null, 'Servers per person that may confirm addresses ', attesters)));
  const ceiling = el('input', { type: 'number', step: '0.01', min: '0', style: 'width:6rem', placeholder: 'none' });
  ceiling.value = cur.features.max_kwh_price || '';
  card.appendChild(el('div', { style: 'margin-top:.8rem' },
    el('label', null, 'Price ceiling for credits: at most ', ceiling, ' per kWh (in the hosts\' currency; empty: none)')));
  const msg = el('span', { style: 'margin-left:.8rem' });
  card.appendChild(el('div', { style: 'margin-top:1rem' },
    el('button', { className: 'btn-primary', onClick: async () => {
      const next = Object.assign({}, prof, { preset: preset.value, attesters_per_person: Number(attesters.value),
        max_kwh_price: Number(ceiling.value) || 0 });
      try {
        await this.api('/v1/admin/profile', { method: 'PUT', body: JSON.stringify(next) });
        msg.textContent = 'Saved';
      } catch (e) {
        msg.textContent = e.message || String(e);
      }
    }}, 'Save'), msg));
  preset.addEventListener('change', draw);
  draw();
  container.appendChild(card);

  // Verifiers: people the network trusts to verify identities in person.
  const [vers, devs] = await Promise.all([this.api('/v1/admin/verifiers'), this.api('/v1/admin/devices')]);
  const owners = {};
  (devs || []).forEach(d => { if (d.owner) owners[d.owner] = d.owner_display || d.owner; });
  const chosen = new Set((vers || []).map(v => v.owner));
  const vcard = el('div', { className: 'role-card' },
    el('h3', null, 'Verifiers'),
    el('p', { className: 'ap-hint' }, 'They check people\'s identity in person. The network sees who verified whom; ' +
      'names and addresses stay sealed, opened only by the verifier together with a co-owner who was wronged.'));
  const boxes = Object.entries(owners).map(([id, name]) => {
    const b = el('input', { type: 'checkbox' });
    b.checked = chosen.has(id);
    vcard.appendChild(el('div', { style: 'margin-top:.4rem' }, el('label', null, b, ' ', name)));
    return [id, name, b];
  });
  if (!boxes.length) vcard.appendChild(el('p', null, 'No owners in the network yet.'));
  const vmsg = el('span', { style: 'margin-left:.8rem' });
  vcard.appendChild(el('div', { style: 'margin-top:1rem' },
    el('button', { className: 'btn-primary', onClick: async () => {
      const next = boxes.filter(([, , b]) => b.checked).map(([owner, name]) => ({ owner, name }));
      try { await this.api('/v1/admin/verifiers', { method: 'PUT', body: JSON.stringify(next) }); vmsg.textContent = 'Saved'; }
      catch (e) { vmsg.textContent = e.message || String(e); }
    }}, 'Save verifiers'), vmsg));
  container.appendChild(vcard);
}

// --- Resources: exclusive hardware (a shared gaming PC), who holds it, bookings.
async function renderResources(container) {
  const [rs, devs] = await Promise.all([this.api('/v1/admin/resources'), this.api('/v1/admin/devices')]);
  const { el } = this;
  container.innerHTML = '';
  container.appendChild(el('h1', null, 'Resources'));
  container.appendChild(el('p', { className: 'ap-hint' },
    'Hardware one person uses at a time — a shared gaming PC, say. People book them from their devices; a play machine then runs the holder\'s own session (their Steam, their saves) and streams it to them.'));
  // Change the policy's resources and save it.
  const savePolicy = async (change) => {
    const policy = await this.api('/v1/admin/policy');
    policy.resources = policy.resources || [];
    change(policy);
    await this.api('/v1/admin/policy', { method: 'PUT', body: JSON.stringify(policy) });
    this.render();
  };
  const t = s => new Date(s).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' });
  (rs || []).forEach(r => {
    let state = 'free';
    if (r.present) state = 'someone is at the machine';
    else if (r.hold) state = 'held by ' + r.hold.who + ' (' + r.hold.class + ') until ' + t(r.hold.until);
    else if (!r.offered) state = 'not offered right now (volunteer mode)';
    const play = r.play;
    const card = el('div', { className: 'role-card' },
      el('h3', null, r.name, el('span', { style: 'font-weight:400;color:var(--text-dim);margin-left:.5rem;font-size:.85rem' }, 'on ' + r.host + ' · ' + state)),
      el('div', { className: 'meta' },
        'Classes: ' + r.classes.map(c => c.name + ' (' + c.for.join(', ') + (c.weekly_hours ? ', ' + c.weekly_hours + ' h/week' : '') + ')').join(' > ') +
        ((r.shares || []).length ? ' · shares: ' + r.shares.join(', ') : '') + (r.volunteer ? ' · volunteer mode' : '')));
    if (play) {
      card.appendChild(el('div', { className: 'meta' }, 'Play machine: ' + (play.width || 1920) + '×' + (play.height || 1080) + ' at ' +
        (play.fps || 60) + ' fps, ' + ((play.bitrate || 20000) / 1000) + ' Mbit/s' + (play.performance ? ', GPU held at high clocks during sessions' : '') +
        ' · image ' + play.image + (play.command ? ' · runs ' + play.command.join(' ') : ' · runs Steam')));
      // Picture settings. Measured on an RX 7600: about 250 Mpixel/s, so
      // 1080p120, 1440p60 or 4K30.
      const presets = [['1080p, 120 fps (snappiest)', 1920, 1080, 120, 30000], ['1440p, 60 fps (sharper)', 2560, 1440, 60, 40000],
        ['4K, 30 fps', 3840, 2160, 30, 50000], ['720p, 60 fps (weak networks)', 1280, 720, 60, 8000]];
      const sel = el('select', null, ...presets.map((p, i) => el('option', { value: String(i) }, p[0])));
      const cur = presets.findIndex(p => p[1] === (play.width || 1920) && p[2] === (play.height || 1080) && p[3] === (play.fps || 60));
      if (cur >= 0) sel.value = String(cur);
      const perf = el('input', { type: 'checkbox' });
      perf.checked = !!play.performance;
      const save = el('button', { className: 'btn btn-sm' }, 'Save');
      save.onclick = async () => {
        save.disabled = true;
        const [, w, h, f, b] = presets[+sel.value];
        try {
          await savePolicy(pol => {
            const x = pol.resources.find(y => y.name === r.name);
            Object.assign(x.play, { width: w, height: h, fps: f, bitrate: b, performance: perf.checked });
          });
        } catch (e) { save.textContent = e.message; }
      };
      card.appendChild(el('div', { className: 'ap-row', style: 'margin-top:.4rem' },
        el('label', null, 'Picture'), sel, el('label', { style: 'margin-left:.8rem' }, perf, ' high GPU clocks while playing (costs power)'), save));
    }
    const list = el('div', { style: 'margin-top:.4rem' });
    if (!r.bookings.length) list.appendChild(el('div', { className: 'meta' }, 'No bookings.'));
    r.bookings.forEach(b => {
      const rel = el('button', { className: 'btn btn-sm', style: 'margin-left:.5rem' }, 'Release');
      rel.onclick = async () => {
        rel.disabled = true;
        try { await this.api('/v1/bookings/' + encodeURIComponent(b.id), { method: 'DELETE' }); }
        catch (e) { rel.textContent = e.message; return; }
        this.render();
      };
      list.appendChild(el('div', { className: 'meta' }, t(b.from) + ' – ' + t(b.until) + ' · ' + b.who + ' (' + b.class + ')', rel));
    });
    card.appendChild(list);
    const rm = el('button', { className: 'btn btn-sm', style: 'margin-top:.4rem' }, 'Remove resource');
    rm.onclick = () => savePolicy(pol => { pol.resources = pol.resources.filter(y => y.name !== r.name); }).catch(e => { rm.textContent = e.message; });
    card.appendChild(rm);
    container.appendChild(card);
  });
  if (!(rs || []).length) container.appendChild(el('p', null, 'No resources yet.'));

  // A new play machine: everyone may book it, first come first served.
  container.appendChild(el('h3', null, 'New play machine'));
  container.appendChild(el('p', { className: 'ap-hint' },
    'The machine runs the agent with -sandbox-user and has the play image loaded (play/Containerfile). Players book it and press Play in their app.'));
  const name = el('input', { placeholder: 'name, e.g. living-room-pc' });
  const dev = el('select', null, ...(devs || []).map(d => el('option', { value: d.name }, d.name)));
  const image = el('input', { value: 'localhost/ratlines-play:0' });
  const add = el('button', { className: 'btn' }, 'Add');
  add.onclick = async () => {
    if (!name.value.trim()) return;
    add.disabled = true;
    try {
      await savePolicy(pol => pol.resources.push({ name: name.value.trim(), device: dev.value,
        classes: [{ name: 'everyone', for: ['*'] }],
        play: { image: image.value.trim(), width: 1920, height: 1080, fps: 120, bitrate: 30000, performance: false } }));
    } catch (e) { add.disabled = false; add.textContent = e.message; }
  };
  container.appendChild(el('div', { className: 'ap-row' }, el('label', null, 'Name'), name));
  container.appendChild(el('div', { className: 'ap-row' }, el('label', null, 'Machine'), dev));
  container.appendChild(el('div', { className: 'ap-row' }, el('label', null, 'Image'), image));
  container.appendChild(add);
}
