/* PatchPilot frontend
 * Real Express / SQLite backend.
 * Server data is rendered using textContent.
 */

const USE_MOCK = false;

const API_BASE = '/api';
const MAX_UPLOAD = 1024 * 1024;

const ACTIVE = [
  'open',
  'in_progress',
  'reopened',
  'awaiting_retest'
];

/* ================= ERROR MESSAGES ================= */

const FRIENDLY = {
  E_AUTH:
    'Please sign in to continue. Your session may have expired.',

  E_FORBIDDEN:
    'You do not have permission to do that.',

  E_VALIDATION:
    'Some of the information is not valid. Please check it and try again.',

  E_TOO_BIG:
    'That file is too large. The maximum size is 1 MB.',

  E_RATE:
    'Too many tries. Please wait a minute and try again.',

  E_SERVER:
    'Something went wrong on our side. Please try again later.'
};

function friendly(code) {
  return FRIENDLY[code] || FRIENDLY.E_SERVER;
}

/* ================= DOM HELPERS ================= */

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);

  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') {
      e.className = v;

    } else if (k === 'text') {
      e.textContent = v;

    } else if (v !== false && v != null) {
      e.setAttribute(k, v);
    }
  }

  kids.flat().forEach(c => {
    e.append(
      c instanceof Node
        ? c
        : document.createTextNode(String(c))
    );
  });

  return e;
}

const $ = id => document.getElementById(id);

function clear(node) {
  if (!node) return;

  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function showMessage(text, kind) {
  const box = $('message');

  if (!box) return;

  clear(box);

  if (text) {
    box.append(
      h('div', {
        class: 'msg ' + (kind || 'error'),
        text
      })
    );
  }
}

function showError(err) {
  const code = err && err.code
    ? err.code
    : 'E_SERVER';

  if (
    code === 'E_AUTH' &&
    document.body.dataset.page !== 'login'
  ) {
    sessionStorage.removeItem('pp_user');
    sessionStorage.removeItem('pp_csrf');

    sessionStorage.setItem(
      'pp_flash',
      friendly('E_AUTH')
    );

    location.href = 'login.html';

    return;
  }

  showMessage(
    friendly(code),
    'error'
  );
}

/* ================= CONFIRMATION ================= */

function confirmAction(text) {
  const dlg = $('confirm');

  if (!dlg || typeof dlg.showModal !== 'function') {
    return Promise.resolve(
      window.confirm(text)
    );
  }

  $('confirm-text').textContent = text;

  return new Promise(resolve => {
    dlg.addEventListener(
      'close',
      () => resolve(dlg.returnValue === 'yes'),
      { once: true }
    );

    dlg.returnValue = 'no';

    dlg.showModal();
  });
}

/* ================= SESSION ================= */

function getUser() {
  try {
    return JSON.parse(
      sessionStorage.getItem('pp_user')
    );

  } catch (e) {
    return null;
  }
}

function requireLogin() {
  const u = getUser();

  if (!u) {
    location.href = 'login.html';

    return null;
  }

  return u;
}

const canWork = u =>
  u && (
    u.role === 'analyst' ||
    u.role === 'admin'
  );

function buildHeader(user) {
  const top = $('top');

  if (!top) return;

  const page = document.body.dataset.page;

  const link = (href, label, key) =>
    h('a', {
      href,
      'aria-current':
        page === key ? 'page' : null,
      text: label
    });

  const nav = h(
    'nav',
    {
      'aria-label': 'Main'
    },

    link(
      'dashboard.html',
      'Dashboard',
      'dashboard'
    )
  );

  if (canWork(user)) {
    nav.append(
      link(
        'import.html',
        'Import',
        'import'
      )
    );
  }

  if (user.role === 'admin') {
    nav.append(
      link(
        'admin.html',
        'Admin',
        'admin'
      )
    );
  }

  const out = h('button', {
    type: 'button',
    class: 'secondary',
    text: 'Log out'
  });

  out.addEventListener('click', async () => {
    try {
      await api(
        'POST',
        '/logout'
      );

    } catch (err) {
      if (err.code !== 'E_AUTH') {
        showError(err);

        return;
      }
    }

    sessionStorage.clear();

    location.href = 'login.html';
  });

  clear(top);

  top.append(
    h('span', {
      class: 'brand',
      text: 'PatchPilot'
    }),

    nav,

    h(
      'div',
      {
        class: 'who'
      },

      h('span', {
        text:
          user.username +
          ' (' +
          user.role +
          ')'
      }),

      out
    )
  );
}

/* ================= DATE HELPERS ================= */

function todayStr() {
  return new Date()
    .toISOString()
    .slice(0, 10);
}

function isOverdue(f) {
  return (
    ACTIVE.includes(f.status) &&
    f.dueDate &&
    todayStr() > f.dueDate
  );
}

const pretty = s =>
  String(s).replace(/_/g, ' ');

/* ================= API WRAPPER ================= */

async function api(method, path, body) {
  const opts = {
    method,
    credentials: 'same-origin',
    headers: {}
  };

  const csrf = sessionStorage.getItem(
    'pp_csrf'
  );

  if (csrf && method !== 'GET') {
    opts.headers['X-CSRF-Token'] = csrf;
  }

  if (body instanceof FormData) {
    opts.body = body;

  } else if (body !== undefined) {
    opts.headers['Content-Type'] =
      'application/json';

    opts.body = JSON.stringify(body);
  }

  let res;

  try {
    res = await fetch(
      API_BASE + path,
      opts
    );

  } catch (err) {
    throw Object.assign(
      new Error('E_SERVER'),
      {
        code: 'E_SERVER'
      }
    );
  }

  const type =
    res.headers.get('content-type') || '';

  const data = type.includes('json')
    ? await res.json().catch(() => ({}))
    : await res.text();

  if (!res.ok) {
    throw Object.assign(
      new Error('API request failed'),
      {
        code:
          (data && data.error) ||
          'E_SERVER',

        data
      }
    );
  }

  return data;
}

/* ================= SHARED RENDERING ================= */

function priorityBadge(p) {
  return h('span', {
    class: 'badge b-' + p,
    text: p
  });
}

function statusBadge(s) {
  return h('span', {
    class: 'badge b-status',
    text: pretty(s)
  });
}

function listOf(data) {
  return Array.isArray(data)
    ? data
    : (
        data &&
        (data.findings || data.items)
      ) || [];
}

const pages = {};

/* ================= LOGIN PAGE ================= */

pages.login = function () {
  const flash = sessionStorage.getItem(
    'pp_flash'
  );

  if (flash) {
    showMessage(
      flash,
      'warn'
    );

    sessionStorage.removeItem(
      'pp_flash'
    );
  }

  $('login-form').addEventListener(
    'submit',

    async e => {
      e.preventDefault();

      showMessage('');

      try {
        sessionStorage.removeItem(
          'pp_csrf'
        );

        sessionStorage.removeItem(
          'pp_user'
        );

        const res = await api(
          'POST',
          '/login',
          {
            username:
              $('username').value.trim(),

            password:
              $('password').value
          }
        );

        const u = res.user || res;

        const csrfRes = await api(
          'GET',
          '/csrf-token'
        );

        if (!csrfRes.csrfToken) {
          throw Object.assign(
            new Error('Missing CSRF token'),
            {
              code: 'E_SERVER'
            }
          );
        }

        sessionStorage.setItem(
          'pp_user',

          JSON.stringify({
            username: u.username,
            role: u.role
          })
        );

        sessionStorage.setItem(
          'pp_csrf',
          csrfRes.csrfToken
        );

        location.href = 'dashboard.html';

      } catch (err) {
        $('password').value = '';

        showError(err);
      }
    }
  );
};

/* ================= DASHBOARD PAGE ================= */

pages.dashboard = async function (user) {
  let findings = [];
  let metrics = null;

  try {
    [findings, metrics] =
      await Promise.all([
        api('GET', '/findings').then(listOf),

        api('GET', '/metrics')
      ]);

  } catch (err) {
    return showError(err);
  }

  const fill = (id, values) => {
    [...new Set(values)]
      .sort()
      .forEach(v => {
        $(id).append(
          h('option', {
            value: v,
            text: pretty(v)
          })
        );
      });
  };

  fill(
    'f-status',
    findings.map(f => f.status)
  );

  fill(
    'f-priority',
    findings.map(f => f.priority)
  );

  fill(
    'f-owner',
    findings.map(f => f.owner)
  );

  $('m-total').textContent =
    metrics.total;

  $('m-open').textContent = metrics.open;

  $('m-overdue').textContent =
    metrics.overdue;

  $('m-sla').textContent =
    metrics.slaPercent + '%';

  /* ---------- Dashboard charts ---------- */

 function drawCharts() {
  if (typeof Chart === 'undefined') {
    return;
  }

  Chart.defaults.color = '#a5a5bd';
  Chart.defaults.borderColor = '#2b2b49';
  Chart.defaults.font.family = 'Inter, Arial, sans-serif';

  const colors = {
    Critical: '#ef6464',
    High: '#f59b48',
    Medium: '#eabf48',
    Low: '#4dc990'
  };

    const byPriority =
      metrics.byPriority || {};

    const order = [
      'Critical',
      'High',
      'Medium',
      'Low'
    ].filter(k => byPriority[k]);

    const statusCount = {};

    findings.forEach(f => {
      statusCount[f.status] =
        (statusCount[f.status] || 0) + 1;
    });

    new Chart(
      $('chart-priority'),

      {
        type: 'doughnut',

        data: {
          labels: order,

          datasets: [{
            data: order.map(
              k => byPriority[k]
            ),

            backgroundColor: order.map(
              k => colors[k]
            )
          }]
        },

        options: {
          maintainAspectRatio: false,

          plugins: {
            legend: {
              position: 'bottom'
            }
          }
        }
      }
    );

    new Chart(
      $('chart-status'),

      {
        type: 'bar',

        data: {
          labels:
            Object.keys(statusCount)
              .map(pretty),

          datasets: [{
            label: 'Findings',

            data:
              Object.values(statusCount),

            backgroundColor:
              '#7357ff'
          }]
        },

        options: {
          maintainAspectRatio: false,

          plugins: {
            legend: {
              display: false
            }
          },

          scales: {
            y: {
              beginAtZero: true,

              ticks: {
                precision: 0
              }
            }
          }
        }
      }
    );
  }

  drawCharts();

  /* ---------- Findings table ---------- */

  function render() {
    const s = $('f-status').value;
    const p = $('f-priority').value;
    const o = $('f-owner').value;

    const q = $('f-search')
      .value
      .trim()
      .toLowerCase();

    const od = $('f-overdue').checked;

    const list = findings.filter(f =>
      (!s || f.status === s) &&

      (!p || f.priority === p) &&

      (!o || f.owner === o) &&

      (!od || isOverdue(f)) &&

      (
        !q ||
        [
          f.title,
          f.cve,
          f.asset,
          f.id
        ].some(
          x => String(x || '')
            .toLowerCase()
            .includes(q)
        )
      )
    ).sort(
      (a, b) =>
        b.priorityScore - a.priorityScore
    );

    $('count').textContent =
      `Showing ${list.length} of ${findings.length} findings`;

    const body = $('rows');

    clear(body);

    if (!list.length) {
      body.append(
        h(
          'tr',
          {},

          h('td', {
            colspan: 8,
            class: 'muted',

            text:
              'No findings match these filters.'
          })
        )
      );
    }

    list.forEach(f => {
      const overdue = isOverdue(f);

      const due = h(
        'td',
        {},
        f.dueDate || '-'
      );

      if (overdue) {
        due.append(
          ' ',

          h('span', {
            class: 'badge b-overdue',
            text: 'overdue'
          })
        );
      }

      body.append(
        h(
          'tr',
          {
            class:
              overdue ? 'overdue' : ''
          },

          h(
            'td',
            {},

            h('a', {
              href:
                'detail.html?id=' +
                encodeURIComponent(f.id),

              text: f.id
            })
          ),

          h('td', {
            text: f.title
          }),

          h('td', {
            text: f.asset
          }),

          h(
            'td',
            {},
            priorityBadge(f.priority)
          ),

          h('td', {
            text: f.priorityScore
          }),

          h(
            'td',
            {},
            statusBadge(f.status)
          ),

          h('td', {
            text: f.owner
          }),

          due
        )
      );
    });
  }

  [
    'f-status',
    'f-priority',
    'f-owner'
  ].forEach(id => {
    $(id).addEventListener(
      'change',
      render
    );
  });

  $('f-search').addEventListener(
    'input',
    render
  );

  $('f-overdue').addEventListener(
    'change',
    render
  );

  render();

  /* ---------- CSV export ---------- */

  if (canWork(user)) {
    const btn = h('button', {
      type: 'button',
      text: 'Export sanitized CSV'
    });

    btn.addEventListener(
      'click',

      async () => {
        showMessage('');

        try {
          const res = await fetch(
            API_BASE + '/export',

            {
              credentials: 'same-origin'
            }
          );

          if (!res.ok) {
            const data =
              await res.json()
                .catch(() => ({}));

            throw Object.assign(
              new Error('Export failed'),

              {
                code:
                  data.error || 'E_SERVER'
              }
            );
          }

          const blob = await res.blob();

          const url =
            URL.createObjectURL(blob);

          const a = h('a', {
            href: url,

            download:
              'patchpilot_report.csv'
          });

          document.body.append(a);

          a.click();
          a.remove();

          setTimeout(
            () => URL.revokeObjectURL(url),
            1000
          );

          showMessage(
            'Report downloaded.',
            'ok'
          );

        } catch (err) {
          showError(err);
        }
      }
    );

    $('export-row').append(btn);
  }
};

/* ================= IMPORT PAGE ================= */

pages.import = function (user) {
  if (!canWork(user)) {
    $('import-form')
      .closest('section')
      .hidden = true;

    return showMessage(
      friendly('E_FORBIDDEN'),
      'error'
    );
  }

  function renderImportResult(res) {
    const errors = Array.isArray(res.errors)
      ? res.errors

      : Array.isArray(res.errorList)
        ? res.errorList
        : [];

    const dups =
      Array.isArray(res.duplicates)
        ? res.duplicates
        : (res.duplicateDetails || []);

    const duplicateCount =
      Array.isArray(res.duplicates)
        ? dups.length
        : Number(res.duplicates) || 0;

    const errorCount =
      Array.isArray(res.errors)
        ? errors.length
        : Number(res.errors) || errors.length;

    const count =
      res.inserted ??
      res.imported ??
      0;

    $('result').hidden = false;

    const sum = $('result-summary');

    clear(sum);

    sum.append(
      h('div', {
        class:
          'msg ' +
          (errorCount ? 'error' : 'ok'),

        text: errorCount
          ? `Import found ${errorCount} problem(s). ${count} row(s) were accepted.`

          : `Import complete: ${count} finding(s) added.`
      })
    );

    if (duplicateCount) {
      sum.append(
        h('p', {
          text:
            `${duplicateCount} duplicate(s) were removed.`
        })
      );
    }

    const eb = $('errors');

    clear(eb);

    $('errors-wrap').hidden =
      !errors.length;

    errors.forEach(er => {
      eb.append(
        h(
          'tr',
          {},

          h('td', {
            text: er.row
          }),

          h('td', {
            text: er.code
          }),

          h('td', {
            text: er.message
          })
        )
      );
    });

    const db = $('dups');

    clear(db);

    $('dups-wrap').hidden =
      !dups.length;

    dups.forEach(d => {
      db.append(
        h(
          'tr',
          {},

          h('td', {
            text:
              d.finding &&
              typeof d.finding === 'object'

                ? d.finding.cve +
                  ' on ' +
                  d.finding.asset

                : d.finding
          }),

          h('td', {
            text: d.matchedId
          }),

          h('td', {
            text: d.reason
          })
        )
      );
    });
  }

  $('import-form').addEventListener(
    'submit',

    async e => {
      e.preventDefault();

      showMessage('');

      $('result').hidden = true;

      const file = $('file').files[0];

      if (!file) {
        return showMessage(
          friendly('E_VALIDATION')
        );
      }

      if (!/\.(csv|json)$/i.test(file.name)) {
        return showMessage(
          friendly('E_VALIDATION')
        );
      }

      if (file.size > MAX_UPLOAD) {
        return showMessage(
          friendly('E_TOO_BIG')
        );
      }

      const fd = new FormData();

      fd.append(
        'file',
        file
      );

      $('import-btn').disabled = true;

      try {
        const res = await api(
          'POST',
          '/import',
          fd
        );

        renderImportResult(res);

      } catch (err) {

        // Display row-level validation errors.

        if (
          err.code === 'E_VALIDATION' &&
          err.data &&
          Array.isArray(err.data.errors)
        ) {
          renderImportResult({
            inserted: 0,
            duplicates: 0,
            errors: err.data.errors
          });

        } else {
          showError(err);
        }

      } finally {
        $('import-btn').disabled = false;
      }
    }
  );
};

/* ================= FINDING DETAIL PAGE ================= */

pages.detail = async function (user) {
  const id =
    new URLSearchParams(location.search)
      .get('id') || '';

  if (!/^F-\d{4,}$/.test(id)) {
    return showMessage(
      friendly('E_VALIDATION')
    );
  }

  let f;

  try {
    f = await api(
      'GET',
      '/findings/' + id
    );

  } catch (err) {
    return showError(err);
  }

  $('title').textContent =
    `${f.id}: ${f.title}`;

  const sum = $('summary');

  clear(sum);

  const fields = [
    ['CVE', f.cve],
    ['CVSS', f.cvss],
    ['Asset', f.asset],

    [
      'Asset criticality',
      f.assetCriticality
    ],

    [
      'Internet facing',

      f.internetFacing === undefined
        ? '-'
        : f.internetFacing
          ? 'Yes'
          : 'No'
    ],

    ['Scanner', f.scanner],
    ['First seen', f.firstSeen],
    ['Owner', f.owner],
    ['Ownership rule', f.ownerReason],
    ['Scoring rule', f.scoreConfig ? `${f.scoreConfig.ruleVersion}; thresholds: ${f.scoreConfig.priorityBands.critical}/${f.scoreConfig.priorityBands.high}/${f.scoreConfig.priorityBands.medium}` : undefined],
    ['Risk acceptance expiry', f.endDate || undefined],
    ['Verified fix date', f.fixedAt || undefined],
    ['Recommended action', f.status === 'awaiting_retest' ? 'Retest and record evidence' : f.status === 'fixed' ? 'Monitor for recurrence' : f.status === 'accepted_risk' ? 'Review before expiry' : f.status === 'false_positive' ? 'Retain validation evidence' : 'Review affected asset and apply vendor-approved remediation']
  ];

  fields.forEach(([k, v]) => {
    if (v === undefined) return;

    sum.append(
      h('dt', {
        text: k
      }),

      h('dd', {
        text: v
      })
    );
  });

  sum.append(
    h('dt', {
      text: 'Priority'
    }),

    h(
      'dd',
      {},
      priorityBadge(f.priority),
      ' score ' + f.priorityScore
    )
  );

  sum.append(
    h('dt', {
      text: 'Status'
    }),

    h(
      'dd',
      {},
      statusBadge(f.status)
    )
  );

  /* ---------- Risk score explanation ---------- */

  const rs = $('reasons');

  clear(rs);

  (
    f.reasons ||
    ['Details are hidden for your role.']

  ).forEach(r => {
    rs.append(
      h('li', {
        text: r
      })
    );
  });

  /* ---------- Deadline ---------- */

  const od = isOverdue(f);

  $('deadline').textContent =
    f.dueDate

      ? `Due ${f.dueDate}` +

        (
          od
            ? ' (overdue)'

            : ACTIVE.includes(f.status)
              ? ''
              : ' (clock paused or finished)'
        )

      : 'No deadline';

  if (od) {
    $('deadline').classList.add(
      'b-overdue'
    );
  }

  /* ---------- History ---------- */

  const hs = $('history');

  clear(hs);

  const history =
    Array.isArray(f.history)
      ? f.history
      : [];

  history
    .slice()
    .reverse()

    .forEach(ev => {
      hs.append(
        h(
          'li',
          {},

          h('strong', {
            text: pretty(ev.action)
          }),

          ` by ${ev.user} at ${String(ev.time)
            .replace('T', ' ')
            .slice(0, 16)}`,

          h('div', {
            class: 'muted',

            text: ev.note || ''
          })
        )
      );
    });

  if (!history.length) {
    hs.append(
      h('li', {
        class: 'muted',

        text: canWork(user)

          ? 'No history recorded yet.'

          : 'No history available for your role.'
      })
    );
  }

  /* ---------- Permissions ---------- */

  if (!canWork(user)) {
    $('actions-card').hidden = true;

    $('retest-card').hidden = true;

    return;
  }

  const isActive =
    ['open','in_progress','reopened'].includes(f.status);

  const lastRetestStage = history
    .slice()
    .reverse()
    .find(ev =>
      [
        'mark_fixed',
        'retest_pass',
        'retest_fail'
      ].includes(ev.action)
    );

  const canRetest =
    f.status === 'awaiting_retest';

  $('actions-card').hidden =
    !isActive;

  $('retest-card').hidden =
    !canRetest;

  if (!isActive && !canRetest) {
    return;
  }

  /* ---------- Remediation actions ---------- */

  const acts = $('actions');

  clear(acts);

  let pending = null;

  const doStatus = async (
    action,
    extra
  ) => {
    showMessage('');

    try {
      await api(
        'POST',

        `/findings/${id}/status`,

        Object.assign(
          { action },
          extra || {}
        )
      );

      location.reload();

    } catch (err) {
      showError(err);
    }
  };

  const addBtn = (
    label,
    cls,
    fn
  ) => {
    const b = h('button', {
      type: 'button',
      class: cls || '',
      text: label
    });

    b.addEventListener(
      'click',
      fn
    );

    acts.append(b);
  };

  if (isActive) {
    if (f.status !== 'in_progress') {
      addBtn(
        'Start work',
        '',

        () => doStatus(
          'start_work'
        )
      );
    }

    if (f.status === 'in_progress') addBtn(
      'Mark fixed (send to retest)',

      'secondary',

      () => doStatus(
        'mark_fixed',

        {
          reason:
            'Fix applied, waiting for retest'
        }
      )
    );

    addBtn(
      'Mark false positive',

      'secondary',

      () => openReason(
        'mark_false_positive',

        'Why is this a false positive?',

        false
      )
    );

    if (user.role === 'admin') {
      addBtn(
        'Accept risk',

        'danger',

        () => openReason(
          'accept_risk',

          'Why is the risk accepted?',

          true
        )
      );
    }
  }

  /* ---------- Reason form ---------- */

  function openReason(
    action,
    label,
    needsDate
  ) {
    pending = action;

    $('reason-label').textContent =
      label;

    $('end-date-field').hidden =
      !needsDate;

    $('end-date').required =
      needsDate;

    $('reason-form').hidden =
      false;

    $('reason-text').focus();
  }

  $('reason-cancel').addEventListener(
    'click',

    () => {
      $('reason-form').hidden = true;

      pending = null;
    }
  );

  $('reason-form').addEventListener(
    'submit',

    async e => {
      e.preventDefault();

      if (!pending || !isActive) return;

      const extra = {
        reason:
          $('reason-text').value.trim()
      };

      if (!extra.reason) {
        return showMessage(
          friendly('E_VALIDATION')
        );
      }

      if (pending === 'accept_risk') {
        extra.endDate =
          $('end-date').value;

        if (!extra.endDate) {
          return showMessage(
            friendly('E_VALIDATION')
          );
        }

        const confirmed =
          await confirmAction(
            'Accepting risk pauses the deadline for this finding until the end date. Continue?'
          );

        if (!confirmed) return;
      } else if (pending === 'mark_false_positive' && !await confirmAction('Mark this finding as a false positive?')) return;

      doStatus(
        pending,
        extra
      );
    }
  );

  /* ---------- Retest ---------- */

  $('retest-form').addEventListener(
    'submit',

    async e => {
      e.preventDefault();

      if (!canRetest) return;

      showMessage('');

      const result =
        $('retest-result').value;

      const evidence =
        $('retest-evidence').value.trim();

      if (
        !evidence ||
        evidence.length > 500 ||
        !['pass', 'fail'].includes(result)
      ) {
        return showMessage(
          friendly('E_VALIDATION')
        );
      }

      try {
        await api(
          'POST',

          `/findings/${id}/retest`,

          {
            result,
            evidence
          }
        );

        location.reload();

      } catch (err) {
        showError(err);
      }
    }
  );
};

/* ================= ADMIN PAGE ================= */

pages.admin = async function (user) {
  let audit;

  /* ---------- Load audit log ---------- */

  try {
    audit = await api(
      'GET',
      '/audit'
    );

  } catch (err) {
    $('admin-content').hidden = true;

    return showError(err);
  }

  audit = Array.isArray(audit)
    ? audit
    : audit.entries || [];

  audit = audit.slice().sort(
    (a, b) => Number(b.id) - Number(a.id)
  );

  const body = $('audit');

  clear(body);

  audit.forEach(a => {

    const details =
      typeof a.details === 'object' &&
      a.details !== null

        ? JSON.stringify(
            a.details,
            null,
            2
          )

        : a.details ?? '-';

    body.append(
      h(
        'tr',
        {},

        h('td', {
          text: String(a.time)
            .replace('T', ' ')
            .slice(0, 19)
        }),

        h('td', {
          text: a.user
        }),

        h('td', {
          text: a.action
        }),

        h('td', {
          text: a.result
        }),

        h('td', {
          text: details
        })
      )
    );
  });

  /* ---------- Load real saved configuration ---------- */

  let cfg;

  try {
    cfg = await api(
      'GET',
      '/config'
    );

    if (
      !cfg ||
      !cfg.slaDays ||
      !cfg.weights ||
      !cfg.weights.assetPoints
    ) {
      throw Object.assign(
        new Error('Invalid configuration response'),

        {
          code: 'E_SERVER'
        }
      );
    }

  } catch (err) {
    $('config-form').hidden = true;

    return showError(err);
  }

  const set = (id, v) => {
    $(id).value = v;
  };

  /* ---------- Populate SLA settings ---------- */

  set(
    'sla-critical',
    cfg.slaDays.Critical
  );

  set(
    'sla-high',
    cfg.slaDays.High
  );

  set(
    'sla-medium',
    cfg.slaDays.Medium
  );

  set(
    'sla-low',
    cfg.slaDays.Low
  );

  /* ---------- Populate score weights ---------- */

  set(
    'w-cvss',
    cfg.weights.cvss
  );

  set(
    'w-internet',
    cfg.weights.internetFacing
  );

  set(
    'w-high',
    cfg.weights.assetPoints.high
  );

  set(
    'w-critical',
    cfg.weights.assetPoints.critical
  );

  /* ---------- Save configuration ---------- */

  $('config-form').addEventListener(
    'submit',

    async e => {
      e.preventDefault();

      showMessage('');

      const inputIds = [
        'sla-critical',
        'sla-high',
        'sla-medium',
        'sla-low',
        'w-cvss',
        'w-internet',
        'w-high',
        'w-critical'
      ];

      if (
        inputIds.some(
          id => $(id).value.trim() === ''
        )
      ) {
        return showMessage(
          friendly('E_VALIDATION')
        );
      }

      const n = id =>
        Number($(id).value);

      const next = {
        slaDays: {
          Critical: n('sla-critical'),
          High: n('sla-high'),
          Medium: n('sla-medium'),
          Low: n('sla-low')
        },

        weights: {
          cvss: n('w-cvss'),

          internetFacing:
            n('w-internet'),

          assetPoints: {
            low:
              cfg.weights.assetPoints.low,

            medium:
              cfg.weights.assetPoints.medium,

            high:
              n('w-high'),

            critical:
              n('w-critical')
          }
        }
      };

      /* ---------- Validate SLA ---------- */

      if (
        Object.values(next.slaDays)
          .some(v =>
            !Number.isInteger(v) ||
            v < 1 ||
            v > 365
          )
      ) {
        return showMessage(
          'SLA values must be whole numbers between 1 and 365.'
        );
      }

      /* ---------- Validate scoring weights ---------- */

      const weights = [
        next.weights.cvss,
        next.weights.internetFacing,
        next.weights.assetPoints.low,
        next.weights.assetPoints.medium,
        next.weights.assetPoints.high,
        next.weights.assetPoints.critical
      ];

      if (
        weights.some(v =>
          !Number.isFinite(v) ||
          v < 0
        )
      ) {
        return showMessage(
          'Risk scoring weights must be non-negative numbers.'
        );
      }

      /* ---------- Confirmation ---------- */

      const confirmed =
        await confirmAction(
          'These rules change deadlines and scores for findings. Save the changes?'
        );

      if (!confirmed) return;

      /* ---------- Convert to backend format ---------- */

      const payload = {
        sla_critical:
          next.slaDays.Critical,

        sla_high:
          next.slaDays.High,

        sla_medium:
          next.slaDays.Medium,

        sla_low:
          next.slaDays.Low,

        cvssMultiplier:
          next.weights.cvss,

        internetFacingBonus:
          next.weights.internetFacing,

        assetPoints_low:
          next.weights.assetPoints.low,

        assetPoints_medium:
          next.weights.assetPoints.medium,

        assetPoints_high:
          next.weights.assetPoints.high,

        assetPoints_critical:
          next.weights.assetPoints.critical
      };

      /* ---------- Save to backend ---------- */

      try {
        const response = await api(
          'PUT',

          '/config',

          payload
        );

        if (
          !Array.isArray(response.updated) ||
          response.updated.length === 0
        ) {
          throw Object.assign(
            new Error('No configuration updated'),

            {
              code: 'E_SERVER'
            }
          );
        }

        cfg = await api(
          'GET',
          '/config'
        );

        showMessage(
          `Rules saved successfully. ${response.recalculated} finding(s) recalculated.`,

          'ok'
        );

        setTimeout(
          () => location.reload(),

          1000
        );

      } catch (err) {
        showError(err);
      }
    }
  );
};

/* ================= APPLICATION START ================= */

document.addEventListener(
  'DOMContentLoaded',

  () => {
    const page =
      document.body.dataset.page;

    if (page === 'login') {
      return pages.login();
    }

    const user = requireLogin();

    if (!user) return;

    buildHeader(user);

    if (typeof pages[page] === 'function') {
      pages[page](user);
    }
  }
);