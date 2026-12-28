// SilicaProxy Console — theme toggle, CSRF for htmx, charts, small behaviours.
(function () {
  'use strict';

  // ── Theme (persisted) ───────────────────────────────────────────────────
  const stored = localStorage.getItem('console-theme');
  const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.dataset.theme = stored || (prefersDark ? 'dark' : 'light');

  window.toggleTheme = function () {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    localStorage.setItem('console-theme', next);
    renderCharts(document);
  };

  // ── Side menu, collapsed to its icons (persisted) ──────────────────────
  document.documentElement.dataset.menu = localStorage.getItem('console-menu') === 'collapsed' ? 'collapsed' : 'open';

  const mobile = window.matchMedia('(max-width: 900px)');

  window.toggleMenu = function () {
    // On a narrow screen the menu slides over the page and is never persisted.
    if (mobile.matches) {
      document.documentElement.dataset.mobileMenu = document.documentElement.dataset.mobileMenu === 'open' ? '' : 'open';
      syncMenuButton();
      return;
    }
    const next = document.documentElement.dataset.menu === 'collapsed' ? 'open' : 'collapsed';
    document.documentElement.dataset.menu = next;
    localStorage.setItem('console-menu', next);
    syncMenuButton();
  };

  function syncMenuButton() {
    const button = document.querySelector('.menu-toggle');
    if (!button) return;
    const open = mobile.matches ? document.documentElement.dataset.mobileMenu === 'open' : document.documentElement.dataset.menu === 'open';
    button.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  document.addEventListener('DOMContentLoaded', syncMenuButton);

  // ── CSRF token on every htmx request ────────────────────────────────────
  document.addEventListener('htmx:config:request', function (event) {
    const token = document.querySelector('meta[name="_csrf"]');
    const header = document.querySelector('meta[name="_csrf_header"]');
    if (token && header) {
      event.detail.ctx.request.headers[header.content] = token.content;
    }
  });

  // ── Charts (Chart.js) ───────────────────────────────────────────────────
  const charts = new Map();

  function css(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function renderCharts(root) {
    if (!window.Chart) return;
    root.querySelectorAll('canvas[data-chart]').forEach(function (canvas) {
      const spec = JSON.parse(canvas.dataset.chart);
      if (charts.has(canvas)) charts.get(canvas).destroy();
      const text = css('--text-2');
      const grid = css('--border');
      const colors = { allow: css('--allow'), block: css('--block'), retry: css('--retry'), would: css('--would'), primary: css('--primary') };
      const chart = new Chart(canvas, {
        type: 'bar',
        data: {
          labels: spec.labels,
          datasets: spec.series.map(function (s) {
            return { label: s.label, data: s.data, backgroundColor: colors[s.color] || s.color, borderRadius: 3, maxBarThickness: 28 };
          })
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          interaction: { mode: 'index', intersect: false },
          scales: {
            x: { stacked: true, ticks: { color: text, maxRotation: 0, autoSkip: true, maxTicksLimit: 12 }, grid: { display: false } },
            y: { stacked: true, beginAtZero: true, ticks: { color: text, precision: 0 }, grid: { color: grid } }
          },
          plugins: { legend: { labels: { color: text, boxWidth: 12, boxHeight: 12 } } }
        }
      });
      charts.set(canvas, chart);
    });
  }

  document.addEventListener('DOMContentLoaded', function () { renderCharts(document); });
  document.addEventListener('htmx:after:swap', function () {
    renderCharts(document);
    // A link to an anchor of content loaded afterwards (/#alerts) : scroll once it is there.
    if (window.location.hash.length > 1) {
      const anchor = document.getElementById(window.location.hash.substring(1));
      if (anchor && !anchor.dataset.scrolled) {
        anchor.dataset.scrolled = 'yes';
        anchor.scrollIntoView({ block: 'start' });
      }
    }
  });

  // ── Decision drawer : focus, shareable link, close ─────────────────────
  function contextPath() {
    const meta = document.querySelector('meta[name="context-path"]');
    return meta ? meta.content : '/';
  }

  let drawerOpener = null;

  function drawerUrl(add) {
    const url = new URL(window.location.href);
    url.searchParams.delete('decision');
    url.searchParams.delete('ts');
    // Only a decision has a shareable link.
    if (add && add.decision) {
      url.searchParams.set('decision', add.decision);
      url.searchParams.set('ts', add.ts);
    }
    return url;
  }

  window.closeDrawer = function () {
    const drawer = document.getElementById('drawer');
    if (!drawer || !drawer.innerHTML) return;
    drawer.innerHTML = '';
    history.replaceState(history.state, '', drawerUrl(null));
    if (drawerOpener && document.body.contains(drawerOpener)) drawerOpener.focus();
    drawerOpener = null;
  };

  window.copyDrawerLink = function (button) {
    const done = function () {
      const label = button.textContent;
      button.textContent = button.dataset.done || '✓';
      setTimeout(function () { button.textContent = label; }, 1800);
    };
    if (navigator.clipboard) {
      navigator.clipboard.writeText(window.location.href).then(done);
    }
  };

  document.addEventListener('htmx:before:request', function (event) {
    const ctx = event.detail.ctx;
    if (ctx.target && ctx.target.id === 'drawer') drawerOpener = ctx.sourceElement;
  });

  document.addEventListener('htmx:after:swap', function (event) {
    const target = event.detail.ctx.target;
    if (!target || target.id !== 'drawer') return;
    const aside = target.querySelector('.drawer');
    if (!aside) return;
    history.replaceState(history.state, '', drawerUrl(aside.dataset));
    aside.focus();
  });

  // Rows open with the keyboard too.
  document.addEventListener('keydown', function (event) {
    const row = event.target.closest && event.target.closest('tr.clickable');
    if (row && (event.key === 'Enter' || event.key === ' ') && event.target === row) {
      event.preventDefault();
      row.click();
    }
  });

  // Keep the focus inside the open drawer.
  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Tab') return;
    const aside = document.querySelector('#drawer .drawer');
    if (!aside) return;
    const focusable = aside.querySelectorAll('a[href], button:not([disabled]), summary, [tabindex]:not([tabindex="-1"])');
    if (!focusable.length) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && (document.activeElement === first || document.activeElement === aside)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });

  // A link with ?decision=…&ts=… reopens the drawer.
  window.addEventListener('load', function () {
    const params = new URLSearchParams(window.location.search);
    const id = params.get('decision');
    const ts = params.get('ts');
    if (id && /^\d+$/.test(id) && ts && window.htmx) {
      htmx.ajax('GET', contextPath() + 'decisions/' + id + '?ts=' + encodeURIComponent(ts), { target: '#drawer', swap: 'innerHTML' });
    }
  });

  // ── Keyboard : Escape closes, "/" focuses the global search ─────────────
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') {
      window.closeDrawer();
      if (document.documentElement.dataset.mobileMenu === 'open') window.toggleMenu();
      return;
    }
    const typing = event.target.closest && event.target.closest('input, textarea, select, [contenteditable]');
    if (event.key === '/' && !typing && !event.ctrlKey && !event.metaKey && !event.altKey) {
      const search = document.getElementById('global-search');
      if (search) {
        event.preventDefault();
        search.focus();
        search.select();
      }
    }
  });

  // ── Confirmation for destructive actions (styled dialog) ────────────────
  function confirmTarget(form) {
    const value = function (name) {
      const input = form.querySelector('[name="' + name + '"]');
      return input && input.value ? input.value : '';
    };
    const name = value('name');
    if (!name) return '';
    const version = value('version');
    return (value('eco') ? value('eco') + ' · ' : '') + name + (version ? '@' + version : '');
  }

  document.addEventListener('submit', function (event) {
    const form = event.target;
    const message = form.dataset.confirm;
    if (!message || form.dataset.confirmed === 'yes') return;
    event.preventDefault();
    const dialog = document.getElementById('confirm-dialog');
    if (!dialog || typeof dialog.showModal !== 'function') {
      if (window.confirm(message)) { form.dataset.confirmed = 'yes'; form.requestSubmit(event.submitter); }
      return;
    }
    dialog.querySelector('.confirm-message').textContent = message;
    const target = confirmTarget(form);
    const targetBox = dialog.querySelector('.confirm-target');
    targetBox.textContent = target;
    targetBox.hidden = !target;
    dialog.onclose = function () {
      if (dialog.returnValue === 'ok') {
        form.dataset.confirmed = 'yes';
        form.requestSubmit(event.submitter);
      }
    };
    dialog.returnValue = '';
    dialog.showModal();
  }, true);

  // ── Copy buttons ─────────────────────────────────────────────────────────
  document.addEventListener('click', function (event) {
    const button = event.target.closest && event.target.closest('[data-copy], [data-copy-from]');
    if (!button || !navigator.clipboard) return;
    let text = button.dataset.copy;
    if (text === undefined) {
      const source = document.querySelector(button.dataset.copyFrom);
      text = source ? source.textContent.trim() : '';
    }
    navigator.clipboard.writeText(text).then(function () {
      button.classList.add('copied');
      const title = button.title;
      button.title = button.dataset.done || '✓';
      setTimeout(function () { button.classList.remove('copied'); button.title = title; }, 1500);
    });
  });

  // ── Small page behaviours ────────────────────────────────────────────────
  document.addEventListener('DOMContentLoaded', function () {
    // The alert count in the tab title, visible when the tab is in the background.
    const alerts = Number(document.body.dataset.alerts || 0);
    if (alerts > 0) document.title = '(' + alerts + ') ' + document.title;

    // Success messages go away by themselves.
    document.querySelectorAll('.flash[data-autohide]').forEach(function (flash) {
      setTimeout(function () { flash.classList.add('fading'); }, 6000);
      setTimeout(function () { flash.remove(); }, 6600);
    });

    // Decisions : From / To only make sense with the "custom" period.
    document.querySelectorAll('select[data-custom-period]').forEach(function (select) {
      const form = select.form;
      const sync = function () {
        const custom = select.value === 'custom';
        form.querySelectorAll('.custom-period').forEach(function (field) {
          field.hidden = !custom;
          field.querySelectorAll('input').forEach(function (input) { input.disabled = !custom; });
        });
      };
      select.addEventListener('change', sync);
      sync();
    });

    // Decisions : secondary filters behind "More filters".
    document.querySelectorAll('[data-toggle-more]').forEach(function (button) {
      const more = button.form.querySelector('.more-filters');
      button.addEventListener('click', function () {
        const open = more.classList.toggle('open');
        button.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
    });

    // Package fields : names requested recently, as a <datalist>.
    document.querySelectorAll('input[data-suggest]').forEach(function (input, index) {
      const list = document.createElement('datalist');
      list.id = 'suggest-' + index;
      input.after(list);
      input.setAttribute('list', list.id);
      let timer = null;
      let last = '';
      input.addEventListener('input', function () {
        clearTimeout(timer);
        timer = setTimeout(function () {
          const q = input.value.trim();
          const ecoField = document.querySelector(input.dataset.suggest);
          const eco = ecoField ? ecoField.value : '';
          if (q.length < 2 || q + '|' + eco === last) return;
          last = q + '|' + eco;
          fetch(contextPath() + 'packages/suggest?eco=' + encodeURIComponent(eco) + '&q=' + encodeURIComponent(q),
            { headers: { Accept: 'application/json' } })
            .then(function (r) { return r.ok ? r.json() : []; })
            .then(function (names) {
              list.replaceChildren.apply(list, names.map(function (n) {
                const option = document.createElement('option');
                option.value = n;
                return option;
              }));
            })
            .catch(function () { /* no suggestions */ });
        }, 250);
      });
    });

    // Packages : remember the package pages opened, for the search page.
    const pkg = document.querySelector('[data-recent-name]');
    if (pkg) {
      try {
        const entry = { eco: pkg.dataset.recentEco, name: pkg.dataset.recentName };
        const list = JSON.parse(localStorage.getItem('console-recent-packages') || '[]')
          .filter(function (e) { return !(e.eco === entry.eco && e.name === entry.name); });
        list.unshift(entry);
        localStorage.setItem('console-recent-packages', JSON.stringify(list.slice(0, 10)));
      } catch (e) { /* storage unavailable */ }
    }
    const recent = document.getElementById('recent-packages');
    if (recent) {
      let list = [];
      try { list = JSON.parse(localStorage.getItem('console-recent-packages') || '[]'); } catch (e) { list = []; }
      const ul = recent.querySelector('ul');
      list.forEach(function (e) {
        const li = document.createElement('li');
        const a = document.createElement('a');
        a.href = contextPath() + 'packages/view?eco=' + encodeURIComponent(e.eco) + '&name=' + encodeURIComponent(e.name);
        a.textContent = e.name;
        const eco = document.createElement('span');
        eco.className = 'eco';
        eco.textContent = e.eco + ' ';
        li.appendChild(eco);
        li.appendChild(a);
        ul.appendChild(li);
      });
      recent.hidden = list.length === 0;
    }
  });
})();
