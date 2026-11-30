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

  window.toggleMenu = function () {
    const next = document.documentElement.dataset.menu === 'collapsed' ? 'open' : 'collapsed';
    document.documentElement.dataset.menu = next;
    localStorage.setItem('console-menu', next);
    syncMenuButton();
  };

  function syncMenuButton() {
    const button = document.querySelector('.menu-toggle');
    if (button) button.setAttribute('aria-expanded', document.documentElement.dataset.menu === 'open' ? 'true' : 'false');
  }

  document.addEventListener('DOMContentLoaded', syncMenuButton);

  // ── CSRF token on every htmx request ────────────────────────────────────
  document.addEventListener('htmx:configRequest', function (event) {
    const token = document.querySelector('meta[name="_csrf"]');
    const header = document.querySelector('meta[name="_csrf_header"]');
    if (token && header) {
      event.detail.headers[header.content] = token.content;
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
      const colors = { allow: css('--allow'), block: css('--block'), retry: css('--retry'), primary: css('--primary') };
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
  document.addEventListener('htmx:afterSettle', function (event) { renderCharts(event.target); });

  // ── Drawer close on Escape ──────────────────────────────────────────────
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') {
      const drawer = document.getElementById('drawer');
      if (drawer) drawer.innerHTML = '';
    }
  });

  // ── Confirmation for destructive actions ────────────────────────────────
  document.addEventListener('submit', function (event) {
    const message = event.target.dataset.confirm;
    if (message && !window.confirm(message)) {
      event.preventDefault();
    }
  }, true);
})();
