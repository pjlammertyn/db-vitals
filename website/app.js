// SPDX-License-Identifier: MPL-2.0

const SHOTS = [
  {
    src: 'assets/screenshots/fleet.png',
    title: 'Fleet Heat Map (1 / 6)',
    alt: 'db-vitals Fleet Heat Map showing four monitored SQL Server and PostgreSQL targets',
    caption: 'Status cards across on-premises and cloud databases showing health, CPU, memory, blocking, and active alarms at a glance.',
  },
  {
    src: 'assets/screenshots/overview.png',
    title: '8-Panel Architecture Map (2 / 6)',
    alt: '8-Panel Live Visual Architecture Overview for ERP-SQL01',
    caption: 'Interactive live overview of sessions, CPU, memory, blocking, background throughput, disk I/O, host resources, and high-availability services.',
  },
  {
    src: 'assets/screenshots/ash.png',
    title: 'Activity & ASH Explorer (3 / 6)',
    alt: 'Activity and Active Session History explorer showing wait categories and session details',
    caption: 'Active Session History cross-filtered by wait category, wait event, database, login, application, host, and query.',
  },
  {
    src: 'assets/screenshots/waits.png',
    title: 'Waits & Perfmon (4 / 6)',
    alt: 'Waits and Perfmon dashboard showing wait deltas and performance counters',
    caption: 'Wait-stat breakdown highlighting critical bottlenecks alongside SQL Server and PostgreSQL performance counters.',
  },
  {
    src: 'assets/screenshots/queries.png',
    title: 'Queries, Plans & Repro (5 / 6)',
    alt: 'Queries and Plans workspace showing top statements and execution plan details',
    caption: 'Top workload queries with regression detection, automated plan insights, side-by-side plan comparison, and safe reproduction scripts.',
  },
  {
    src: 'assets/screenshots/health-finops.png',
    title: 'Health Checks & FinOps (6 / 6)',
    alt: 'Health Checks, Config Drift, and FinOps workspace showing scores and findings',
    caption: '0–100 best-practices scorecards, configuration drift history, right-sizing guidance, query cost attribution, and unused index waste.',
  },
];

// Two-state color-scheme toggle following Modern Web Guidance:
// System default has no stored entry (meta="light dark"); override stores "light" or "dark".
const themeMeta = document.querySelector('meta[name="color-scheme"]');
const themeBtn = document.getElementById('theme-toggle');
const systemDark = window.matchMedia('(prefers-color-scheme: dark)');

function getStoredScheme() {
  try {
    const v = localStorage.getItem('color-scheme');
    return v === 'light' || v === 'dark' ? v : null;
  } catch {
    return null;
  }
}

function getRenderedScheme() {
  const stored = getStoredScheme();
  if (stored) return stored;
  return systemDark.matches ? 'dark' : 'light';
}

function applyScheme(stored) {
  if (themeMeta) {
    themeMeta.content = stored ?? 'light dark';
  }
}

themeBtn?.addEventListener('click', () => {
  const current = getRenderedScheme();
  const target = current === 'dark' ? 'light' : 'dark';
  const sys = systemDark.matches ? 'dark' : 'light';
  const nextStored = target === sys ? null : target;
  try {
    if (nextStored === null) {
      localStorage.removeItem('color-scheme');
    } else {
      localStorage.setItem('color-scheme', nextStored);
    }
  } catch {
    // Still update active theme in memory if storage is blocked.
  }
  applyScheme(nextStored);
});

window.addEventListener('storage', (ev) => {
  if (ev.key === 'color-scheme') {
    applyScheme(getStoredScheme());
  }
});

// Native <dialog closedby="any"> lightbox + Safari fallback
const dialog = document.getElementById('lightbox');
const lbImg = document.getElementById('lb-img');
const lbTitle = document.getElementById('lightbox-title');
const lbCaption = document.getElementById('lb-caption');
let currentIdx = 0;

function showShot(idx) {
  currentIdx = (idx + SHOTS.length) % SHOTS.length;
  const s = SHOTS[currentIdx];
  if (lbImg) {
    lbImg.src = s.src;
    lbImg.alt = s.alt;
  }
  if (lbTitle) lbTitle.textContent = s.title;
  if (lbCaption) lbCaption.textContent = s.caption;
}

document.querySelectorAll('[data-shot-index]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const idx = Number(btn.getAttribute('data-shot-index') || '0');
    showShot(idx);
    if (dialog && typeof dialog.showModal === 'function') {
      dialog.showModal();
    }
  });
});

document.getElementById('lb-prev')?.addEventListener('click', () => showShot(currentIdx - 1));
document.getElementById('lb-next')?.addEventListener('click', () => showShot(currentIdx + 1));

dialog?.addEventListener('keydown', (ev) => {
  if (ev.key === 'ArrowLeft') showShot(currentIdx - 1);
  if (ev.key === 'ArrowRight') showShot(currentIdx + 1);
});

// Mandatory Safari fallback for <dialog closedby="any">
if (dialog && !('closedBy' in HTMLDialogElement.prototype)) {
  dialog.addEventListener('click', (event) => {
    if (event.target !== dialog) return;
    const rect = dialog.getBoundingClientRect();
    const inside =
      rect.top <= event.clientY &&
      event.clientY <= rect.top + rect.height &&
      rect.left <= event.clientX &&
      event.clientX <= rect.left + rect.width;
    if (!inside) {
      dialog.close();
    }
  });
}

// Copy buttons for Quick Start code snippets
const statusEl = document.getElementById('copy-status');
document.querySelectorAll('[data-copy-target]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const id = btn.getAttribute('data-copy-target');
    const pre = id ? document.getElementById(id) : null;
    if (!pre) return;
    const text = pre.textContent || '';
    try {
      await navigator.clipboard.writeText(text);
      const orig = btn.textContent;
      btn.textContent = 'Copied';
      if (statusEl) statusEl.textContent = 'Command copied to clipboard.';
      setTimeout(() => {
        btn.textContent = orig;
      }, 1500);
    } catch {
      if (statusEl) statusEl.textContent = 'Clipboard permission denied.';
    }
  });
});
