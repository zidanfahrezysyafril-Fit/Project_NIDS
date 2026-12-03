/**
 * NIDS Monitor – main.js
 * Global scripts: flash dismiss, responsive sidebar, shared 5-item slide pagination
 */

document.addEventListener('DOMContentLoaded', () => {
  // Auto-dismiss Flash Messages
  setTimeout(() => {
    document.querySelectorAll('.flash').forEach(el => {
      el.style.transition = 'opacity 0.3s, transform 0.3s';
      el.style.opacity = '0';
      el.style.transform = 'translateX(24px)';
      setTimeout(() => el.remove(), 300);
    });
  }, 4000);

  document.querySelectorAll('.flash').forEach(el => {
    el.style.cursor = 'pointer';
    el.addEventListener('click', () => el.remove());
  });

  // Mobile Sidebar Toggle
  const sidebar = document.getElementById('sidebar');
  if (sidebar && window.innerWidth <= 768) {
    const burger = document.createElement('button');
    const svgMenu = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/></svg>';
    const svgClose = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
    burger.innerHTML = svgMenu;
    burger.style.cssText = 'position:fixed;top:12px;left:12px;z-index:200;background:#18181C;color:#FAFAFA;border:1px solid rgba(255,255,255,0.12);border-radius:7px;padding:7px 9px;cursor:pointer;display:flex;align-items:center;justify-content:center;';
    burger.id = 'sidebar-toggle';
    document.body.appendChild(burger);

    burger.addEventListener('click', () => {
      const open = sidebar.style.transform === 'translateX(0px)';
      sidebar.style.transform = open ? 'translateX(-100%)' : 'translateX(0px)';
      burger.innerHTML = open ? svgMenu : svgClose;
    });
  }

  document.querySelectorAll('[data-confirm]').forEach(el => {
    el.addEventListener('click', (e) => {
      if (!confirm(el.dataset.confirm)) e.preventDefault();
    });
  });

  const hash = window.location.hash;
  if (hash) {
    const target = document.querySelector(hash);
    if (target) {
      setTimeout(() => target.scrollIntoView({ behavior: 'smooth', block: 'start' }), 200);
    }
  }
});

// ── Shared Slide / Card Pagination (5 items per slide by default) ────────────
window._nidsPaginators = window._nidsPaginators || {};

/**
 * Paginate rows or child list items inside any container.
 * Respects `el.dataset.filteredOut === '1'` so filters & pagination work together.
 */
window.paginateList = function(containerId, itemSelector, paginationId, pageSize = 5, itemLabel = 'data') {
  const container = document.getElementById(containerId);
  const pg = document.getElementById(paginationId);
  if (!container || !pg) return;

  window._nidsPaginators[containerId] = window._nidsPaginators[containerId] || { page: 1 };
  const cfg = window._nidsPaginators[containerId];
  cfg.itemSelector = itemSelector;
  cfg.paginationId = paginationId;
  cfg.pageSize = pageSize;
  cfg.itemLabel = itemLabel;

  const allItems = Array.from(container.querySelectorAll(itemSelector));
  const visibleItems = [];

  allItems.forEach(item => {
    if (!item.dataset.origDisplay) {
      item.dataset.origDisplay = item.style.display === 'none' ? '' : item.style.display;
    }
    if (item.dataset.filteredOut === '1') {
      item.style.display = 'none';
    } else {
      visibleItems.push(item);
    }
  });

  const total = visibleItems.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const currentPage = Math.max(1, Math.min(cfg.page || 1, totalPages));
  cfg.page = currentPage;

  visibleItems.forEach((item, idx) => {
    const page = Math.floor(idx / pageSize) + 1;
    item.style.display = (page === currentPage) ? (item.dataset.origDisplay || '') : 'none';
  });

  if (total <= pageSize) {
    pg.innerHTML = '';
    return;
  }

  const startNum = (currentPage - 1) * pageSize + 1;
  const endNum = Math.min(currentPage * pageSize, total);

  const getPages = (c, t) => {
    if (t <= 7) return Array.from({ length: t }, (_, i) => i + 1);
    const set = new Set([1, t, c]);
    for (let i = c - 1; i <= c + 1; i++) if (i >= 1 && i <= t) set.add(i);
    return Array.from(set).sort((a, b) => a - b);
  };

  let html = `<div class="nids-pagination">`;
  html += `<span class="pg-info">Menampilkan <strong>${startNum}&ndash;${endNum}</strong> dari <strong>${total}</strong> ${itemLabel}</span>`;
  html += `<div class="pg-controls">`;
  html += `<button type="button" class="pg-btn" ${currentPage <= 1 ? 'disabled' : ''} onclick="goSlidePage('${containerId}', ${currentPage - 1})" aria-label="Slide sebelumnya">&lsaquo; Prev</button>`;

  let prev = null;
  for (const p of getPages(currentPage, totalPages)) {
    if (prev !== null && p - prev > 1) {
      html += `<span style="color:var(--text-dim);padding:0 3px;font-size:12px;">&hellip;</span>`;
    }
    html += `<button type="button" class="pg-btn ${p === currentPage ? 'active' : ''}" onclick="goSlidePage('${containerId}', ${p})">${p}</button>`;
    prev = p;
  }

  html += `<button type="button" class="pg-btn" ${currentPage >= totalPages ? 'disabled' : ''} onclick="goSlidePage('${containerId}', ${currentPage + 1})" aria-label="Slide berikutnya">Next &rsaquo;</button>`;
  html += `</div></div>`;
  pg.innerHTML = html;
};

window.goSlidePage = function(containerId, page) {
  const cfg = window._nidsPaginators[containerId];
  if (!cfg) return;
  cfg.page = page;
  window.paginateList(containerId, cfg.itemSelector, cfg.paginationId, cfg.pageSize, cfg.itemLabel);
};

// Backward-compatible wrapper used by live alert tables
window.renderPagination = function(tbodyId, paginationId, pageSize = 5) {
  window.paginateList(tbodyId, 'tr.alert-row', paginationId, 5, 'insiden');
};

window.goPage = function(tbodyId, paginationId, pageSize, page) {
  window.goSlidePage(tbodyId, page);
};

function formatNumber(n) {
  return n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, '.');
}

function relativeTime(isoString) {
  const diff = Math.floor((Date.now() - new Date(isoString)) / 1000);
  if (diff < 60)   return `${diff}d lalu`;
  if (diff < 3600) return `${Math.floor(diff/60)}m lalu`;
  if (diff < 86400) return `${Math.floor(diff/3600)}j lalu`;
  return `${Math.floor(diff/86400)}h lalu`;
}
