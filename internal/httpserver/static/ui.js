// Apply saved theme before first paint
(function () {
  var t = localStorage.getItem('theme');
  if (t) { document.documentElement.setAttribute('data-theme', t); }
}());

document.addEventListener('DOMContentLoaded', function () {

  // ── Mobile nav hamburger ────────────────────────────────────────────────────
  var navToggle = document.getElementById('nav-toggle');
  if (navToggle) {
    navToggle.addEventListener('click', function () {
      document.body.classList.toggle('aside-open');
    });
  }

  // ── Dark / light mode toggle ────────────────────────────────────────────────
  var themeToggle = document.getElementById('theme-toggle');
  if (themeToggle) {
    themeToggle.addEventListener('click', function () {
      var next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('theme', next);
    });
  }

  // ── Expand/collapse a sibling <tr hidden> ──────────────────────────────────
  document.querySelectorAll('[data-row-toggle]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var expand = btn.closest('tr').nextElementSibling;
      expand.hidden = !expand.hidden;
      btn.textContent = expand.hidden
        ? (btn.dataset.openLabel || 'Manage \u2193')
        : 'Close \u2191';
    });
  });

  // ── Open what a #fragment points at ────────────────────────────────────────
  // After changing an application's access the server returns to
  // /admin/applications#oidc-<id>: open the collapsed row and the section.
  (function () {
    var id = decodeURIComponent((location.hash || '').slice(1));
    var target = id && document.getElementById(id);
    if (!target) { return; }
    for (var el = target; el; el = el.parentElement) {
      if (el.tagName === 'TR' && el.hasAttribute('data-expand-row')) {
        el.hidden = false;
        var main = el.previousElementSibling && el.previousElementSibling.querySelector('[data-row-toggle]');
        if (main) { main.textContent = 'Close \u2191'; }
      }
      if (el.tagName === 'DETAILS') { el.open = true; }
    }
    target.scrollIntoView({ block: 'center' });
  })();

  // ── Confirm before submit ──────────────────────────────────────────────────
  // Collapsible panels: shown without JavaScript, folded away here until their button is used.
  document.querySelectorAll('[data-collapsible]').forEach(function (panel) {
    if (!panel.hasAttribute('data-open') && location.hash !== '#' + panel.id) panel.hidden = true;
  });
  document.querySelectorAll('[data-toggle]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var panel = document.getElementById(btn.dataset.toggle);
      if (!panel) return;
      panel.hidden = !panel.hidden;
      if (!panel.hidden) {
        panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
        var first = panel.querySelector('input:not([type=hidden]), select, textarea');
        if (first) first.focus({ preventScroll: true });
      }
    });
  });

  document.querySelectorAll('[data-confirm]').forEach(function (btn) {
    btn.addEventListener('click', function (e) {
      if (!window.confirm(btn.dataset.confirm)) { e.preventDefault(); }
    });
  });

  // ── Pagination helpers ─────────────────────────────────────────────────────
  // "Main rows" are either [data-main-row] elements or all non-expand <tr>s.
  // Rows with data-search-match="0" are excluded from page slot counting.
  function mainRows(tbody) {
    var r = Array.from(tbody.querySelectorAll('[data-main-row]'));
    return r.length ? r : Array.from(tbody.querySelectorAll('tr:not([data-expand-row]):not([data-empty-search])'));
  }

  function applyPagination(tbody, page) {
    var pageSize = parseInt(tbody.dataset.pageSize, 10) || 25;
    var all = mainRows(tbody);
    var matching = all.filter(function (r) { return r.dataset.searchMatch !== '0'; });
    var totalPages = Math.max(1, Math.ceil(matching.length / pageSize));
    page = Math.max(1, Math.min(page, totalPages));
    tbody.dataset.currentPage = String(page);

    var start = (page - 1) * pageSize;
    var end   = start + pageSize;

    all.forEach(function (row) {
      var idx = matching.indexOf(row);
      var show = idx >= start && idx < end; // also false when idx === -1 (search-filtered)
      row.hidden = !show;
      // Keep the expand-row in sync: hide it when its parent is hidden
      var sib = row.nextElementSibling;
      if (sib && sib.hasAttribute('data-expand-row') && !show) {
        sib.hidden = true;
        var btn = row.querySelector('[data-row-toggle]');
        if (btn) { btn.textContent = btn.dataset.openLabel || 'Manage \u2193'; }
      }
    });

    // Show / hide "no results" placeholder
    var emptyRow = tbody.querySelector('[data-empty-search]');
    if (matching.length === 0) {
      if (!emptyRow) {
        emptyRow = document.createElement('tr');
        emptyRow.setAttribute('data-empty-search', '');
        var td = document.createElement('td');
        td.setAttribute('colspan', '100');
        td.className = 'muted';
        td.style.textAlign = 'center';
        td.textContent = 'No results match your search.';
        emptyRow.appendChild(td);
        tbody.appendChild(emptyRow);
      }
      emptyRow.hidden = false;
    } else if (emptyRow) {
      emptyRow.hidden = true;
    }

    // Build / update pagination controls
    var table = tbody.closest('table');
    // A wide table is wrapped in .table-scroll (below), and the controls belong after the wrapper.
    var anchor = table.closest('.table-scroll') || table;
    var ctrl = anchor.nextElementSibling;
    if (!ctrl || !ctrl.classList.contains('pagination')) {
      ctrl = document.createElement('div');
      ctrl.className = 'pagination';
      anchor.insertAdjacentElement('afterend', ctrl);
    }
    ctrl.innerHTML = '';
    if (totalPages <= 1) { return; }

    var info = document.createElement('span');
    info.className = 'page-info';
    info.textContent = matching.length + ' rows \u00b7 page ' + page + ' / ' + totalPages;
    ctrl.appendChild(info);

    ['← Prev', 'Next →'].forEach(function (label, i) {
      var btn = document.createElement('button');
      btn.className = 'secondary';
      btn.textContent = label;
      btn.disabled = i === 0 ? page <= 1 : page >= totalPages;
      btn.addEventListener('click', function () { applyPagination(tbody, page + (i === 0 ? -1 : 1)); });
      ctrl.appendChild(btn);
    });
  }

  document.querySelectorAll('tbody[data-paginate]').forEach(function (tbody) {
    applyPagination(tbody, 1);
  });

  // ── Live search filter ─────────────────────────────────────────────────────
  document.querySelectorAll('[data-search-table]').forEach(function (input) {
    var table = document.getElementById(input.dataset.searchTable);
    if (!table) { return; }
    var tbody = table.querySelector('tbody');
    // Update placeholder with total row count
    var totalCount = mainRows(tbody).length;
    if (totalCount > 0 && input.placeholder) {
      input.placeholder = input.placeholder.replace(/…$/, '') + ' (' + totalCount + ')…';
    }
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') { input.value = ''; input.dispatchEvent(new Event('input')); input.blur(); }
    });
    input.addEventListener('input', function () {
      var q = input.value.trim().toLowerCase();
      mainRows(tbody).forEach(function (row) {
        var match = !q || row.textContent.toLowerCase().includes(q);
        row.dataset.searchMatch = match ? '1' : '0';
      });
      if (tbody.hasAttribute('data-paginate')) {
        applyPagination(tbody, 1);
      } else {
        // No pagination: just show/hide directly
        var rows = mainRows(tbody);
        var anyVisible = false;
        rows.forEach(function (row) {
          var show = row.dataset.searchMatch !== '0';
          if (show) { anyVisible = true; }
          row.hidden = !show;
          var sib = row.nextElementSibling;
          if (sib && sib.hasAttribute('data-expand-row') && !show) {
            sib.hidden = true;
            var btn = row.querySelector('[data-row-toggle]');
            if (btn) { btn.textContent = btn.dataset.openLabel || 'Manage \u2193'; }
          }
        });
        var emptyRow2 = tbody.querySelector('[data-empty-search]');
        if (!anyVisible) {
          if (!emptyRow2) {
            emptyRow2 = document.createElement('tr');
            emptyRow2.setAttribute('data-empty-search', '');
            var td2 = document.createElement('td');
            td2.setAttribute('colspan', '100');
            td2.className = 'muted';
            td2.style.textAlign = 'center';
            td2.textContent = 'No results match your search.';
            emptyRow2.appendChild(td2);
            tbody.appendChild(emptyRow2);
          }
          emptyRow2.hidden = false;
        } else if (emptyRow2) {
          emptyRow2.hidden = true;
        }
      }
    });
  });

  // ── Show / hide password toggle ────────────────────────────────────────────
  document.querySelectorAll('input[type="password"]').forEach(function (inp) {
    var wrap = document.createElement('div');
    wrap.className = 'pw-wrap';
    inp.parentNode.insertBefore(wrap, inp);
    wrap.appendChild(inp);
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'pw-toggle';
    btn.textContent = 'Show';
    btn.setAttribute('aria-label', 'Show password');
    btn.addEventListener('click', function () {
      var showing = inp.type === 'text';
      inp.type = showing ? 'password' : 'text';
      btn.textContent = showing ? 'Show' : 'Hide';
      btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
    });
    wrap.appendChild(btn);
  });

  // ── Press "/" to focus the page's first search input ──────────────────────
  document.addEventListener('keydown', function (e) {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) { return; }
    var active = document.activeElement;
    if (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA' || active.tagName === 'SELECT')) { return; }
    var search = document.querySelector('input[type="search"].table-search');
    if (!search) { return; }
    e.preventDefault();
    search.focus();
    search.select();
  });

  // ── Click-to-copy on block <code> elements ─────────────────────────────────
  // Targets: .notice code, .endpoints code, .pem, and table td code blocks.
  if (navigator.clipboard) {
    document.querySelectorAll('.notice code, .endpoints code, td code, .pem, code.code-block').forEach(function (el) {
      el.title = 'Click to copy';
      el.classList.add('copyable');
      el.addEventListener('click', function () {
        navigator.clipboard.writeText(el.textContent.trim()).then(function () {
          var prevHTML = el.innerHTML;
          el.textContent = '\u2713 Copied';
          setTimeout(function () { el.innerHTML = prevHTML; }, 1200);
        });
      });
    });
  }

  // ── Relative timestamps ────────────────────────────────────────────────────
  // Renders <time datetime="ISO-8601"> as a human-readable relative string.
  // The title attribute keeps the absolute time accessible on hover.
  (function () {
    function relativeTime(date) {
      var secs = Math.round((Date.now() - date.getTime()) / 1000);
      var future = secs < 0;
      var abs = Math.abs(secs);
      var s;
      if (abs < 60)             { s = abs + 's'; }
      else if (abs < 3600)      { s = Math.floor(abs / 60) + 'm'; }
      else if (abs < 86400)     { s = Math.floor(abs / 3600) + 'h'; }
      else if (abs < 86400 * 60){ s = Math.floor(abs / 86400) + 'd'; }
      else { return date.toLocaleDateString(); }
      return future ? 'in ' + s : s + ' ago';
    }
    document.querySelectorAll('time[datetime]').forEach(function (el) {
      var d = new Date(el.getAttribute('datetime'));
      if (isNaN(d.getTime())) { return; }
      el.title = el.textContent;
      el.textContent = relativeTime(d);
    });
  }());

  // ── Idle sign-out ──────────────────────────────────────────────────────────
  // The server keeps the idle clock (see idle.go). While a session is active
  // it sets nativesso_idle_hint=<minutes>. User activity on a page that makes
  // no requests is reported at most once a minute; at the deadline the page
  // asks the server, which counts activity in other tabs too, and when the
  // session is over the page is replaced by the sign-in page. Nothing is
  // submitted, and the expired page is not kept in history.
  function goToSignIn() {
    var next = location.pathname + location.search;
    location.replace('/login' + (next && next !== '/' ? '?next=' + encodeURIComponent(next) : ''));
  }
  var signedInPage = !!document.querySelector('form[action="/logout"]');

  (function () {
    var m = document.cookie.match(/(?:^|;\s*)nativesso_idle_hint=(\d+)/);
    if (!m || !signedInPage) { return; }
    var minutes = parseInt(m[1], 10);
    if (!minutes || minutes <= 0) { return; }
    var timeout = minutes * 60 * 1000;
    var deadline = Date.now() + timeout;   // this page load reset the server's clock
    var lastReport = Date.now();
    var reportEvery = Math.min(60 * 1000, timeout / 4);
    var checking = false;

    function apply(reply) {
      if (!reply.active) { goToSignIn(); return; }
      if (reply.remaining_seconds > 0) { deadline = Date.now() + reply.remaining_seconds * 1000; }
    }
    var csrfField = document.querySelector('form[action="/logout"] input[name="csrf"]');
    var csrfToken = csrfField ? csrfField.value : '';
    function ask(method, path) {
      return fetch(path, { method: method, credentials: 'same-origin', cache: 'no-store', headers: { 'Accept': 'application/json', 'X-CSRF-Token': csrfToken } })
        .then(function (r) { if (!r.ok) { throw new Error(r.status); } return r.json(); });
    }
    function activity() {
      if (Date.now() - lastReport < reportEvery) { return; }
      lastReport = Date.now();
      ask('POST', '/session/activity').then(apply).catch(function () {});
    }
    ['mousedown', 'keydown', 'touchstart', 'scroll', 'wheel'].forEach(function (e) {
      document.addEventListener(e, activity, { passive: true, capture: true });
    });
    function check() {
      if (checking || Date.now() < deadline) { return; }
      checking = true;
      ask('GET', '/session/idle').then(apply).catch(function () {}).then(function () { checking = false; });
    }
    setInterval(check, 5000);
    // Timers are slowed in background tabs; check as soon as the tab is shown.
    document.addEventListener('visibilitychange', function () { if (!document.hidden) { check(); } });
  }());

  // A signed-in page restored by Back/Forward from the browser's page cache
  // never reaches the server; ask whether the session still exists.
  window.addEventListener('pageshow', function (event) {
    if (!event.persisted || !signedInPage) { return; }
    fetch('/session/idle', { credentials: 'same-origin', cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .then(function (reply) { if (!reply.active) { goToSignIn(); } })
      .catch(function () {});
  });

  // ── Flash toast ────────────────────────────────────────────────────────────
  // Go sets a short-lived non-HttpOnly cookie "flash=<urlencoded message>".
  (function () {
    var m = document.cookie.match(/(?:^|;\s*)flash=([^;]+)/);
    if (!m) { return; }
    document.cookie = 'flash=;Max-Age=0;Path=/;SameSite=Lax';
    var msg = '';
    try { msg = decodeURIComponent(m[1]); } catch (_) { msg = m[1]; }
    var toast = document.createElement('div');
    toast.className = 'toast';
    var text = document.createElement('span');
    text.textContent = msg;
    var close = document.createElement('button');
    close.className = 'toast-close';
    close.textContent = '\u00d7';
    close.addEventListener('click', function () { toast.remove(); });
    toast.appendChild(text);
    toast.appendChild(close);
    document.body.appendChild(toast);
    setTimeout(function () { toast.classList.add('toast-out'); }, 3800);
    setTimeout(function () { if (toast.parentNode) { toast.remove(); } }, 4400);
  }());

});

// Branding: picking a colour scheme fills the colour fields, and editing a colour by hand switches to "custom".
(function () {
  var form = document.querySelector('[data-brand-form]');
  if (!form) return;
  var fields = { accent: 'accent', bg: 'bg', surface: 'surface', text: 'text', bgLight: 'bg_light', surfaceLight: 'surface_light', textLight: 'text_light' };
  form.querySelectorAll('input[data-brand-preset]').forEach(function (radio) {
    radio.addEventListener('change', function () {
      Object.keys(fields).forEach(function (key) {
        var input = form.elements[fields[key]], value = radio.dataset[key];
        if (input && value) input.value = value;
      });
    });
  });
  Object.keys(fields).forEach(function (key) {
    var input = form.elements[fields[key]];
    if (!input) return;
    input.addEventListener('input', function () {
      var custom = form.querySelector('input[name=scheme][value=custom]');
      if (custom) custom.checked = true;
    });
  });
})();

// A header checkbox with data-select-all="<table id>" selects every row checkbox currently shown in that table.
(function () {
  document.querySelectorAll('[data-select-all]').forEach(function (all) {
    var table = document.getElementById(all.dataset.selectAll);
    if (!table) return;
    all.addEventListener('change', function () {
      table.querySelectorAll('tbody input[type=checkbox]').forEach(function (box) {
        var row = box.closest('tr');
        if (row && row.offsetParent === null) return;
        box.checked = all.checked;
      });
    });
  });
})();

// ── Wide tables scroll sideways, and columns can be resized ─────────────────────────────────────────────────────
// Every table with a header row sits in a .table-scroll wrapper that scrolls sideways when the columns do not fit.
// A handle on the right edge of each header cell resizes that column by dragging (or with the arrow keys when the
// handle has the focus); a double click on it restores the automatic width. Widths are remembered per page and table.
document.addEventListener('DOMContentLoaded', function () {
  var MIN = 48;
  var tables = Array.prototype.slice.call(document.querySelectorAll('.content table, main table'));
  var seen = [];
  tables.forEach(function (table, index) {
    if (seen.indexOf(table) !== -1) { return; }
    seen.push(table);
    var head = table.tHead && table.tHead.rows[0];
    if (!head || head.cells.length < 2 || table.hasAttribute('data-no-resize')) { return; }

    var wrap = table.closest('.table-scroll');
    if (!wrap) {
      wrap = document.createElement('div');
      wrap.className = 'table-scroll';
      table.parentNode.insertBefore(wrap, table);
      wrap.appendChild(table);
    }

    var key = 'colw:' + location.pathname + ':' + (table.id || index);
    var cells = Array.prototype.slice.call(head.cells);

    function widths() { return cells.map(function (c) { return c.getBoundingClientRect().width; }); }
    function apply(ws) {
      cells.forEach(function (c, i) { c.style.width = ws[i] + 'px'; c.style.minWidth = ws[i] + 'px'; });
      table.style.tableLayout = 'fixed';
      table.style.width = ws.reduce(function (a, b) { return a + b; }, 0) + 'px';
    }
    function reset() {
      cells.forEach(function (c) { c.style.width = ''; c.style.minWidth = ''; });
      table.style.tableLayout = '';
      table.style.width = '';
      try { localStorage.removeItem(key); } catch (e) { /* storage may be blocked */ }
    }
    function save() {
      try { localStorage.setItem(key, JSON.stringify(cells.map(function (c) { return parseFloat(c.style.width) || 0; }))); } catch (e) { /* ignore */ }
    }

    cells.forEach(function (cell, i) {
      var handle = document.createElement('span');
      handle.className = 'col-resizer';
      handle.setAttribute('role', 'separator');
      handle.setAttribute('aria-orientation', 'vertical');
      handle.setAttribute('aria-label', 'Resize column');
      handle.tabIndex = 0;
      cell.appendChild(handle);

      function setWidth(width, ws) {
        ws[i] = Math.max(MIN, width);
        apply(ws);
      }
      handle.addEventListener('pointerdown', function (event) {
        event.preventDefault();
        event.stopPropagation();
        var ws = widths();
        var startX = event.clientX, startW = ws[i];
        apply(ws);
        handle.classList.add('col-resizing');
        try { handle.setPointerCapture(event.pointerId); } catch (e) { /* synthetic events */ }
        function move(e) { setWidth(startW + (e.clientX - startX), ws); }
        function up() {
          handle.classList.remove('col-resizing');
          handle.removeEventListener('pointermove', move);
          handle.removeEventListener('pointerup', up);
          handle.removeEventListener('pointercancel', up);
          save();
        }
        handle.addEventListener('pointermove', move);
        handle.addEventListener('pointerup', up);
        handle.addEventListener('pointercancel', up);
      });
      handle.addEventListener('click', function (event) { event.stopPropagation(); });
      handle.addEventListener('dblclick', function (event) { event.stopPropagation(); reset(); });
      handle.addEventListener('keydown', function (event) {
        var step = event.shiftKey ? 40 : 10;
        if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') { return; }
        event.preventDefault();
        var ws = widths();
        apply(ws);
        setWidth(ws[i] + (event.key === 'ArrowRight' ? step : -step), ws);
        save();
      });
    });

    try {
      var saved = JSON.parse(localStorage.getItem(key) || 'null');
      if (saved && saved.length === cells.length && saved.every(function (w) { return w >= MIN; })) { apply(saved); }
    } catch (e) { /* ignore */ }
  });
});

// ── Debug logs: copy a message, expand or collapse all ───────────────────────────────────────────────────────────
// [data-copy-target="<id>"] copies the text of that element; [data-details-all="open|close"] opens or closes every
// <details> inside the element named by data-details-scope.
document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('[data-copy-target]').forEach(function (button) {
    button.addEventListener('click', function () {
      var source = document.getElementById(button.dataset.copyTarget);
      if (!source) { return; }
      var text = source.textContent;
      var done = function () {
        var label = button.textContent;
        button.textContent = 'Copied';
        setTimeout(function () { button.textContent = label; }, 1500);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done, function () { fallback(text); done(); });
      } else {
        fallback(text);
        done();
      }
    });
  });
  function fallback(text) {
    var area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try { document.execCommand('copy'); } catch (e) { /* nothing more to try */ }
    document.body.removeChild(area);
  }
  document.querySelectorAll('[data-details-all]').forEach(function (button) {
    button.addEventListener('click', function () {
      var scope = document.querySelector(button.dataset.detailsScope);
      if (!scope) { return; }
      var open = button.dataset.detailsAll === 'open';
      scope.querySelectorAll('details').forEach(function (d) { d.open = open; });
    });
  });
});
