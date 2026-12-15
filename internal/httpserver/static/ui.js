document.addEventListener('DOMContentLoaded', function () {
  // Mobile nav hamburger
  var navToggle = document.getElementById('nav-toggle');
  if (navToggle) {
    navToggle.addEventListener('click', function () {
      document.body.classList.toggle('aside-open');
    });
  }

  // Expand/collapse a sibling <tr hidden> when a [data-row-toggle] button is clicked
  document.querySelectorAll('[data-row-toggle]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var row = btn.closest('tr').nextElementSibling;
      row.hidden = !row.hidden;
      btn.textContent = row.hidden ? (btn.dataset.openLabel || 'Manage \u2193') : 'Close \u2191';
    });
  });

  // Confirm before form submit when button carries [data-confirm]
  document.querySelectorAll('[data-confirm]').forEach(function (btn) {
    btn.addEventListener('click', function (e) {
      if (!window.confirm(btn.dataset.confirm)) { e.preventDefault(); }
    });
  });
});
