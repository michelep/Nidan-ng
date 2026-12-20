(function () {
  const refreshButton = document.querySelector('[data-dashboard-refresh]');
  if (refreshButton) {
    refreshButton.addEventListener('click', function () {
      window.location.reload();
    });
  }

  const table = document.getElementById('activeIpsTable');
  const searchInput = document.getElementById('activeIpsSearch');
  const toggleButton = document.getElementById('activeIpsToggle');
  const noMatchRow = document.getElementById('activeIpsNoMatch');
  if (!table) return;

  const rows = Array.from(table.querySelectorAll('tbody tr.active-ip-row'));
  const initialLimit = Math.max(1, parseInt(table.getAttribute('data-initial-limit'), 10) || 8);
  const showAllLabel = toggleButton ? (toggleButton.getAttribute('data-show-all-label') || 'Show all') : '';
  const showLessLabel = toggleButton ? (toggleButton.getAttribute('data-show-less-label') || 'Show less') : '';
  let showAll = false;

  function applyFilter() {
    const query = searchInput ? searchInput.value.trim().toLowerCase() : '';
    let visibleCount = 0;

    rows.forEach(function (row, index) {
      const ip = (row.getAttribute('data-ip') || '').toLowerCase();
      const hostname = (row.getAttribute('data-hostname') || '').toLowerCase();
      const matches = query === '' || ip.indexOf(query) !== -1 || hostname.indexOf(query) !== -1;
      const withinLimit = query !== '' || showAll || index < initialLimit;
      const visible = matches && withinLimit;
      row.hidden = !visible;
      if (visible && matches) visibleCount++;
    });

    if (noMatchRow) {
      noMatchRow.hidden = !(query !== '' && visibleCount === 0);
    }

    if (toggleButton) {
      const showToggle = query === '' && rows.length > initialLimit;
      toggleButton.hidden = !showToggle;
      toggleButton.textContent = showAll ? showLessLabel : showAllLabel;
    }
  }

  if (toggleButton) {
    toggleButton.addEventListener('click', function () {
      showAll = !showAll;
      applyFilter();
    });
  }
  if (searchInput) {
    searchInput.addEventListener('input', applyFilter);
  }
  applyFilter();
})();
