(function () {
  const table = document.getElementById('hostsTable');
  if (!table) return;
  const tbody = table.querySelector('tbody');
  const noResults = document.getElementById('hostsNoResults');
  const searchInput = document.getElementById('hostsSearch');
  const sortableHeaders = Array.from(table.querySelectorAll('thead th[data-sort]'));
  const sortState = { index: -1, dir: 1 };

  function hostRows() {
    return Array.from(tbody.querySelectorAll('tr.host-row'));
  }

  function applyFilter() {
    const query = ((searchInput && searchInput.value) || '').trim().toLowerCase();
    let visible = 0;
    hostRows().forEach(function (row) {
      const ip = (row.getAttribute('data-ip') || '').toLowerCase();
      const hostname = (row.getAttribute('data-hostname') || '').toLowerCase();
      const matches = query === '' || ip.indexOf(query) !== -1 || hostname.indexOf(query) !== -1;
      row.style.display = matches ? '' : 'none';
      if (matches) visible++;
    });
    if (noResults) noResults.style.display = visible === 0 ? '' : 'none';
  }

  function compareIp(a, b) {
    function parse(v) {
      const parts = v.split('.');
      if (parts.length !== 4) return null;
      const nums = parts.map(function (p) { return /^\d+$/.test(p) ? parseInt(p, 10) : NaN; });
      return nums.every(function (n) { return !isNaN(n); }) ? nums : null;
    }
    const pa = parse(a);
    const pb = parse(b);
    if (pa && pb) {
      for (let i = 0; i < 4; i++) {
        if (pa[i] !== pb[i]) return pa[i] - pb[i];
      }
      return 0;
    }
    return a.localeCompare(b, 'it', { numeric: true, sensitivity: 'base' });
  }

  function sortBy(index, type, dir) {
    const rows = hostRows();
    rows.sort(function (a, b) {
      const ca = a.children[index];
      const cb = b.children[index];
      const va = ca ? ca.textContent.trim() : '';
      const vb = cb ? cb.textContent.trim() : '';
      let cmp;
      if (type === 'number') {
        const na = parseFloat(va.replace(/[^0-9.-]/g, '')) || 0;
        const nb = parseFloat(vb.replace(/[^0-9.-]/g, '')) || 0;
        cmp = na - nb;
      } else if (type === 'ip') {
        cmp = compareIp(va, vb);
      } else {
        cmp = va.localeCompare(vb, 'it', { numeric: true, sensitivity: 'base' });
      }
      return cmp * dir;
    });
    if (noResults && noResults.parentNode === tbody) tbody.removeChild(noResults);
    rows.forEach(function (row) { tbody.appendChild(row); });
    if (noResults) tbody.appendChild(noResults);
  }

  sortableHeaders.forEach(function (th) {
    th.addEventListener('click', function () {
      const index = Array.from(th.parentNode.children).indexOf(th);
      const type = th.getAttribute('data-sort') || 'text';
      if (sortState.index === index) {
        sortState.dir = -sortState.dir;
      } else {
        sortState.index = index;
        sortState.dir = 1;
      }
      sortableHeaders.forEach(function (header) {
        header.classList.remove('sorted-asc', 'sorted-desc');
        const ind = header.querySelector('.sort-indicator');
        if (ind) ind.textContent = '↕';
      });
      th.classList.add(sortState.dir === 1 ? 'sorted-asc' : 'sorted-desc');
      const ind = th.querySelector('.sort-indicator');
      if (ind) ind.textContent = sortState.dir === 1 ? '▲' : '▼';
      sortBy(index, type, sortState.dir);
    });
  });

  if (searchInput) searchInput.addEventListener('input', applyFilter);
  applyFilter();
})();
