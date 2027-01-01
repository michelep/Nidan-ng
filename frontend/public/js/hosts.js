(function () {
  const table = document.getElementById('hostsTable');
  if (!table) return;
  const tbody = table.querySelector('tbody');
  const noResults = document.getElementById('hostsNoResults');
  const searchInput = document.getElementById('hostsSearch');
  const sortableHeaders = Array.from(table.querySelectorAll('thead th[data-sort]'));
  const sortState = { index: -1, dir: 1 };
  const macRecordsCache = new WeakMap();

  function hostRows() {
    return Array.from(tbody.querySelectorAll('tr.host-row'));
  }

  function normalizeMacQuery(raw) {
    const text = String(raw || '').trim();
    if (!text || text.length > 32 || !/^[0-9a-fA-F:.\-\s]+$/.test(text)) return null;
    const hex = text.toLowerCase().replace(/[^0-9a-f]/g, '');
    if (hex.length < 4 || hex.length > 12) return null;
    return hex;
  }

  function macResultMatches(norm, queryHex) {
    if (!norm || !queryHex) return false;
    if (queryHex.length === 12) return norm === queryHex;
    return norm.indexOf(queryHex) === 0;
  }

  function getMacRecords(row) {
    if (macRecordsCache.has(row)) return macRecordsCache.get(row);
    let records = [];
    const raw = row.getAttribute('data-mac-records') || '[]';
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) records = parsed;
    } catch (e) {
      records = [];
    }
    macRecordsCache.set(row, records);
    return records;
  }

  function updateMacDisplay(row, query) {
    const records = getMacRecords(row);
    const currentRecord = records.find(function (r) { return r && r.current; }) || records[0] || null;
    const macQuery = query ? normalizeMacQuery(query) : null;
    let matchedRecord = null;
    if (macQuery) {
      matchedRecord = records.find(function (r) {
        return r && r.current && macResultMatches(String(r.n || ''), macQuery);
      }) || records.find(function (r) {
        return r && macResultMatches(String(r.n || ''), macQuery);
      }) || null;
    }
    const display = row.querySelector('[data-mac-display]');
    const historyBadge = row.querySelector('[data-mac-history-badge]');
    const randomBadge = row.querySelector('[data-mac-randomized-badge]');
    let displayValue = currentRecord && currentRecord.m ? String(currentRecord.m) : '—';
    let historical = false;
    let randomized = !!(currentRecord && currentRecord.r);
    if (matchedRecord) {
      displayValue = matchedRecord.m ? String(matchedRecord.m) : displayValue;
      historical = !matchedRecord.current;
      randomized = !!matchedRecord.r;
    }
    if (display) display.textContent = displayValue;
    if (historyBadge) historyBadge.hidden = !historical;
    if (randomBadge) randomBadge.hidden = !randomized;
    return !!matchedRecord;
  }

  function applyFilter() {
    const query = ((searchInput && searchInput.value) || '').trim().toLowerCase();
    const macQuery = query ? normalizeMacQuery(query) : null;
    let visible = 0;
    hostRows().forEach(function (row) {
      const ip = (row.getAttribute('data-ip') || '').toLowerCase();
      const hostname = (row.getAttribute('data-hostname') || '').toLowerCase();
      const tags = (row.getAttribute('data-tags') || '').toLowerCase();
      const textMatch = query === ''
        || ip.indexOf(query) !== -1
        || hostname.indexOf(query) !== -1
        || tags.indexOf(query) !== -1;
      const macMatched = updateMacDisplay(row, query);
      const matches = query === '' || textMatch || (macQuery !== null && macMatched);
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
