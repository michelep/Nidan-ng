(function () {
  const dialog = document.getElementById('modal-service-hosts');
  if (!dialog) return;

  const PAGE_SIZE = 10;

  const serviceNameEl = document.getElementById('serviceHostsServiceName');
  const loadingEl = document.getElementById('serviceHostsLoading');
  const errorEl = document.getElementById('serviceHostsError');
  const emptyEl = document.getElementById('serviceHostsEmpty');
  const tableWrap = document.getElementById('serviceHostsTableWrap');
  const tbody = document.getElementById('serviceHostsTableBody');
  const pageInfoEl = document.getElementById('serviceHostsPageInfo');
  const prevBtn = document.getElementById('serviceHostsPrev');
  const nextBtn = document.getElementById('serviceHostsNext');
  const pageButtonsEl = document.getElementById('serviceHostsPageButtons');

  const pageTemplate = dialog.getAttribute('data-page-template') || 'Page {page} of {pages} — {total} hosts';
  const errorLabel = dialog.getAttribute('data-label-error') || '';
  const networkErrorLabel = dialog.getAttribute('data-label-network-error') || '';

  let currentService = '';
  let currentPage = 1;
  let totalPages = 1;
  let requestSeq = 0;

  function clearNode(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function setHidden(el, hidden) {
    if (el) el.hidden = hidden;
  }

  function openDialog() {
    if (typeof dialog.showModal === 'function') {
      if (!dialog.open) dialog.showModal();
    } else {
      dialog.setAttribute('open', '');
    }
  }

  function parseJsonResponse(response) {
    return response.text().then(function (text) {
      let body = null;
      try {
        body = text ? JSON.parse(text) : null;
      } catch (err) {
        body = null;
      }
      return { response: response, body: body };
    });
  }

  function hostLink(host, text) {
    const link = document.createElement('a');
    link.href = '?page=host_detail&id=' + encodeURIComponent(String(host.host_id || ''));
    link.className = 'host-link host-ip';
    link.textContent = text;
    return link;
  }

  function renderHosts(items) {
    clearNode(tbody);
    items.forEach(function (host) {
      const row = document.createElement('tr');

      const tdIp = document.createElement('td');
      tdIp.appendChild(hostLink(host, host.ip_address || '-'));
      row.appendChild(tdIp);

      const tdHost = document.createElement('td');
      tdHost.textContent = host.hostname || '-';
      row.appendChild(tdHost);

      const tdStatus = document.createElement('td');
      const badge = document.createElement('span');
      const status = host.status || 'unknown';
      badge.className = 'badge' + (status === 'up' ? ' badge-up' : (status === 'down' ? ' badge-down' : ''));
      badge.textContent = status;
      tdStatus.appendChild(badge);
      row.appendChild(tdStatus);

      const tdPorts = document.createElement('td');
      const ports = Array.isArray(host.ports) ? host.ports : [];
      ports.forEach(function (port, index) {
        if (index > 0) tdPorts.appendChild(document.createTextNode(' '));
        const portBadge = document.createElement('span');
        portBadge.className = 'badge';
        portBadge.textContent = String(port.protocol || '').toUpperCase() + '/' + String(port.port_number || '');
        tdPorts.appendChild(portBadge);
        const daemon = String(port.daemon_name || '').trim() + (port.daemon_version ? ' ' + String(port.daemon_version).trim() : '');
        if (daemon.trim() !== '') {
          tdPorts.appendChild(document.createTextNode(' '));
          const daemonEl = document.createElement('span');
          daemonEl.className = 'muted';
          daemonEl.textContent = daemon.trim();
          tdPorts.appendChild(daemonEl);
        }
      });
      row.appendChild(tdPorts);

      tbody.appendChild(row);
    });
  }

  function renderPagination(total) {
    if (pageInfoEl) {
      pageInfoEl.textContent = pageTemplate
        .replace('{page}', String(currentPage))
        .replace('{pages}', String(totalPages))
        .replace('{total}', String(total));
    }
    if (prevBtn) prevBtn.disabled = currentPage <= 1;
    if (nextBtn) nextBtn.disabled = currentPage >= totalPages;

    clearNode(pageButtonsEl);
    if (!pageButtonsEl) return;
    const start = Math.max(1, currentPage - 2);
    const end = Math.min(totalPages, currentPage + 2);
    for (let page = start; page <= end; page++) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-sm' + (page === currentPage ? ' btn-primary' : '');
      btn.textContent = String(page);
      btn.addEventListener('click', (function (targetPage) {
        return function () {
          if (targetPage !== currentPage) loadServiceHosts(currentService, targetPage);
        };
      })(page));
      pageButtonsEl.appendChild(btn);
    }
  }

  function showError(message) {
    if (!errorEl) return;
    errorEl.textContent = message || '';
    setHidden(errorEl, false);
  }

  function loadServiceHosts(service, page) {
    currentService = service;
    currentPage = Math.max(1, page || 1);
    const requestId = ++requestSeq;

    if (serviceNameEl) serviceNameEl.textContent = currentService;
    clearNode(tbody);
    clearNode(pageButtonsEl);
    setHidden(loadingEl, false);
    setHidden(errorEl, true);
    setHidden(emptyEl, true);
    setHidden(tableWrap, true);
    openDialog();

    const offset = (currentPage - 1) * PAGE_SIZE;
    fetch('/service_hosts.php?service=' + encodeURIComponent(currentService) + '&limit=' + PAGE_SIZE + '&offset=' + offset, {
      method: 'GET',
      headers: { 'Accept': 'application/json' },
      credentials: 'same-origin'
    })
      .then(parseJsonResponse)
      .then(function (result) {
        if (requestId !== requestSeq) return;
        setHidden(loadingEl, true);
        if (!result.response.ok || !result.body || result.body.ok !== true) {
          const message = (result.body && result.body.error) ? String(result.body.error) : errorLabel;
          showError(message);
          return;
        }

        const data = result.body.data || {};
        const items = Array.isArray(data.items) ? data.items : [];
        const total = Math.max(0, parseInt(data.total, 10) || 0);
        totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

        if (currentPage > totalPages) {
          loadServiceHosts(currentService, totalPages);
          return;
        }
        if (!items.length) {
          setHidden(emptyEl, false);
          return;
        }

        renderHosts(items);
        renderPagination(total);
        setHidden(tableWrap, false);
      })
      .catch(function () {
        if (requestId !== requestSeq) return;
        setHidden(loadingEl, true);
        showError(networkErrorLabel);
      });
  }

  document.addEventListener('click', function (event) {
    const target = event.target;
    if (!target || !target.closest) return;
    const bubble = target.closest('[data-service-hosts]');
    if (!bubble) return;
    event.preventDefault();
    const service = bubble.getAttribute('data-service-hosts') || '';
    if (service) loadServiceHosts(service, 1);
  });

  if (prevBtn) {
    prevBtn.addEventListener('click', function () {
      if (currentPage > 1) loadServiceHosts(currentService, currentPage - 1);
    });
  }
  if (nextBtn) {
    nextBtn.addEventListener('click', function () {
      if (currentPage < totalPages) loadServiceHosts(currentService, currentPage + 1);
    });
  }

  const initialService = dialog.getAttribute('data-initial-service') || '';
  if (initialService !== '') {
    loadServiceHosts(initialService, 1);
  }
})();
