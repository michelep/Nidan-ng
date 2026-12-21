(function () {
  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const message = form.getAttribute('data-confirm') || '';
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  const editForm = document.getElementById('editNetworkForm');
  function setEditField(name, value) {
    if (!editForm) return;
    const field = editForm.querySelector('[name="' + name + '"]');
    if (!field) return;
    if (field.type === 'checkbox') {
      field.checked = value === true || String(value) === '1';
    } else {
      field.value = value === null || value === undefined ? '' : String(value);
      if (field.tagName === 'SELECT' && field.selectedIndex < 0) {
        field.value = '';
      }
    }
  }

  document.querySelectorAll('[data-edit-network]').forEach(function (button) {
    button.addEventListener('click', function () {
      if (!editForm) return;
      setEditField('network_id', button.getAttribute('data-network-id') || '');
      setEditField('name', button.getAttribute('data-network-name') || '');
      setEditField('cidr', button.getAttribute('data-network-cidr') || '');
      setEditField('description', button.getAttribute('data-network-description') || '');
      setEditField('site_id', button.getAttribute('data-network-site') || '');
      setEditField('vlan_id', button.getAttribute('data-network-vlan') || '');
      setEditField('default_criticality', button.getAttribute('data-network-criticality') || 'normal');
      setEditField('is_active', button.getAttribute('data-network-active') === '1');
    });
  });

  const dialog = document.getElementById('modal-scan-detail');
  if (!dialog) return;

  const titleEl = document.getElementById('modal-scan-detail-title');
  const metaEl = document.getElementById('scanDetailMeta');
  const errorEl = document.getElementById('scanDetailError');
  const loadingEl = document.getElementById('scanDetailLoading');
  const emptyEl = document.getElementById('scanDetailEmpty');
  const payloadWrap = document.getElementById('scanDetailPayloadWrap');
  const payloadEl = document.getElementById('scanDetailPayload');

  const titlePrefix = dialog.getAttribute('data-title-prefix') || 'Dettaglio Scansione';
  const labelAgent = dialog.getAttribute('data-label-agent') || 'Agente esecutore:';
  const labelStatus = dialog.getAttribute('data-label-status') || 'Stato:';
  const labelEmpty = dialog.getAttribute('data-label-empty') || 'Nessun risultato disponibile.';
  const labelError = dialog.getAttribute('data-label-error') || 'Errore caricamento dettagli scansione';
  const labelNetworkError = dialog.getAttribute('data-label-network-error') || 'Errore di comunicazione con il server.';

  let currentRequest = 0;

  function setHidden(el, hidden) {
    if (el) el.hidden = hidden;
  }

  function clearNode(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function openDialog() {
    if (typeof dialog.showModal === 'function') {
      if (!dialog.open) dialog.showModal();
    } else {
      dialog.setAttribute('open', '');
    }
  }

  function showError(message) {
    clearNode(errorEl);
    errorEl.textContent = message;
    setHidden(errorEl, false);
  }

  function resetView(id) {
    titleEl.textContent = titlePrefix + ' #' + id;
    clearNode(metaEl);
    setHidden(metaEl, true);
    clearNode(errorEl);
    setHidden(errorEl, true);
    clearNode(payloadEl);
    setHidden(payloadWrap, true);
    setHidden(emptyEl, true);
    setHidden(loadingEl, false);
  }

  function appendMeta(label, value) {
    metaEl.appendChild(document.createTextNode(label + ' '));
    const code = document.createElement('code');
    code.textContent = value;
    metaEl.appendChild(code);
  }

  function isEmptyPayload(payload) {
    if (payload === null || payload === undefined) return true;
    if (typeof payload === 'string') return payload.trim() === '';
    if (Array.isArray(payload)) return payload.length === 0;
    if (typeof payload === 'object') return Object.keys(payload).length === 0;
    return false;
  }

  function renderScan(scan) {
    appendMeta(labelAgent, String(scan.agent_name || '-'));
    metaEl.appendChild(document.createTextNode(' · '));
    appendMeta(labelStatus, String(scan.status || '-'));
    setHidden(metaEl, false);

    if (scan.error_message) {
      showError(String(scan.error_message));
    }

    const payload = scan.result_payload;
    if (isEmptyPayload(payload)) {
      setHidden(emptyEl, false);
    } else {
      payloadEl.textContent = JSON.stringify(payload, null, 2);
      setHidden(payloadWrap, false);
    }
  }

  function loadScan(id) {
    const requestId = ++currentRequest;
    resetView(id);
    openDialog();

    fetch('/scan_detail.php?id=' + encodeURIComponent(id), {
      method: 'GET',
      headers: { 'Accept': 'application/json' },
      credentials: 'same-origin'
    })
      .then(function (response) {
        return response.text().then(function (text) {
          let body = null;
          try {
            body = text ? JSON.parse(text) : null;
          } catch (err) {
            body = null;
          }
          return { response: response, body: body };
        });
      })
      .then(function (result) {
        if (requestId !== currentRequest) return;
        setHidden(loadingEl, true);
        if (!result.response.ok || !result.body || result.body.ok !== true) {
          const message = (result.body && result.body.error) ? String(result.body.error) : labelError;
          showError(message);
          return;
        }
        renderScan(result.body.data || {});
      })
      .catch(function () {
        if (requestId !== currentRequest) return;
        setHidden(loadingEl, true);
        showError(labelNetworkError);
      });
  }

  document.querySelectorAll('[data-scan-detail]').forEach(function (button) {
    button.addEventListener('click', function (event) {
      event.preventDefault();
      const id = button.getAttribute('data-scan-id') || '';
      if (!id) return;
      loadScan(id);
    });
  });
})();
