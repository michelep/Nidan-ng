(function () {
  const page = document.getElementById('agentsPage');
  if (!page) return;

  const seedInvalidLabel = page.getAttribute('data-label-seed-invalid') || 'Enter valid IP or CIDR values for SNMP seeds.';
  const resetConfirmLabel = page.getAttribute('data-label-reset-confirm') || 'Confirm key regeneration to continue.';

  const editDialog = document.getElementById('modal-edit-agent');
  const editForm = document.getElementById('editAgentForm');
  const resetForm = document.getElementById('resetAgentTokenForm');
  const editPicker = document.getElementById('agent-edit-net-picker');

  function formatTimestamp(value) {
    const text = String(value || '').trim();
    if (!text) return '—';
    return text.replace('T', ' ').slice(0, 19);
  }

  function setField(form, name, value) {
    if (!form) return;
    form.querySelectorAll('[data-edit-agent-field="' + name + '"]').forEach(function (el) {
      if (el.type === 'checkbox') {
        el.checked = String(value) === '1' || value === true;
      } else {
        el.value = value === null || value === undefined ? '' : String(value);
        if (el.tagName === 'SELECT' && el.selectedIndex < 0) {
          el.value = '';
        }
      }
    });
  }

  function setSummary(form, values) {
    if (!form) return;
    const statusEl = form.querySelector('[data-agent-summary="status"]');
    if (statusEl) {
      const status = String(values.status || '').trim();
      statusEl.textContent = status || '—';
      statusEl.className = 'badge ' + (status === 'online' ? 'badge-up' : (status === 'busy' ? '' : 'badge-down'));
    }
    const versionEl = form.querySelector('[data-agent-summary="version"]');
    if (versionEl) versionEl.textContent = String(values.version || '').trim() || '—';
    const hbEl = form.querySelector('[data-agent-summary="last_heartbeat"]');
    if (hbEl) hbEl.textContent = formatTimestamp(values.last_heartbeat);
    const ipEl = form.querySelector('[data-agent-summary="ip"]');
    if (ipEl) ipEl.textContent = String(values.ip || '').trim() || '—';
  }

  function collapseReset() {
    if (!resetForm) return;
    const start = resetForm.querySelector('[data-reset-start]');
    const panel = resetForm.querySelector('[data-reset-panel]');
    const confirm = resetForm.querySelector('[data-reset-confirm]');
    if (panel) panel.hidden = true;
    if (start) start.hidden = false;
    if (confirm) {
      confirm.checked = false;
      confirm.setCustomValidity('');
    }
  }

  if (resetForm) {
    const start = resetForm.querySelector('[data-reset-start]');
    const panel = resetForm.querySelector('[data-reset-panel]');
    const cancel = resetForm.querySelector('[data-reset-cancel]');
    const confirm = resetForm.querySelector('[data-reset-confirm]');

    if (start && panel) {
      start.addEventListener('click', function () {
        panel.hidden = false;
        start.hidden = true;
        if (confirm) confirm.focus();
      });
    }
    if (cancel) {
      cancel.addEventListener('click', function () {
        collapseReset();
        if (start) start.focus();
      });
    }
    if (confirm) {
      confirm.addEventListener('change', function () {
        confirm.setCustomValidity('');
      });
    }
    resetForm.addEventListener('submit', function (event) {
      if (confirm && !confirm.checked) {
        event.preventDefault();
        confirm.setCustomValidity(resetConfirmLabel);
        confirm.reportValidity();
        confirm.focus();
      }
    });
  }

  function parseAgentNetworks(rawJson, rawIds) {
    let parsed = null;
    try {
      parsed = rawJson ? JSON.parse(rawJson) : null;
    } catch (err) {
      parsed = null;
    }
    if (Array.isArray(parsed)) {
      return parsed;
    }
    return String(rawIds || '')
      .split(',')
      .map(function (value) { return value.trim(); })
      .filter(Boolean)
      .map(function (id) { return { id: parseInt(id, 10) || 0, name: '#' + id, cidr: '' }; })
      .filter(function (item) { return item.id > 0; });
  }

  document.querySelectorAll('[data-edit-agent]').forEach(function (button) {
    button.addEventListener('click', function () {
      if (!editForm) return;
      const values = {
        agent_id: button.getAttribute('data-agent-id') || '',
        name: button.getAttribute('data-agent-name') || '',
        zone_label: button.getAttribute('data-agent-zone') || '',
        is_active: button.getAttribute('data-agent-active') || '0',
        snmp_profile_id: button.getAttribute('data-agent-snmp-profile-id') || '',
        snmp_seed_ips: button.getAttribute('data-agent-snmp-seed-ips') || ''
      };
      Object.keys(values).forEach(function (key) {
        setField(editForm, key, values[key]);
        if (key === 'agent_id') {
          setField(resetForm, key, values[key]);
        }
      });
      setSummary(editForm, {
        status: button.getAttribute('data-agent-status') || '',
        version: button.getAttribute('data-agent-version') || '',
        last_heartbeat: button.getAttribute('data-agent-last-heartbeat') || '',
        ip: button.getAttribute('data-agent-ip') || ''
      });
      if (window.NidanNetPicker) {
        window.NidanNetPicker.initAll(editForm);
        window.NidanNetPicker.setSelected(
          editPicker || 'agent-edit-net-picker',
          parseAgentNetworks(
            button.getAttribute('data-agent-networks') || '',
            button.getAttribute('data-agent-network-ids') || ''
          )
        );
      }
      const seedError = editForm.querySelector('[data-agent-seed-error]');
      if (seedError) seedError.hidden = true;
      collapseReset();
    }, true);
  });

  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const message = form.getAttribute('data-confirm') || '';
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  function isValidIPv4(value) {
    const parts = value.split('.');
    if (parts.length !== 4) return false;
    return parts.every(function (part) {
      if (!/^(0|[1-9]\d{0,2})$/.test(part)) return false;
      const number = Number(part);
      return number >= 0 && number <= 255;
    });
  }

  function isValidIPv6(value) {
    if (value.indexOf(':') === -1) return false;
    try {
      const parsed = new URL('http://[' + value + ']/');
      return parsed.hostname.length > 0;
    } catch (err) {
      return false;
    }
  }

  function isValidIpOrCidr(token) {
    if (!token) return false;
    const parts = token.split('/');
    if (parts.length > 2) return false;
    const address = parts[0];
    let maxPrefix = 0;
    if (isValidIPv4(address)) {
      maxPrefix = 32;
    } else if (isValidIPv6(address)) {
      maxPrefix = 128;
    } else {
      return false;
    }
    if (parts.length === 2) {
      if (!/^\d+$/.test(parts[1])) return false;
      const prefix = Number(parts[1]);
      if (prefix < 0 || prefix > maxPrefix) return false;
    }
    return true;
  }

  function invalidSeeds(raw) {
    return String(raw || '')
      .split(/[\s,]+/)
      .map(function (value) { return value.trim(); })
      .filter(function (value) { return value !== '' && !isValidIpOrCidr(value); });
  }

  document.querySelectorAll('[data-agent-form]').forEach(function (form) {
    const seedInput = form.querySelector('[name="snmp_seed_ips"]');
    const seedError = form.querySelector('[data-agent-seed-error]');
    if (!seedInput || !seedError) return;
    seedInput.addEventListener('input', function () {
      seedError.hidden = true;
      seedError.textContent = '';
    });
    form.addEventListener('submit', function (event) {
      const invalid = invalidSeeds(seedInput.value);
      if (invalid.length) {
        event.preventDefault();
        seedError.textContent = seedInvalidLabel + ' (' + invalid.join(', ') + ')';
        seedError.hidden = false;
        seedInput.focus();
      } else {
        seedError.hidden = true;
      }
    });
  });

  if (editDialog) {
    editDialog.addEventListener('close', collapseReset);
  }
})();
