(function () {
  const page = document.getElementById('schedulesPage');
  if (!page) return;

  const labelActive = page.getAttribute('data-label-active') || 'Active';
  const labelPaused = page.getAttribute('data-label-paused') || 'Paused';
  const labelPauseAction = page.getAttribute('data-label-pause') || 'Pause';
  const labelEnableAction = page.getAttribute('data-label-enable') || 'Enable';
  const labelNetworkError = page.getAttribute('data-label-network-error') || 'Server communication error.';
  const feedback = document.getElementById('scheduleAjaxFeedback');

  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const message = form.getAttribute('data-confirm') || '';
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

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

  function showFeedback(message, isError) {
    if (!feedback) return;
    feedback.textContent = message || '';
    feedback.className = isError ? 'alert alert-err' : 'alert alert-ok';
    feedback.hidden = !message;
    if (window._scheduleFeedbackTimer) {
      window.clearTimeout(window._scheduleFeedbackTimer);
    }
    if (message) {
      window._scheduleFeedbackTimer = window.setTimeout(function () {
        feedback.hidden = true;
      }, 5000);
    }
  }

  function formatTimestamp(value) {
    if (value === null || value === undefined) return '-';
    const text = String(value).trim();
    if (!text) return '-';
    return text.replace('T', ' ').slice(0, 19);
  }

  const editForm = document.getElementById('editScheduleForm');
  function setEditField(name, value) {
    if (!editForm) return;
    const field = editForm.querySelector('[name="' + name + '"]');
    if (!field) return;
    field.value = value === null || value === undefined ? '' : String(value);
    if (field.tagName === 'SELECT' && field.selectedIndex < 0) {
      field.value = '';
    }
  }

  document.querySelectorAll('[data-edit-schedule]').forEach(function (button) {
    button.addEventListener('click', function () {
      if (!editForm) return;
      setEditField('schedule_id', button.getAttribute('data-schedule-id') || '');
      setEditField('network_id', button.getAttribute('data-schedule-network-id') || '');
      setEditField('name', button.getAttribute('data-schedule-name') || '');
      setEditField('scan_type', button.getAttribute('data-schedule-scan-type') || 'both');
      setEditField('scan_mode', button.getAttribute('data-schedule-scan-mode') || 'standard');
      setEditField('tcp_ports_spec', button.getAttribute('data-schedule-tcp-ports') || '');
      setEditField('udp_ports_spec', button.getAttribute('data-schedule-udp-ports') || '');
      setEditField('timeout_seconds', button.getAttribute('data-schedule-timeout') || '1.0');
      setEditField('concurrency', button.getAttribute('data-schedule-concurrency') || '50');
      setEditField('schedule_type', button.getAttribute('data-schedule-type') || 'interval');
      setEditField('interval_minutes', button.getAttribute('data-schedule-interval') || '60');
      setEditField('cron_expr', button.getAttribute('data-schedule-cron') || '');
    });
  });

  function updateToggleRow(button, enabled, nextRunAt) {
    const rowId = button.getAttribute('data-schedule-id') || '';
    const row = rowId ? page.querySelector('tr[data-schedule-row="' + rowId + '"]') : button.closest('tr');
    if (row) {
      const status = row.querySelector('[data-schedule-status]');
      if (status) {
        status.className = 'badge ' + (enabled ? 'badge-up' : 'badge-down');
        status.textContent = enabled ? labelActive : labelPaused;
      }
      const next = row.querySelector('[data-schedule-next]');
      if (next && nextRunAt !== undefined) {
        next.textContent = formatTimestamp(nextRunAt);
      }
    }
    const label = enabled ? labelPauseAction : labelEnableAction;
    button.setAttribute('data-schedule-enabled', enabled ? '1' : '0');
    button.title = label;
    button.setAttribute('aria-label', label);
    const text = button.querySelector('span');
    if (text) text.textContent = label;
    const icon = button.querySelector('i');
    if (icon) {
      icon.classList.remove('fa-pause', 'fa-play');
      icon.classList.add(enabled ? 'fa-pause' : 'fa-play');
    }
  }

  document.querySelectorAll('[data-schedule-toggle]').forEach(function (button) {
    button.addEventListener('click', function () {
      const scheduleId = parseInt(button.getAttribute('data-schedule-id') || '0', 10);
      if (!scheduleId) return;
      const currentlyEnabled = button.getAttribute('data-schedule-enabled') === '1';
      const targetEnabled = !currentlyEnabled;
      button.disabled = true;
      fetch('/schedule_action.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ schedule_id: scheduleId, is_enabled: targetEnabled })
      })
        .then(parseJsonResponse)
        .then(function (result) {
          if (!result.response.ok || !result.body || result.body.ok !== true) {
            const message = (result.body && result.body.error) ? String(result.body.error) : labelNetworkError;
            throw new Error(message);
          }
          const data = result.body.data || {};
          const enabled = data.is_enabled === undefined ? targetEnabled : Boolean(data.is_enabled);
          updateToggleRow(button, enabled, data.next_run_at);
          showFeedback(result.body.message || '', false);
        })
        .catch(function (err) {
          const message = (err && err.message) ? err.message : labelNetworkError;
          showFeedback(message, true);
        })
        .finally(function () {
          button.disabled = false;
        });
    });
  });
})();
