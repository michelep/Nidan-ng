(function () {
  const page = document.getElementById('maintenancePage');
  if (!page) return;

  const timeInvalidLabel = page.getAttribute('data-label-time-invalid') || 'End date/time must be after start date/time.';

  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const message = form.getAttribute('data-confirm') || '';
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  function syncScopeFields(form) {
    if (!form) return;
    const scopeSelect = form.querySelector('[name="scope_type"]');
    const scopeType = scopeSelect ? scopeSelect.value : 'global';
    form.querySelectorAll('[data-scope-target]').forEach(function (wrapper) {
      const active = wrapper.getAttribute('data-scope-target') === scopeType;
      wrapper.hidden = !active;
      wrapper.querySelectorAll('input, select, textarea').forEach(function (input) {
        input.disabled = !active;
      });
    });
  }

  function setField(form, name, value) {
    if (!form) return;
    const field = form.querySelector('[data-mw-field="' + name + '"], [name="' + name + '"]');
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

  document.querySelectorAll('[data-maintenance-form]').forEach(function (form) {
    const scopeSelect = form.querySelector('[name="scope_type"]');
    if (scopeSelect) {
      scopeSelect.addEventListener('change', function () { syncScopeFields(form); });
    }
    const starts = form.querySelector('[name="starts_at"]');
    const ends = form.querySelector('[name="ends_at"]');
    const errorEl = form.querySelector('[data-mw-time-error]');
    const clearError = function () {
      if (!errorEl) return;
      errorEl.textContent = '';
      errorEl.hidden = true;
    };
    const validateTime = function () {
      if (!starts || !ends) return true;
      const startValue = starts.value;
      const endValue = ends.value;
      if (!startValue || !endValue) return true;
      const startDate = new Date(startValue);
      const endDate = new Date(endValue);
      if (isNaN(startDate.getTime()) || isNaN(endDate.getTime())) return true;
      if (endDate.getTime() <= startDate.getTime()) {
        if (errorEl) {
          errorEl.textContent = timeInvalidLabel;
          errorEl.hidden = false;
        }
        if (typeof ends.focus === 'function') ends.focus();
        return false;
      }
      clearError();
      return true;
    };
    if (starts) starts.addEventListener('input', clearError);
    if (ends) ends.addEventListener('input', clearError);
    form.addEventListener('submit', function (event) {
      if (!validateTime()) event.preventDefault();
    });
    syncScopeFields(form);
  });

  const editForm = document.getElementById('editWindowForm');
  document.querySelectorAll('[data-edit-window]').forEach(function (button) {
    button.addEventListener('click', function () {
      if (!editForm) return;
      const scopeType = button.getAttribute('data-window-scope-type') || 'global';
      const scopeId = button.getAttribute('data-window-scope-id') || '';
      const changeId = button.getAttribute('data-window-change-request-id') || '';
      setField(editForm, 'window_id', button.getAttribute('data-window-id') || '');
      setField(editForm, 'name', button.getAttribute('data-window-name') || '');
      setField(editForm, 'reason', button.getAttribute('data-window-reason') || '');
      setField(editForm, 'scope_type', scopeType);
      setField(editForm, 'starts_at', button.getAttribute('data-window-starts-at') || '');
      setField(editForm, 'ends_at', button.getAttribute('data-window-ends-at') || '');
      setField(editForm, 'is_active', button.getAttribute('data-window-is-active') || '0');
      setField(editForm, 'suppress_notifications', button.getAttribute('data-window-suppress-notifications') || '0');
      setField(editForm, 'suppress_ack_actionable', button.getAttribute('data-window-suppress-ack') || '0');
      setField(editForm, 'host_id', scopeType === 'host' ? scopeId : '');
      setField(editForm, 'network_id', scopeType === 'network' ? scopeId : '');
      setField(editForm, 'site_id', scopeType === 'site' ? scopeId : '');
      setField(editForm, 'change_request_id', scopeType === 'change_request' ? (changeId || scopeId) : '');
      syncScopeFields(editForm);
      const errorEl = editForm.querySelector('[data-mw-time-error]');
      if (errorEl) {
        errorEl.textContent = '';
        errorEl.hidden = true;
      }
    }, true);
  });
})();
