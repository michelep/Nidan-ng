(function () {
  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const message = form.getAttribute('data-confirm') || '';
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  const scheduleForm = document.getElementById('reportScheduleForm');
  function findField(name) {
    return scheduleForm ? scheduleForm.querySelector('[name="' + name + '"]') : null;
  }
  function setField(name, value) {
    const field = findField(name);
    if (!field) return;
    if (field.type === 'checkbox') {
      field.checked = String(value) === '1' || value === true;
    } else {
      field.value = value === null || value === undefined ? '' : String(value);
    }
  }

  document.querySelectorAll('[data-new-schedule]').forEach(function (button) {
    button.addEventListener('click', function () {
      if (!scheduleForm) return;
      setField('schedule_id', '');
      setField('name', '');
      setField('scope', scheduleForm.getAttribute('data-default-scope') || '');
      setField('time_range', scheduleForm.getAttribute('data-default-range') || '24h');
      setField('format', scheduleForm.getAttribute('data-default-format') || 'pdf');
      setField('language', scheduleForm.getAttribute('data-default-language') || 'en');
      setField('cadence', 'manual');
      setField('cron_expr', '');
      setField('channel_id', '');
      setField('is_enabled', '1');
    });
  });

  document.querySelectorAll('[data-edit-schedule]').forEach(function (button) {
    button.addEventListener('click', function () {
      if (!scheduleForm) return;
      setField('schedule_id', button.getAttribute('data-schedule-id') || '');
      setField('name', button.getAttribute('data-schedule-name') || '');
      setField('scope', button.getAttribute('data-schedule-scope') || '');
      setField('time_range', button.getAttribute('data-schedule-range') || '24h');
      setField('format', button.getAttribute('data-schedule-format') || 'pdf');
      setField('language', button.getAttribute('data-schedule-language') || 'en');
      setField('cadence', button.getAttribute('data-schedule-cadence') || 'manual');
      setField('cron_expr', button.getAttribute('data-schedule-cron') || '');
      setField('channel_id', button.getAttribute('data-schedule-channel') || '');
      setField('is_enabled', button.getAttribute('data-schedule-enabled') || '0');
    });
  });

  const pendingRows = document.querySelectorAll('tr[data-report-status="queued"], tr[data-report-status="running"]');
  if (pendingRows.length) {
    const key = 'nidanReportsAutoReload';
    let attempts = parseInt(window.sessionStorage.getItem(key) || '0', 10) || 0;
    if (attempts < 20) {
      window.sessionStorage.setItem(key, String(attempts + 1));
      window.setTimeout(function () { window.location.reload(); }, 3000);
    }
  } else {
    window.sessionStorage.removeItem('nidanReportsAutoReload');
  }
})();
