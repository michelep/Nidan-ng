(function () {
  const editDialog = document.getElementById('modal-edit-agent');
  if (!editDialog) return;

  const editForm = document.getElementById('editAgentForm');
  const resetForm = document.getElementById('resetAgentTokenForm');

  function setField(form, name, value) {
    if (!form) return;
    form.querySelectorAll('[data-edit-agent-field="' + name + '"]').forEach(function (el) {
      if (el.type === 'checkbox') {
        el.checked = String(value) === '1' || value === true;
      } else {
        el.value = value === null || value === undefined ? '' : String(value);
      }
    });
  }

  document.querySelectorAll('[data-edit-agent]').forEach(function (button) {
    button.addEventListener('click', function () {
      const values = {
        agent_id: button.getAttribute('data-agent-id') || '',
        name: button.getAttribute('data-agent-name') || '',
        zone_label: button.getAttribute('data-agent-zone') || '',
        network_id: button.getAttribute('data-agent-network-id') || '',
        is_active: button.getAttribute('data-agent-active') || '0'
      };
      Object.keys(values).forEach(function (key) {
        setField(editForm, key, values[key]);
        if (key === 'agent_id') {
          setField(resetForm, key, values[key]);
        }
      });
    });
  });

  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const message = form.getAttribute('data-confirm') || 'Confirm?';
      if (!window.confirm(message)) {
        event.preventDefault();
      }
    });
  });
})();
