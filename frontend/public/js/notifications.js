(function () {
  const typeSelect = document.getElementById('channelTypeSelect');
  if (!typeSelect) return;

  function updateFields() {
    const value = typeSelect.value;
    document.querySelectorAll('[data-channel-type]').forEach(function (el) {
      const allowed = (el.getAttribute('data-channel-type') || '').split(',').map(function (s) { return s.trim(); });
      el.style.display = allowed.indexOf(value) !== -1 ? '' : 'none';
    });
  }

  typeSelect.addEventListener('change', updateFields);
  updateFields();
})();
