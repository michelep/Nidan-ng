(function () {
  const typeSelect = document.getElementById('monitorTypeSelect');
  const actionSelect = document.getElementById('actionTypeSelect');

  function toggleByAttr(selector, attr, value) {
    document.querySelectorAll(selector).forEach(function (el) {
      const allowed = (el.getAttribute(attr) || '').split(',').map(function (s) { return s.trim(); });
      el.style.display = allowed.indexOf(value) !== -1 ? '' : 'none';
    });
  }

  if (typeSelect) {
    const updateType = function () {
      toggleByAttr('[data-show-for-type]', 'data-show-for-type', typeSelect.value);
    };
    typeSelect.addEventListener('change', updateType);
    updateType();
  }

  if (actionSelect) {
    const updateAction = function () {
      toggleByAttr('[data-show-for-action]', 'data-show-for-action', actionSelect.value);
    };
    actionSelect.addEventListener('change', updateAction);
    updateAction();
  }
})();
