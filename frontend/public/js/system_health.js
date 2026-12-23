(function () {
  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const message = form.getAttribute('data-confirm') || '';
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  document.querySelectorAll('button[data-confirm], input[data-confirm]').forEach(function (control) {
    control.addEventListener('click', function (event) {
      const message = control.getAttribute('data-confirm') || '';
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });
})();
