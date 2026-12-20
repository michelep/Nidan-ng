(function () {
  const dialogs = Array.from(document.querySelectorAll('dialog.modal'));
  if (!dialogs.length) return;

  function closeAll() {
    dialogs.forEach(function (dialog) {
      if (dialog.open) dialog.close();
    });
  }

  function openDialog(dialog) {
    if (!dialog) return;
    closeAll();
    if (typeof dialog.showModal === 'function') {
      dialog.showModal();
    } else {
      dialog.setAttribute('open', '');
    }
  }

  function closeDialog(dialog) {
    if (!dialog) return;
    if (typeof dialog.close === 'function') dialog.close(); else dialog.removeAttribute('open');
  }

  document.querySelectorAll('[data-open-modal]').forEach(function (button) {
    button.addEventListener('click', function () {
      openDialog(document.getElementById(button.getAttribute('data-open-modal') || ''));
    });
  });

  document.querySelectorAll('[data-close-modal]').forEach(function (button) {
    button.addEventListener('click', function () {
      closeDialog(button.closest('dialog'));
    });
  });

  dialogs.forEach(function (dialog) {
    dialog.addEventListener('click', function (event) {
      if (event.target === dialog) closeDialog(dialog);
    });
  });

  const activeHost = document.querySelector('[data-active-modal]');
  const activeModal = activeHost ? (activeHost.getAttribute('data-active-modal') || '') : '';
  if (activeModal) openDialog(document.getElementById(activeModal));
})();
