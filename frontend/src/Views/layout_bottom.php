<?php
declare(strict_types=1);
?>
  </main>
</div>

<?php if (!empty($updatePopup) && is_array($updatePopup)): ?>
  <?php
    $updCurrent = ltrim((string)($updatePopup['current_version'] ?? ''), 'vV');
    $updLatest = ltrim((string)($updatePopup['latest_version'] ?? ''), 'vV');
    $updReleaseUrl = (string)($updatePopup['release_url'] ?? '');
    if (!str_starts_with($updReleaseUrl, 'https://github.com/')) {
        $updReleaseUrl = '';
    }
    $updCsrf = \Nidan\Auth\SessionAuth::csrfToken();
  ?>
  <dialog id="updateNoticeModal" class="modal update-notice-modal" aria-labelledby="updateNoticeTitle">
    <div class="modal-header">
      <h3 id="updateNoticeTitle">Aggiornamento Nidan-ng disponibile</h3>
      <button type="button" class="modal-close" data-update-close aria-label="Chiudi">×</button>
    </div>
    <div class="modal-body">
      <p>È disponibile una nuova versione di Nidan-ng.</p>
      <div class="update-version-flow tabular-nums">
        <span class="update-version-current">v<?= htmlspecialchars($updCurrent, ENT_QUOTES, 'UTF-8') ?></span>
        <i class="fa-solid fa-arrow-right" aria-hidden="true"></i>
        <span class="badge badge-up update-version-latest">v<?= htmlspecialchars($updLatest, ENT_QUOTES, 'UTF-8') ?></span>
      </div>
      <p class="muted">
        Nessun aggiornamento automatico: apri la pagina release su GitHub o controlla lo stato in System Health.
      </p>
      <div class="update-notice-actions">
        <?php if ($updReleaseUrl !== ''): ?>
          <a class="btn btn-primary" href="<?= htmlspecialchars($updReleaseUrl, ENT_QUOTES, 'UTF-8') ?>"
             target="_blank" rel="noopener noreferrer">
            Apri release su GitHub
          </a>
        <?php endif; ?>
        <a class="btn" href="?page=system_health">System Health</a>
        <form method="post" class="inline-form">
          <input type="hidden" name="update_action" value="dismiss_update">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($updCsrf, ENT_QUOTES, 'UTF-8') ?>">
          <input type="hidden" name="version" value="<?= htmlspecialchars($updLatest, ENT_QUOTES, 'UTF-8') ?>">
          <button type="submit" class="btn" data-update-dismiss>Ignora</button>
        </form>
      </div>
    </div>
  </dialog>
<?php endif; ?>
<script src="/js/layout.js" defer></script>
</body>
</html>
