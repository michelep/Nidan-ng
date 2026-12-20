<?php
/**
 * Vista "Informazioni" di Nidan-ng.
 *
 * Mostra versione frontend, versione backend, licenza d'uso, autore e sito web.
 */

declare(strict_types=1);

use Nidan\Config;

/** @var \Nidan\ApiClient\NidanApiClient $api */

$aboutRes = $api->request('GET', 'about');
$backendInfo = (!empty($aboutRes['ok']) && is_array($aboutRes['data'])) ? $aboutRes['data'] : [];

$frontendVersion = Config::appVersion();
$backendVersion = (string)($backendInfo['version'] ?? '-');
$licenseName = (string)($backendInfo['license'] ?? Config::license());
$author = (string)($backendInfo['author'] ?? Config::author());
$website = (string)($backendInfo['website'] ?? Config::website());
?>
<div class="card">
  <h2>Informazioni</h2>
  <table>
    <tbody>
      <tr>
        <th>Applicazione</th>
        <td><?= htmlspecialchars(Config::appName(), ENT_QUOTES, 'UTF-8') ?></td>
      </tr>
      <tr>
        <th>Versione frontend</th>
        <td><code><?= htmlspecialchars($frontendVersion, ENT_QUOTES, 'UTF-8') ?></code></td>
      </tr>
      <tr>
        <th>Versione backend</th>
        <td><code><?= htmlspecialchars($backendVersion, ENT_QUOTES, 'UTF-8') ?></code></td>
      </tr>
      <tr>
        <th>Licenza d'uso</th>
        <td><?= htmlspecialchars($licenseName, ENT_QUOTES, 'UTF-8') ?></td>
      </tr>
      <tr>
        <th>Autore</th>
        <td><?= htmlspecialchars($author, ENT_QUOTES, 'UTF-8') ?></td>
      </tr>
      <tr>
        <th>Sito web</th>
        <td>
          <a href="<?= htmlspecialchars($website, ENT_QUOTES, 'UTF-8') ?>" target="_blank" rel="noopener noreferrer">
            <?= htmlspecialchars($website, ENT_QUOTES, 'UTF-8') ?>
          </a>
        </td>
      </tr>
    </tbody>
  </table>
</div>
