<?php
/**
 * Componente riutilizzabile `net-picker` per la selezione di uno o più segmenti di rete.
 *
 * Modalità:
 * - list: checkbox filtrabili in locale (default per inventari piccoli).
 * - tree: raggruppamento gerarchico per sito/VLAN con checkbox di branco.
 * - remote: ricerca paginata lato server con chip persistenti per le reti selezionate.
 */

declare(strict_types=1);

if (!function_exists('nidan_net_picker_resolve_mode')) {
    function nidan_net_picker_resolve_mode(int $networkCount, int $siteCount, string $override = ''): string
    {
        $override = strtolower(trim($override));
        if (in_array($override, ['list', 'tree', 'remote'], true)) {
            return $override;
        }
        if ($networkCount > 150) {
            return 'remote';
        }
        if ($networkCount > 25 && $siteCount > 0) {
            return 'tree';
        }
        return 'list';
    }
}

if (!function_exists('nidan_net_picker_render')) {
    function nidan_net_picker_render(array $opts): void
    {
        $id = preg_replace('/[^a-zA-Z0-9_-]/', '', (string)($opts['id'] ?? 'net-picker')) ?: 'net-picker';
        $mode = in_array(($opts['mode'] ?? 'list'), ['list', 'tree', 'remote'], true)
            ? (string)$opts['mode']
            : 'list';
        $networks = is_array($opts['networks'] ?? null) ? $opts['networks'] : [];
        $sites = is_array($opts['sites'] ?? null) ? $opts['sites'] : [];
        $markEdit = !empty($opts['mark_edit']);
        $selected = is_array($opts['selected'] ?? null) ? $opts['selected'] : [];
        $remoteLimit = max(1, min(100, (int)($opts['remote_limit'] ?? 50)));
        $t = static fn(string $text, array $params = []): string => \Nidan\I18n\LangTools::t($text, $params);
        $esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

        $selectedPayload = [];
        foreach ($selected as $sel) {
            if (!is_array($sel)) {
                continue;
            }
            $selId = (int)($sel['id'] ?? 0);
            if ($selId <= 0) {
                continue;
            }
            $selectedPayload[] = [
                'id' => $selId,
                'name' => (string)($sel['name'] ?? ('#' . $selId)),
                'cidr' => (string)($sel['cidr'] ?? ''),
            ];
        }
        $selectedJson = json_encode(
            $selectedPayload,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP
        ) ?: '[]';

        $renderNetItem = static function (array $net) use ($esc, $markEdit): void {
            $nid = (int)($net['id'] ?? 0);
            if ($nid <= 0) {
                return;
            }
            $name = trim((string)($net['name'] ?? '')) ?: ('#' . $nid);
            $cidr = trim((string)($net['cidr'] ?? ''));
            $vlanId = isset($net['vlan_id']) && $net['vlan_id'] !== null ? (int)$net['vlan_id'] : null;
            ?>
            <label class="checkbox-inline net-picker-item" data-net-item>
              <input type="checkbox"
                     name="network_ids[]"
                     value="<?= $nid ?>"
                     <?= $markEdit ? 'data-edit-agent-network' : '' ?>
                     data-net-checkbox
                     data-network-id="<?= $nid ?>"
                     data-network-name="<?= $esc($name) ?>"
                     data-network-cidr="<?= $esc($cidr) ?>">
              <span>
                <strong><?= $esc($name) ?></strong>
                <?php if ($cidr !== ''): ?><code><?= $esc($cidr) ?></code><?php endif; ?>
                <?php if ($vlanId !== null): ?><span class="muted"> · VLAN <?= $vlanId ?></span><?php endif; ?>
              </span>
            </label>
            <?php
        };

        $renderNetworkGroups = static function (array $groupNetworks) use ($esc, $renderNetItem, $t): void {
            $byVlan = [];
            $hasVlan = false;
            foreach ($groupNetworks as $net) {
                $vlanId = isset($net['vlan_id']) && $net['vlan_id'] !== null ? (int)$net['vlan_id'] : null;
                if ($vlanId !== null) {
                    $hasVlan = true;
                }
                $key = $vlanId !== null ? (string)$vlanId : 'none';
                $byVlan[$key][] = $net;
            }
            if (!$hasVlan) {
                foreach ($groupNetworks as $net) {
                    $renderNetItem($net);
                }
                return;
            }
            uksort($byVlan, static function (string $a, string $b): int {
                if ($a === 'none') {
                    return 1;
                }
                if ($b === 'none') {
                    return -1;
                }
                return ((int)$a) <=> ((int)$b);
            });
            foreach ($byVlan as $vlanKey => $vlanNetworks) {
                $label = $vlanKey === 'none' ? $t('Senza VLAN') : ('VLAN ' . $vlanKey);
                $ids = [];
                foreach ($vlanNetworks as $net) {
                    $nid = (int)($net['id'] ?? 0);
                    if ($nid > 0) {
                        $ids[] = $nid;
                    }
                }
                $idsString = implode(',', $ids);
                ?>
                <details class="net-tree-node net-tree-vlan" data-net-group-container>
                  <summary>
                    <label class="net-branch-label">
                      <input type="checkbox"
                             data-net-group
                             data-net-group-targets="<?= $esc($idsString) ?>"
                             aria-label="<?= $esc($t('Seleziona tutte le reti del gruppo {name}', ['name' => $label])) ?>">
                      <span class="net-tree-label"><?= $esc($label) ?></span>
                    </label>
                    <span class="net-tree-count" aria-hidden="true">
                      <span data-net-group-count>0</span>/<?= count($ids) ?>
                    </span>
                  </summary>
                  <div class="net-tree-children">
                    <?php foreach ($vlanNetworks as $net) { $renderNetItem($net); } ?>
                  </div>
                </details>
                <?php
            }
        };

        $sitesById = [];
        foreach ($sites as $site) {
            $siteId = (int)($site['id'] ?? 0);
            if ($siteId > 0) {
                $sitesById[$siteId] = $site;
            }
        }
        $childrenByParent = [];
        $rootSites = [];
        foreach ($sitesById as $siteId => $site) {
            $parentId = isset($site['parent_site_id']) && $site['parent_site_id'] !== null
                ? (int)$site['parent_site_id']
                : 0;
            if ($parentId > 0 && $parentId !== $siteId && isset($sitesById[$parentId])) {
                $childrenByParent[$parentId][] = $siteId;
            } else {
                $rootSites[] = $siteId;
            }
        }

        $networksBySite = [];
        foreach ($networks as $net) {
            $netSiteId = isset($net['site_id']) && $net['site_id'] !== null ? (int)$net['site_id'] : 0;
            if ($netSiteId > 0 && !isset($sitesById[$netSiteId])) {
                $netSiteId = 0;
            }
            $networksBySite[$netSiteId][] = $net;
        }

        $collectSiteNetworkIds = null;
        $collectSiteNetworkIds = static function (int $siteId, array $visited = []) use (
            &$collectSiteNetworkIds,
            $childrenByParent,
            $networksBySite
        ): array {
            if (isset($visited[$siteId])) {
                return [];
            }
            $visited[$siteId] = true;
            $ids = [];
            foreach ($networksBySite[$siteId] ?? [] as $net) {
                $nid = (int)($net['id'] ?? 0);
                if ($nid > 0) {
                    $ids[] = $nid;
                }
            }
            foreach ($childrenByParent[$siteId] ?? [] as $childId) {
                foreach ($collectSiteNetworkIds((int)$childId, $visited) as $nid) {
                    if (!in_array($nid, $ids, true)) {
                        $ids[] = $nid;
                    }
                }
            }
            return $ids;
        };

        $renderSiteNode = null;
        $renderSiteNode = static function (int $siteId, array $visited = []) use (
            &$renderSiteNode,
            $sitesById,
            $childrenByParent,
            $networksBySite,
            $collectSiteNetworkIds,
            $renderNetworkGroups,
            $esc,
            $t
        ): void {
            if (isset($visited[$siteId])) {
                return;
            }
            $visited[$siteId] = true;
            $site = $sitesById[$siteId] ?? null;
            if ($site === null) {
                return;
            }
            $childSites = $childrenByParent[$siteId] ?? [];
            $directNetworks = $networksBySite[$siteId] ?? [];
            $allIds = $collectSiteNetworkIds($siteId);
            if (!$allIds && !$childSites) {
                return;
            }
            $siteName = trim((string)($site['name'] ?? '')) ?: ('#' . $siteId);
            $allIdsString = implode(',', $allIds);
            ?>
            <details class="net-tree-node net-tree-site" data-net-group-container>
              <summary>
                <label class="net-branch-label">
                  <input type="checkbox"
                         data-net-group
                         data-net-group-targets="<?= $esc($allIdsString) ?>"
                         aria-label="<?= $esc($t('Seleziona tutte le reti del gruppo {name}', ['name' => $siteName])) ?>">
                  <span class="net-tree-label"><?= $esc($siteName) ?></span>
                </label>
                <span class="net-tree-count" aria-hidden="true">
                  <span data-net-group-count>0</span>/<?= count($allIds) ?>
                </span>
              </summary>
              <div class="net-tree-children">
                <?php
                foreach ($childSites as $childId) {
                    $renderSiteNode((int)$childId, $visited);
                }
                if ($directNetworks) {
                    $renderNetworkGroups($directNetworks);
                }
                ?>
              </div>
            </details>
            <?php
        };
        ?>
        <div class="net-picker"
             id="<?= $esc($id) ?>"
             data-net-picker
             data-net-picker-mode="<?= $esc($mode) ?>"
             data-net-remote-limit="<?= $remoteLimit ?>"
             data-net-selected="<?= $esc($selectedJson) ?>"
             data-label-overlap-warning="<?= $esc($t('Attenzione: i seguenti segmenti sono già coperti da altri agenti:')) ?>"
             data-label-remote-error="<?= $esc($t('Errore ricerca reti.')) ?>"
             data-label-remote-empty="<?= $esc($t('Nessuna rete trovata.')) ?>"
             data-label-remote-loading="<?= $esc($t('Ricerca in corso...')) ?>"
             data-label-remove="<?= $esc($t('Rimuovi rete')) ?>"
             data-label-no-match="<?= $esc($t('Nessun segmento corrisponde al filtro.')) ?>"
             role="group"
             aria-label="<?= $esc($t('Selezione segmenti di rete')) ?>">

          <div class="net-picker-toolbar">
            <input type="search"
                   id="<?= $esc($id) ?>-search"
                   data-net-search
                   autocomplete="off"
                   placeholder="<?= $esc($mode === 'remote' ? $t('Cerca reti per nome o CIDR...') : $t('Filtra segmenti di rete...')) ?>"
                   aria-label="<?= $esc($mode === 'remote' ? $t('Cerca reti per nome o CIDR...') : $t('Filtra segmenti di rete...')) ?>">
            <?php if ($mode === 'remote' && $sites): ?>
              <select data-net-site-filter aria-label="<?= $esc($t('Filtra per sito')) ?>">
                <option value=""><?= $esc($t('Tutti i siti')) ?></option>
                <?php foreach ($sites as $site): ?>
                  <?php $siteOptionId = (int)($site['id'] ?? 0); if ($siteOptionId <= 0) { continue; } ?>
                  <option value="<?= $siteOptionId ?>"><?= $esc((string)($site['name'] ?? ('#' . $siteOptionId))) ?></option>
                <?php endforeach; ?>
              </select>
            <?php endif; ?>
            <span class="net-picker-counter" aria-live="polite">
              <?= $esc($t('Reti selezionate:')) ?> <strong data-net-count>0</strong>
            </span>
          </div>

          <div class="net-picker-actions">
            <button type="button" class="btn btn-sm" data-net-select-filtered><?= $esc($t('Seleziona filtrate')) ?></button>
            <button type="button" class="btn btn-sm" data-net-clear><?= $esc($t('Pulisci')) ?></button>
          </div>

          <?php if ($mode === 'remote'): ?>
            <div class="net-picker-assigned">
              <div class="muted"><?= $esc($t('Reti selezionate:')) ?></div>
              <div class="net-picker-chips" data-net-chips></div>
              <div data-net-hidden-inputs></div>
            </div>
            <div class="net-picker-list net-picker-remote-results"
                 data-net-results
                 role="group"
                 aria-label="<?= $esc($t('Risultati ricerca reti')) ?>"></div>
            <div class="net-picker-remote-meta">
              <span class="muted" data-net-remote-status aria-live="polite"></span>
              <button type="button" class="btn btn-sm" data-net-load-more hidden><?= $esc($t('Carica altri')) ?></button>
            </div>
          <?php elseif ($mode === 'tree'): ?>
            <div class="net-picker-list net-picker-tree" data-net-list>
              <?php
              foreach ($rootSites as $rootSiteId) {
                  $renderSiteNode((int)$rootSiteId);
              }
              if (!empty($networksBySite[0])) {
                  $unassignedNets = $networksBySite[0];
                  $unassignedIds = [];
                  foreach ($unassignedNets as $net) {
                      $nid = (int)($net['id'] ?? 0);
                      if ($nid > 0) {
                          $unassignedIds[] = $nid;
                      }
                  }
                  $unassignedLabel = $t('Senza sito');
                  ?>
                  <details class="net-tree-node net-tree-site" data-net-group-container>
                    <summary>
                      <label class="net-branch-label">
                        <input type="checkbox"
                               data-net-group
                               data-net-group-targets="<?= $esc(implode(',', $unassignedIds)) ?>"
                               aria-label="<?= $esc($t('Seleziona tutte le reti del gruppo {name}', ['name' => $unassignedLabel])) ?>">
                        <span class="net-tree-label"><?= $esc($unassignedLabel) ?></span>
                      </label>
                      <span class="net-tree-count" aria-hidden="true">
                        <span data-net-group-count>0</span>/<?= count($unassignedIds) ?>
                      </span>
                    </summary>
                    <div class="net-tree-children">
                      <?php $renderNetworkGroups($unassignedNets); ?>
                    </div>
                  </details>
                  <?php
              }
              ?>
            </div>
          <?php else: ?>
            <div class="net-picker-list" data-net-list>
              <?php foreach ($networks as $net) { $renderNetItem($net); } ?>
            </div>
          <?php endif; ?>

          <?php if ($mode !== 'remote' && !$networks): ?>
            <p class="muted net-picker-empty"><?= $esc($t('Nessun segmento di rete configurato.')) ?></p>
          <?php endif; ?>
          <p class="muted net-picker-empty" data-net-empty hidden><?= $esc($t('Nessun segmento corrisponde al filtro.')) ?></p>
          <div class="alert alert-warn net-picker-overlap" data-net-overlap-warning role="status" hidden></div>
          <div class="alert alert-err net-picker-error" data-net-error role="alert" hidden></div>
        </div>
        <?php
    }
}
