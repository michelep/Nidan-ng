<?php
/**
 * Vista cockpit di triage del nodo di rete di Nidan-ng.
 *
 * Mostra header operativo con KPI, tab condivisibili (Overview, Security & Vulns,
 * Activity & Changes, Diagnostics), porte/daemon, vulnerabilità, storico, note e diagnostica.
 */

declare(strict_types=1);

use Nidan\Auth\SessionAuth;
use Nidan\I18n\LangTools;

/** @var \Nidan\ApiClient\NidanApiClient $api */
/** @var string|null $flashSuccess */
/** @var string|null $flashError */
/** @var array<string, mixed> $myAcl */

$t = static fn(string $text, array $params = []): string => LangTools::t($text, $params);
$esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8');

$perms = (isset($myAcl['permissions']) && is_array($myAcl['permissions'])) ? $myAcl['permissions'] : [];
$isAdmin = !empty($myAcl['is_admin']);
$canWriteHosts = !empty($perms['hosts']['write']) || $isAdmin;
$canWriteVulns = !empty($perms['vulnerabilities']['write']) || $isAdmin;
$canWriteScans = !empty($perms['networks']['write']) || $isAdmin;
$canWriteMaintenance = !empty($perms['maintenance']['write']) || $isAdmin;
$canReadLlm = $isAdmin || !empty($perms['llm']['read']) || !empty($perms['llm']['write']);
$canWriteLlm = $isAdmin || !empty($perms['llm']['write']);
$canReadIntel = $isAdmin || !empty($perms['intel']['read']) || !empty($perms['intel']['write']);
$llmResult = null;

$criticalityLabels = [
    'critical' => $t('Critico'),
    'important' => $t('Importante'),
    'relevant' => $t('Rilevante'),
    'normal' => $t('Normale'),
    'negligible' => $t('Trascurabile'),
];

$riskLevelLabels = [
    'critical' => $t('Critico'),
    'danger' => $t('Pericolo'),
    'warning' => $t('Attenzione'),
    'normal' => $t('Normale'),
];

$severityLabels = [
    'critical' => $t('Critica'),
    'high' => $t('Alta'),
    'medium' => $t('Media'),
    'low' => $t('Bassa'),
    'info' => $t('Informativa'),
    'none' => $t('Nessuna'),
];

$eventTypeLabels = [
    'host_discovered' => $t('Host rilevato'),
    'host_up' => $t('Host online'),
    'host_down' => $t('Host offline'),
    'host_removed' => $t('Host rimosso'),
    'service_discovered' => $t('Servizio rilevato'),
    'service_closed' => $t('Servizio chiuso'),
    'service_changed' => $t('Servizio modificato'),
    'vulnerability_discovered' => $t('Vulnerabilità rilevata'),
    'monitor_notification' => $t('Notifica monitor'),
    'nuclei_scan' => $t('Scansione nuclei'),
];

$portHistoryEventLabels = [
    'opened' => $t('Porta aperta'),
    'closed' => $t('Porta chiusa'),
    'observed' => $t('Osservato'),
    'daemon_changed' => $t('Daemon modificato'),
    'banner_changed' => $t('Banner modificato'),
];

$vulnStatusLabels = [
    'open' => $t('Aperta'),
    'mitigated' => $t('Mitigata'),
    'accepted_risk' => $t('Rischio accettato'),
    'false_positive' => $t('Falso positivo'),
    'closed' => $t('Chiusa'),
];

$maintenanceStatusLabels = [
    'active' => $t('Attivo'),
    'scheduled' => $t('Pianificata'),
    'expired' => $t('Scaduta'),
    'cancelled' => $t('Annullata'),
];

$scopeTypeLabels = [
    'global' => $t('Globale'),
    'host' => $t('Nodo'),
    'network' => $t('Rete'),
    'site' => $t('Sito'),
    'change_request' => $t('Change Request'),
];

$snmpStatusLabels = [
    'auth_failed' => $t('Autenticazione fallita'),
    'timeout' => $t('Timeout'),
    'unsupported' => $t('Non supportato'),
    'unknown' => $t('Sconosciuto'),
];

$formatDate = static function ($raw, string $empty = '—') use ($t): string {
    $value = trim((string)($raw ?? ''));
    if ($value === '') {
        return $empty;
    }
    try {
        $dt = new DateTimeImmutable($value, new DateTimeZone('UTC'));
        $dt = $dt->setTimezone(new DateTimeZone('UTC'));
    } catch (Throwable $e) {
        return str_replace('T', ' ', $value);
    }
    $months = LangTools::locale() === 'it'
        ? [1 => 'gen', 2 => 'feb', 3 => 'mar', 4 => 'apr', 5 => 'mag', 6 => 'giu', 7 => 'lug', 8 => 'ago', 9 => 'set', 10 => 'ott', 11 => 'nov', 12 => 'dic']
        : [1 => 'Jan', 2 => 'Feb', 3 => 'Mar', 4 => 'Apr', 5 => 'May', 6 => 'Jun', 7 => 'Jul', 8 => 'Aug', 9 => 'Sep', 10 => 'Oct', 11 => 'Nov', 12 => 'Dec'];
    $month = $months[(int)$dt->format('n')] ?? $dt->format('M');
    if (LangTools::locale() === 'it') {
        return $dt->format('d') . ' ' . $month . ' ' . $dt->format('Y, H:i') . ' UTC';
    }
    return $month . ' ' . $dt->format('j') . ', ' . $dt->format('Y, H:i') . ' UTC';
};

$formatBucketRange = static function ($startRaw, $endRaw): string {
    try {
        $start = (new DateTimeImmutable((string)$startRaw, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone('UTC'));
        $end = (new DateTimeImmutable((string)$endRaw, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone('UTC'));
    } catch (Throwable $e) {
        return trim((string)$startRaw . ' – ' . (string)$endRaw);
    }
    $months = LangTools::locale() === 'it'
        ? [1 => 'gen', 2 => 'feb', 3 => 'mar', 4 => 'apr', 5 => 'mag', 6 => 'giu', 7 => 'lug', 8 => 'ago', 9 => 'set', 10 => 'ott', 11 => 'nov', 12 => 'dic']
        : [1 => 'Jan', 2 => 'Feb', 3 => 'Mar', 4 => 'Apr', 5 => 'May', 6 => 'Jun', 7 => 'Jul', 8 => 'Aug', 9 => 'Sep', 10 => 'Oct', 11 => 'Nov', 12 => 'Dec'];
    $startMonth = $months[(int)$start->format('n')] ?? $start->format('M');
    $endMonth = $months[(int)$end->format('n')] ?? $end->format('M');
    if (LangTools::locale() === 'it') {
        if ($start->format('Y-m-d') === $end->format('Y-m-d')) {
            return $start->format('d') . ' ' . $startMonth . ' ' . $start->format('Y, H:i') . '–' . $end->format('H:i') . ' UTC';
        }
        return $start->format('d') . ' ' . $startMonth . ' ' . $start->format('Y, H:i') . ' – '
            . $end->format('d') . ' ' . $endMonth . ' ' . $end->format('Y, H:i') . ' UTC';
    }
    if ($start->format('Y-m-d') === $end->format('Y-m-d')) {
        return $startMonth . ' ' . $start->format('j') . ', ' . $start->format('Y, H:i') . '–' . $end->format('H:i') . ' UTC';
    }
    return $startMonth . ' ' . $start->format('j') . ', ' . $start->format('Y, H:i') . ' – '
        . $endMonth . ' ' . $end->format('j') . ', ' . $end->format('Y, H:i') . ' UTC';
};

$hostId = (int)($_GET['id'] ?? 0);
$activeModal = null;
$csrfToken = SessionAuth::csrfToken();
$validTabs = ['overview', 'vulns', 'activity', 'diagnostics'];
$tabRequested = strtolower(trim((string)($_GET['tab'] ?? '')));
$activeTab = in_array($tabRequested, $validTabs, true) ? $tabRequested : 'overview';
$uptimeWindow = strtolower(trim((string)($_GET['uptime_window'] ?? '24h')));
if (!in_array($uptimeWindow, ['24h', '48h'], true)) {
    $uptimeWindow = '24h';
}
$activityFrom = trim((string)($_GET['act_from'] ?? ''));
$activityTo = trim((string)($_GET['act_to'] ?? ''));
if ($tabRequested === '' && $activityFrom !== '' && $activityTo !== '') {
    $activeTab = 'activity';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $hostId > 0) {
    $action = (string)($_POST['action'] ?? '');
    $postTab = strtolower(trim((string)($_POST['tab'] ?? '')));
    if (in_array($postTab, $validTabs, true)) {
        $activeTab = $postTab;
    }
    $csrfValid = SessionAuth::verifyCsrf((string)($_POST['csrf_token'] ?? ''));

    if (!$csrfValid) {
        $flashError = $t('CSRF token non valido. Ricarica la pagina e riprova.');
    } elseif ($action === 'create_tag_and_attach') {
        if (!$canWriteHosts) {
            $flashError = 'Non hai i permessi di scrittura sui Nodi di Rete.';
        } else {
            $tagName = trim((string)($_POST['tag_name'] ?? ''));
            if ($tagName === '') {
                $flashError = 'Il nome del tag è obbligatorio.';
                $activeModal = 'modal-edit-host';
            } else {
                $res = $api->request('POST', "hosts/{$hostId}/tags", ['tag_name' => $tagName]);
                if (!empty($res['ok'])) {
                    $flashSuccess = "Tag '{$tagName}' associato al nodo.";
                } else {
                    $flashError = 'Errore associazione tag: ' . (string)($res['error'] ?? 'errore sconosciuto');
                    $activeModal = 'modal-edit-host';
                }
            }
        }
    } elseif ($action === 'detach_tag') {
        if (!$canWriteHosts) {
            $flashError = 'Non hai i permessi di scrittura sui Nodi di Rete.';
        } else {
            $tagId = (int)($_POST['tag_id'] ?? 0);
            if ($tagId <= 0) {
                $flashError = 'ID tag non valido.';
                $activeModal = 'modal-edit-host';
            } else {
                $res = $api->request('DELETE', "hosts/{$hostId}/tags/{$tagId}");
                if (!empty($res['ok'])) {
                    $flashSuccess = 'Tag rimosso dal nodo.';
                } else {
                    $flashError = 'Errore rimozione tag: ' . (string)($res['error'] ?? 'errore sconosciuto');
                    $activeModal = 'modal-edit-host';
                }
            }
        }
    } elseif ($action === 'add_note') {
        if (!$canWriteHosts) {
            $flashError = 'Non hai i permessi di scrittura sui Nodi di Rete.';
        } else {
            $noteText = trim((string)($_POST['note'] ?? ''));
            if ($noteText === '') {
                $flashError = 'Il testo della nota è obbligatorio.';
                $activeModal = 'modal-add-note';
            } else {
                $res = $api->request('POST', "hosts/{$hostId}/notes", ['note' => $noteText]);
                if (!empty($res['ok'])) {
                    $flashSuccess = 'Nota aggiunta al nodo.';
                } else {
                    $flashError = 'Errore aggiunta nota: ' . (string)($res['error'] ?? 'errore sconosciuto');
                    $activeModal = 'modal-add-note';
                }
            }
        }
    } elseif ($action === 'assign_host') {
        if (!$canWriteHosts) {
            $flashError = 'Non hai i permessi di scrittura sui Nodi di Rete.';
        } else {
            $kind = (string)($_POST['assignment_kind'] ?? 'contact');
            $responsibility = (string)($_POST['responsibility'] ?? 'assignee');
            $notes = trim((string)($_POST['notes'] ?? ''));
            $contactId = (int)($_POST['contact_id'] ?? 0);
            $groupId = (int)($_POST['group_id'] ?? 0);
            $userId = (int)($_POST['user_id'] ?? 0);

            $body = [
                'assignment_kind' => $kind,
                'responsibility' => $responsibility,
                'notes' => $notes !== '' ? $notes : null,
            ];

            $valid = true;
            if ($kind === 'contact') {
                $valid = $contactId > 0;
                $body['contact_id'] = $contactId > 0 ? $contactId : null;
            } elseif ($kind === 'group') {
                $valid = $groupId > 0;
                $body['group_id'] = $groupId > 0 ? $groupId : null;
            } elseif ($kind === 'user') {
                $valid = $userId > 0;
                $body['user_id'] = $userId > 0 ? $userId : null;
            } else {
                $valid = false;
            }

            if (!$valid) {
                $flashError = 'Specifica un ID valido per il tipo di assegnazione selezionato.';
                $activeModal = 'modal-assign-contact';
            } else {
                $res = $api->request('POST', "hosts/{$hostId}/assignments", $body);
                if (!empty($res['ok'])) {
                    $flashSuccess = 'Assegnazione salvata.';
                } else {
                    $flashError = 'Errore salvataggio assegnazione: ' . (string)($res['error'] ?? 'errore sconosciuto');
                    $activeModal = 'modal-assign-contact';
                }
            }
        }
    } elseif ($action === 'update_host_settings') {
        if (!$canWriteHosts) {
            $flashError = 'Non hai i permessi di scrittura sui Nodi di Rete.';
        } else {
            $criticality = (string)($_POST['criticality'] ?? 'normal');
            $targetEnabled = isset($_POST['vuln_scan_enabled']);
            if (!isset($criticalityLabels[$criticality])) {
                $flashError = 'Livello di rilevanza non valido.';
                $activeModal = 'modal-edit-host';
            } else {
                $resCrit = $api->request('PATCH', "hosts/{$hostId}/criticality", ['criticality' => $criticality]);
                if (empty($resCrit['ok'])) {
                    $flashError = 'Errore aggiornamento rilevanza: ' . (string)($resCrit['error'] ?? 'errore sconosciuto');
                    $activeModal = 'modal-edit-host';
                } else {
                    $resVuln = $api->request('PATCH', "hosts/{$hostId}/vuln-scan", ['enabled' => $targetEnabled]);
                    if (empty($resVuln['ok'])) {
                        $flashError = 'Errore aggiornamento scansione vulnerabilità: ' . (string)($resVuln['error'] ?? 'errore sconosciuto');
                        $activeModal = 'modal-edit-host';
                    } else {
                        $flashSuccess = 'Configurazione nodo aggiornata.';
                    }
                }
            }
        }
    } elseif ($action === 'forget_host') {
        if (!$canWriteHosts) {
            $flashError = $t('Non hai i permessi di scrittura sui Nodi di Rete.');
        } else {
            $res = $api->request('DELETE', "hosts/{$hostId}");
            if (!empty($res['ok'])) {
                header('Location: ?page=hosts&forgotten=1');
                exit;
            }
            $flashError = $t('Errore eliminazione nodo: {error}', [
                'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
            ]);
            $activeModal = 'modal-edit-host';
        }
    } elseif ($action === 'run_scan') {
        if (!$canWriteScans) {
            $flashError = $t('Non hai i permessi per avviare scansioni.');
        } else {
            $hostLookup = $api->request('GET', "hosts/{$hostId}");
            $hostLookupData = (!empty($hostLookup['ok']) && is_array($hostLookup['data'])) ? $hostLookup['data'] : [];
            $lookupIp = trim((string)($hostLookupData['ip_address'] ?? ''));
            $lookupNetworkId = (int)($hostLookupData['network_id'] ?? 0);
            if ($lookupIp === '') {
                $flashError = $t('Nodo non trovato.');
            } elseif ($lookupNetworkId <= 0) {
                $flashError = $t('Nodo senza segmento di rete associato: impossibile avviare la scansione.');
            } else {
                $scanRes = $api->request('POST', 'scans', [
                    'targets' => $lookupIp,
                    'network_id' => $lookupNetworkId,
                    'scan_type' => 'both',
                    'scan_mode' => 'standard',
                ]);
                if (!empty($scanRes['ok'])) {
                    $jobId = (int)($scanRes['data']['job_id'] ?? 0);
                    $flashSuccess = $jobId > 0
                        ? $t('Scansione avviata (job #{id}).', ['id' => $jobId])
                        : $t('Scansione avviata.');
                } else {
                    $flashError = $t('Errore avvio scansione: {error}', [
                        'error' => (string)($scanRes['error'] ?? $t('errore sconosciuto')),
                    ]);
                }
            }
        }
    } elseif ($action === 'run_llm_assessment') {
        if (!$canWriteLlm) {
            $flashError = $t('Non hai i permessi per eseguire analisi LLM.');
        } else {
            $llmBody = [
                'provider' => trim((string)($_POST['provider'] ?? '')) ?: null,
                'refresh' => isset($_POST['refresh']),
                'confirm_external' => isset($_POST['confirm_external']),
            ];
            $llmRes = $api->request('POST', "hosts/{$hostId}/ai/assessment", $llmBody);
            if (!empty($llmRes['ok']) && is_array($llmRes['data'])) {
                $llmResult = $llmRes['data'];
                $flashSuccess = !empty($llmResult['cached'])
                    ? $t('Analisi LLM recuperata dalla cache.')
                    : $t('Analisi LLM completata.');
            } else {
                $flashError = $t('Errore analisi LLM: {error}', [
                    'error' => (string)($llmRes['error'] ?? $t('errore sconosciuto')),
                ]);
            }
        }
    } elseif ($action === 'merge_identity_candidate') {
        if (!$isAdmin) {
            $flashError = $t('Solo gli amministratori possono unire o rifiutare i candidati identità.');
        } else {
            $candidateId = (int)($_POST['candidate_id'] ?? 0);
            if ($candidateId <= 0) {
                $flashError = $t('Candidato identità non valido.');
            } else {
                $res = $api->request('POST', "hosts/identity/candidates/{$candidateId}/merge");
                if (!empty($res['ok'])) {
                    $targetHostId = (int)($res['data']['target_host_id'] ?? 0);
                    if ($targetHostId > 0 && $targetHostId !== $hostId) {
                        header('Location: ?page=host_detail&id=' . $targetHostId . '&tab=overview&identity_resolved=merged');
                        exit;
                    }
                    $flashSuccess = $t('Candidato identità unito nel nodo.');
                } else {
                    $flashError = $t('Errore unione candidato identità: {error}', [
                        'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                    ]);
                }
            }
        }
    } elseif ($action === 'reject_identity_candidate') {
        if (!$isAdmin) {
            $flashError = $t('Solo gli amministratori possono unire o rifiutare i candidati identità.');
        } else {
            $candidateId = (int)($_POST['candidate_id'] ?? 0);
            if ($candidateId <= 0) {
                $flashError = $t('Candidato identità non valido.');
            } else {
                $res = $api->request('POST', "hosts/identity/candidates/{$candidateId}/reject");
                if (!empty($res['ok'])) {
                    $flashSuccess = $t('Candidato identità rifiutato.');
                } else {
                    $flashError = $t('Errore rifiuto candidato identità: {error}', [
                        'error' => (string)($res['error'] ?? $t('errore sconosciuto')),
                    ]);
                }
            }
        }
    } elseif ($action === 'update_vuln_status') {
        if (!$canWriteVulns) {
            $flashError = 'Non hai i permessi di scrittura sulle Vulnerabilità.';
        } else {
            $hvId = (int)($_POST['hv_id'] ?? 0);
            $status = (string)($_POST['status'] ?? 'open');
            $notes = trim((string)($_POST['notes'] ?? ''));
            if ($hvId <= 0) {
                $flashError = 'ID riscontro vulnerabilità non valido.';
            } else {
                $body = ['status' => $status];
                if ($notes !== '') {
                    $body['notes'] = $notes;
                }
                $res = $api->request('PATCH', "vulnerabilities/findings/{$hvId}", $body);
                if (!empty($res['ok'])) {
                    $flashSuccess = 'Stato vulnerabilità aggiornato.';
                } else {
                    $flashError = 'Errore aggiornamento vulnerabilità: ' . (string)($res['error'] ?? 'errore sconosciuto');
                }
            }
        }
    }
}

$hostRes = $api->request('GET', "hosts/{$hostId}");
$host = (!empty($hostRes['ok']) && is_array($hostRes['data']) && $hostRes['data'] !== []) ? $hostRes['data'] : null;

$portsRes = $api->request('GET', "hosts/{$hostId}/ports");
$ports = (!empty($portsRes['ok']) && is_array($portsRes['data'])) ? $portsRes['data'] : [];

$historyPerPage = 10;
$historyPage = max(1, (int)($_GET['hpg'] ?? 1));
$fetchHistoryPage = function (int $page) use ($api, $hostId, $historyPerPage): array {
    $offset = ($page - 1) * $historyPerPage;
    $res = $api->request('GET', "hosts/{$hostId}/ports/history/paged?limit={$historyPerPage}&offset={$offset}");
    if (!empty($res['ok']) && is_array($res['data'])) {
        return [
            'items' => (array)($res['data']['items'] ?? []),
            'total' => (int)($res['data']['total'] ?? 0),
        ];
    }
    return ['items' => [], 'total' => 0];
};
$historyResult = $fetchHistoryPage($historyPage);
$history = $historyResult['items'];
$historyTotal = $historyResult['total'];
$historyTotalPages = max(1, (int)ceil($historyTotal / $historyPerPage));
if ($historyPage > $historyTotalPages) {
    $historyPage = $historyTotalPages;
    $historyResult = $fetchHistoryPage($historyPage);
    $history = $historyResult['items'];
    $historyTotal = $historyResult['total'];
}
$historyPageUrl = function (int $page) use ($hostId, $uptimeWindow): string {
    return '?page=host_detail&id=' . $hostId . '&tab=activity&uptime_window=' . rawurlencode($uptimeWindow) . '&hpg=' . $page . '#activity';
};

$vulnRes = $api->request('GET', "hosts/{$hostId}/vulnerabilities");
$vulns = (!empty($vulnRes['ok']) && is_array($vulnRes['data'])) ? $vulnRes['data'] : [];

$contactsRes = $api->request('GET', 'contacts');
$contacts = (!empty($contactsRes['ok']) && is_array($contactsRes['data'])) ? $contactsRes['data'] : [];

$uptimeRes = $api->request('GET', "hosts/{$hostId}/uptime?window=" . rawurlencode($uptimeWindow));
$uptime = (!empty($uptimeRes['ok']) && is_array($uptimeRes['data']) && $uptimeRes['data'] !== [])
    ? $uptimeRes['data']
    : [];
$activityDetail = null;
$activityDetailError = null;
if ($activityFrom !== '' && $activityTo !== '') {
    $detailQuery = http_build_query([
        'from' => $activityFrom,
        'to' => $activityTo,
        'limit' => 200,
    ]);
    $activityDetailRes = $api->request('GET', "hosts/{$hostId}/uptime/detail?{$detailQuery}");
    if (!empty($activityDetailRes['ok']) && is_array($activityDetailRes['data'])) {
        $activityDetail = $activityDetailRes['data'];
    } else {
        $activityDetailError = (string)($activityDetailRes['error'] ?? $t('errore sconosciuto'));
    }
}

$llmData = [];
if ($canReadLlm) {
    if (is_array($llmResult)) {
        $llmData = $llmResult;
    } else {
        $llmOverviewRes = $api->request('GET', "hosts/{$hostId}/ai/assessment");
        if (!empty($llmOverviewRes['ok']) && is_array($llmOverviewRes['data'])) {
            $llmData = $llmOverviewRes['data'];
        }
    }
}
?>
<div id="hostDetailPage"
     class="hdt-page"
     data-host-id="<?= $hostId ?>"
     data-active-modal="<?= $esc((string)($activeModal ?? '')) ?>"
     data-active-tab="<?= $esc($activeTab) ?>"
     data-label-tech-headers="<?= $esc($t('+{n} headers', ['n' => '{n}'])) ?>">
<?php if ($host === null): ?>
  <div class="card"><p class="alert alert-err"><?= $esc($t('Nodo non trovato.')) ?></p></div>
<?php else: ?>
  <?php
    $hostIpValue = (string)($host['ip_address'] ?? '');
    $hostNameValue = trim((string)($host['hostname'] ?? ''));
    $hostStatus = strtolower((string)($host['status'] ?? 'unknown'));
    $hostStatusLabel = strtoupper($hostStatus);
    $hostStatusClass = $hostStatus === 'up' ? 'badge-up' : ($hostStatus === 'down' ? 'badge-down' : '');
    $externalHostIp = $hostIpValue;
    if (filter_var($hostIpValue, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $externalHostIp = '[' . $hostIpValue . ']';
    }
    $externalNodeUrl = 'http://' . $externalHostIp;
    $externalHostnameUrl = $hostNameValue !== '' ? 'http://' . $hostNameValue : '';

    $hostMaintenance = is_array($host['maintenance'] ?? null) ? $host['maintenance'] : [];
    $hostMaintenanceWindows = is_array($hostMaintenance['windows'] ?? null) ? $hostMaintenance['windows'] : [];
    $hostInMaintenance = !empty($host['in_maintenance']) || !empty($hostMaintenance['in_maintenance']);
    $firstMaintenanceWindow = $hostMaintenanceWindows[0] ?? null;

    $hostTagsInitial = is_array($host['tags'] ?? null) ? $host['tags'] : [];
    $relevantTags = [];
    $techTags = [];
    foreach ($hostTagsInitial as $hostTagItem) {
        $tagNameValue = (string)($hostTagItem['name'] ?? '');
        if (stripos($tagNameValue, 'tech:') === 0) {
            $techTags[] = $hostTagItem;
        } else {
            $relevantTags[] = $hostTagItem;
        }
    }
    $technologies = is_array($host['technologies'] ?? null) ? $host['technologies'] : [];
    $hostEvents = is_array($host['events'] ?? null) ? $host['events'] : [];
    $maintenanceHistory = is_array($host['maintenance_windows'] ?? null) ? $host['maintenance_windows'] : [];
    $snmpDiagnostics = is_array($host['snmp_diagnostics'] ?? null) ? $host['snmp_diagnostics'] : [];
    $ingest = is_array($host['ingest'] ?? null) ? $host['ingest'] : [];

    $crit = (string)($host['criticality'] ?? 'normal');
    $critLabel = $criticalityLabels[$crit] ?? $crit;
    $risk = (string)($host['risk_level'] ?? 'normal');
    $riskLabel = $riskLevelLabels[$risk] ?? $risk;
    $vulnEnabled = !empty($host['vuln_scan_enabled']);

    $openPortsCount = 0;
    $openFilteredPortsCount = 0;
    foreach ($ports as $portCountItem) {
        $stateValue = (string)($portCountItem['state'] ?? '');
        if ($stateValue === 'open') {
            $openPortsCount++;
        } elseif ($stateValue === 'open_filtered') {
            $openFilteredPortsCount++;
        }
    }
    $openVulnsCount = 0;
    foreach ($vulns as $vulnCountItem) {
        if ((string)($vulnCountItem['status'] ?? '') === 'open') {
            $openVulnsCount++;
        }
    }
    $nucleiScans = is_array($host['nuclei_scans'] ?? null) ? $host['nuclei_scans'] : [];
    $lastNucleiScan = $nucleiScans[0] ?? null;

    $siteName = trim((string)($host['site_name'] ?? ''));
    $networkName = trim((string)($host['network_name'] ?? ''));
    $agentName = trim((string)($host['agent_name'] ?? ''));
    $macValue = trim((string)($host['mac_address'] ?? ''));
    $fingerprintValue = trim((string)($host['fingerprint'] ?? ''));
    $fingerprintDuplicated = $macValue !== '' && $fingerprintValue !== ''
        && strcasecmp(str_replace([':', '-'], '', $macValue), str_replace([':', '-'], '', $fingerprintValue)) === 0;
    $identityFp = is_array($host['identity'] ?? null) ? $host['identity'] : [];
    $hostIpHistory = is_array($host['ip_history'] ?? null) ? $host['ip_history'] : [];
    $hostIdentityCandidates = is_array($host['identity_candidates'] ?? null) ? $host['identity_candidates'] : [];
    $hostIdentitySwaps = is_array($host['identity_swaps'] ?? null) ? $host['identity_swaps'] : [];
    $dhcpMoved = !empty($host['dhcp_moved']);
    $identityMac = trim((string)($identityFp['mac'] ?? $macValue));
    $identityMacRandomized = !empty($identityFp['is_mac_randomized']);
    $movedOldIps = [];
    foreach ($hostIpHistory as $ihItem) {
        if (empty($ihItem['is_current'])) {
            $oldIpText = trim((string)($ihItem['ip'] ?? ''));
            if ($oldIpText !== '') {
                $movedOldIps[] = $oldIpText;
            }
        }
    }
    $dhcpMovedTitle = $movedOldIps
        ? $t('IP precedenti: {ips}', ['ips' => implode(', ', $movedOldIps)])
        : $t('DHCP moved');
    $tabUrl = static function (string $tab) use ($hostId, $uptimeWindow): string {
        return '?page=host_detail&id=' . $hostId . '&tab=' . $tab . '&uptime_window=' . rawurlencode($uptimeWindow) . '#' . $tab;
    };
  ?>

  <section class="card hdt-cockpit-card" aria-label="<?= $esc($t('Cockpit del nodo')) ?>">
    <div class="hdt-header-row">
      <div class="hdt-header-left">
        <h2 class="host-detail-heading">
          <code><?= $esc($hostIpValue) ?></code>
          <?php if ($hostNameValue !== ''): ?>
            <span class="host-detail-sep">—</span>
            <a class="host-detail-hostname-link" href="<?= $esc($externalHostnameUrl) ?>"
               target="_blank" rel="noopener noreferrer"
               title="<?= $esc($t('Apri hostname in nuova scheda')) ?>">
              <?= $esc($hostNameValue) ?>
            </a>
          <?php endif; ?>
          <a class="host-external-link" href="<?= $esc($externalNodeUrl) ?>"
             target="_blank" rel="noopener noreferrer"
             title="<?= $esc($t('Apri nodo via HTTP in nuova scheda')) ?>"
             aria-label="<?= $esc($t('Apri nodo via HTTP in nuova scheda')) ?>">
            <i class="fa-solid fa-arrow-up-right-from-square" aria-hidden="true"></i>
          </a>
        </h2>
        <div class="hdt-badges">
          <span class="badge <?= $esc($hostStatusClass) ?>"><?= $esc($hostStatusLabel) ?></span>
          <?php if ($dhcpMoved): ?>
            <span class="badge badge-dhcp-moved tabular-nums" title="<?= $esc($dhcpMovedTitle) ?>">
              DHCP moved
            </span>
          <?php endif; ?>
          <?php if ($hostInMaintenance): ?>
            <span class="badge badge-maintenance">
              <i class="fa-solid fa-wrench" aria-hidden="true"></i>
              <?= $esc($t('In maintenance')) ?>
            </span>
            <?php foreach ($hostMaintenanceWindows as $mw): ?>
              <?php $mwId = (int)($mw['id'] ?? 0); if ($mwId <= 0) { continue; } ?>
              <a class="badge badge-maintenance" href="?page=maintenance&amp;window_id=<?= $mwId ?>">
                <?= $esc((string)($mw['name'] ?? ('#' . $mwId))) ?>
              </a>
            <?php endforeach; ?>
          <?php endif; ?>
          <span class="badge crit-<?= $esc($crit) ?>"><?= $esc($critLabel) ?></span>
        </div>
      </div>
      <div class="hdt-header-actions">
        <?php if ($canWriteHosts): ?>
          <button type="button" class="btn btn-primary btn-sm" data-open-modal="modal-edit-host">
            <i class="fa-solid fa-pen" aria-hidden="true"></i> <?= $esc($t('Modifica')) ?>
          </button>
        <?php endif; ?>
        <?php if ($canWriteScans): ?>
          <form method="post" class="inline-form">
            <input type="hidden" name="action" value="run_scan">
            <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
            <input type="hidden" name="tab" value="<?= $esc($activeTab) ?>">
            <button type="submit" class="btn btn-sm">
              <i class="fa-solid fa-play" aria-hidden="true"></i> <?= $esc($t('Avvia scansione')) ?>
            </button>
          </form>
        <?php endif; ?>
        <?php if ($canWriteMaintenance): ?>
          <a class="btn btn-sm" href="?page=maintenance&amp;new_host_id=<?= $hostId ?>">
            <i class="fa-solid fa-bell-slash" aria-hidden="true"></i> <?= $esc($t('Mute / Manutenzione')) ?>
          </a>
        <?php endif; ?>
      </div>
    </div>

    <div class="hdt-kpi-strip" aria-label="<?= $esc($t('Indicatori operativi del nodo')) ?>">
      <div class="hdt-kpi">
        <div class="hdt-kpi-label"><?= $esc($t('Ultima scansione')) ?></div>
        <div class="hdt-kpi-value"><?= $esc($formatDate($host['last_scanned_at'] ?? null, $t('Non scansionato'))) ?></div>
      </div>
      <div class="hdt-kpi">
        <div class="hdt-kpi-label"><?= $esc($t('Ultima attività')) ?></div>
        <div class="hdt-kpi-value"><?= $esc($formatDate($host['last_seen_at'] ?? null)) ?></div>
      </div>
      <div class="hdt-kpi">
        <div class="hdt-kpi-label"><?= $esc($t('Porte aperte')) ?></div>
        <div class="hdt-kpi-value">
          <?= (int)$openPortsCount ?>
          <?php if ($openFilteredPortsCount > 0): ?>
            <span class="muted">+ <?= (int)$openFilteredPortsCount ?> open|filtered</span>
          <?php endif; ?>
        </div>
      </div>
      <div class="hdt-kpi">
        <div class="hdt-kpi-label"><?= $esc($t('Rischio / Vuln')) ?></div>
        <div class="hdt-kpi-value">
          <span class="badge risk-<?= $esc($risk) ?>"><?= $esc($riskLabel) ?></span>
          <span class="muted">· <?= (int)$openVulnsCount ?> <?= $esc($t('aperte')) ?></span>
        </div>
      </div>
      <div class="hdt-kpi">
        <div class="hdt-kpi-label"><?= $esc($t('Agente / Sito')) ?></div>
        <div class="hdt-kpi-value">
          <?= $esc($agentName !== '' ? $agentName : $t('Nessun agente')) ?>
          <span class="muted">·</span>
          <?= $esc($siteName !== '' ? $siteName : $t('Nessun sito')) ?>
        </div>
      </div>
    </div>

    <div class="hdt-identity-meta">
      <span title="<?= $esc($t('Fingerprint completo') . ': ' . ($fingerprintValue !== '' ? $fingerprintValue : '—')) ?>">
        MAC: <code><?= $esc($macValue !== '' ? $macValue : '—') ?></code>
        <?php if ($identityMacRandomized): ?>
          <span class="badge hdt-mac-random"><?= $esc($t('MAC randomizzato')) ?></span>
        <?php endif; ?>
      </span>
      <?php if ($fingerprintValue !== '' && !$fingerprintDuplicated): ?>
        <span><?= $esc($t('Fingerprint')) ?>: <code title="<?= $esc($fingerprintValue) ?>"><?= $esc(mb_strimwidth($fingerprintValue, 0, 48, '…', 'UTF-8')) ?></code></span>
      <?php endif; ?>
      <?php if (!empty($host['os_guess'])): ?>
        <span><?= $esc($t('Sistema operativo')) ?>: <?= $esc((string)$host['os_guess']) ?></span>
      <?php endif; ?>
    </div>
  </section>

  <div class="hdt-tabs" role="tablist" aria-label="<?= $esc($t('Sezioni del nodo')) ?>">
    <?php
      $tabs = [
          'overview' => $t('Overview'),
          'vulns' => $t('Security & Vulns'),
          'activity' => $t('Activity & Changes'),
          'diagnostics' => $t('Diagnostics'),
      ];
      foreach ($tabs as $tabKey => $tabLabel):
        $isActive = ($activeTab === $tabKey);
    ?>
      <a id="tab-<?= $esc($tabKey) ?>"
         class="hdt-tab<?= $isActive ? ' is-active' : '' ?>"
         role="tab"
         aria-selected="<?= $isActive ? 'true' : 'false' ?>"
         aria-controls="<?= $esc($tabKey) ?>"
         tabindex="<?= $isActive ? '0' : '-1' ?>"
         data-hdt-tab="<?= $esc($tabKey) ?>"
         href="<?= $esc($tabUrl($tabKey)) ?>">
        <?= $esc($tabLabel) ?>
      </a>
    <?php endforeach; ?>
  </div>

  <section id="overview" class="hdt-panel" role="tabpanel" aria-labelledby="tab-overview"
           data-hdt-panel="overview" <?= $activeTab === 'overview' ? '' : 'hidden' ?>>
    <?php
      $uptimeBuckets = is_array($uptime['buckets'] ?? null) ? $uptime['buckets'] : [];
      $uptimePct = $uptime['uptime_percent'] ?? null;
      $coveragePct = $uptime['coverage_percent'] ?? null;
      $coveredBuckets = (int)($uptime['covered_buckets'] ?? 0);
      $totalBuckets = (int)($uptime['total_buckets'] ?? 96);
      $checksTotal = (int)($uptime['checks_total'] ?? 0);
      $flapCount = (int)($uptime['flap_count'] ?? 0);
      $lastUptimeStatus = strtolower((string)($uptime['last_status'] ?? ''));
      $lastChangeAt = $uptime['last_change_at'] ?? null;
      $latencyAvg = $uptime['latency_avg_ms'] ?? null;
      $latencyP95 = $uptime['latency_p95_ms'] ?? null;
      $maintBuckets = (int)($uptime['maintenance_buckets'] ?? 0);
      $uptimeMaintNames = is_array($uptime['maintenance_windows'] ?? null) ? $uptime['maintenance_windows'] : [];
      $uptimeRangeStart = (string)($uptime['range_start'] ?? '');
      $uptimeRangeEnd = (string)($uptime['range_end'] ?? '');
      $uptimeSource = strtolower((string)($uptime['source'] ?? 'none'));
      $uptimeSourceLabel = $uptimeSource === 'scan'
          ? $t('Scansioni periodiche')
          : ($uptimeSource === 'monitor' ? $t('Monitoraggio attivo') : '');
      $uptimeScanReasonLabels = [
          'scan_no_open_ports' => $t('Nessun servizio aperto rilevato dalla scansione'),
          'scan_unreachable' => $t('Host non raggiungibile nella scansione'),
      ];
      $uptimeStatusLabels = [
          'up' => $t('UP'),
          'degraded' => $t('DEGRADED'),
          'down' => $t('DOWN'),
          'no_data' => $t('NO_DATA'),
      ];
      $uptimeStatusClasses = [
          'up' => 'avail-up',
          'degraded' => 'avail-degraded',
          'down' => 'avail-down',
          'no_data' => 'avail-nodata',
      ];
    ?>
    <div class="card hdt-uptime-card" id="uptimeWidget">
      <div class="hdt-uptime-header">
        <div class="hdt-uptime-headline">
          <h3><?= $esc($t('Uptime')) ?> <span class="muted"><?= $esc($uptimeWindow) ?></span></h3>
          <div class="hdt-uptime-summary">
            <span class="hdt-uptime-percent tabular-nums"><?= $uptimePct !== null ? $esc(number_format((float)$uptimePct, 1)) . '%' : '—' ?></span>
            <span class="muted">
              <?= $esc($t('Copertura')) ?>:
              <span class="tabular-nums"><?= $coveredBuckets ?>/<?= $totalBuckets ?></span> <?= $esc($t('check')) ?>
              <?php if ($coveragePct !== null): ?>
                <span class="tabular-nums">(<?= $esc(number_format((float)$coveragePct, 1)) ?>%)</span>
              <?php endif; ?>
            </span>
            <?php if ($lastUptimeStatus !== ''): ?>
              <span class="badge <?= $lastUptimeStatus === 'up' ? 'badge-up' : ($lastUptimeStatus === 'down' ? 'badge-down' : '') ?>">
                <?= $esc($uptimeStatusLabels[$lastUptimeStatus] ?? strtoupper($lastUptimeStatus)) ?>
              </span>
            <?php endif; ?>
            <?php if ($uptimeSourceLabel !== ''): ?>
              <span class="badge <?= $uptimeSource === 'monitor' ? 'badge-up' : '' ?>"><?= $esc($uptimeSourceLabel) ?></span>
            <?php endif; ?>
            <?php if ($maintBuckets > 0): ?>
              <span class="badge hdt-badge-maint" title="<?= $esc(implode(', ', array_map('strval', $uptimeMaintNames))) ?>">
                <?= $esc($t('MAINT')) ?> <?= (int)$maintBuckets ?>
              </span>
            <?php endif; ?>
          </div>
          <div class="hdt-uptime-meta muted">
            <?= $esc($t('Ultimo cambio stato')) ?>:
            <span class="tabular-nums"><?= $esc($formatDate($lastChangeAt, '—')) ?></span>
            <?php if ($uptimeMaintNames): ?>
              · <?= $esc($t('Finestre di manutenzione')) ?>: <?= $esc(implode(', ', array_map('strval', $uptimeMaintNames))) ?>
            <?php endif; ?>
            <?php if ($uptimeSource === 'scan'): ?>
              · <?= $esc($t('Fallback da scansioni periodiche: stato UP/DOWN derivato dalla presenza di porte aperte.')) ?>
            <?php endif; ?>
          </div>
        </div>
        <div class="toolbar-row hdt-uptime-actions">
          <div class="hdt-window-switch" role="group" aria-label="<?= $esc($t('Finestra uptime')) ?>">
            <a class="btn btn-sm <?= $uptimeWindow === '24h' ? 'btn-primary' : '' ?>"
               href="?page=host_detail&amp;id=<?= $hostId ?>&amp;tab=overview&amp;uptime_window=24h#overview"
               aria-pressed="<?= $uptimeWindow === '24h' ? 'true' : 'false' ?>">24h</a>
            <a class="btn btn-sm <?= $uptimeWindow === '48h' ? 'btn-primary' : '' ?>"
               href="?page=host_detail&amp;id=<?= $hostId ?>&amp;tab=overview&amp;uptime_window=48h#overview"
               aria-pressed="<?= $uptimeWindow === '48h' ? 'true' : 'false' ?>">48h</a>
          </div>
          <a class="btn btn-sm" href="?page=host_detail&amp;id=<?= $hostId ?>&amp;tab=activity&amp;uptime_window=<?= $esc($uptimeWindow) ?>#activity">
            <?= $esc($t('Vai ad Activity')) ?>
          </a>
        </div>
      </div>

      <?php if (!$uptimeBuckets): ?>
        <div class="hdt-empty-state">
          <p class="muted"><?= $esc($t('Nessun dato di monitoraggio disponibile per il nodo.')) ?></p>
        </div>
      <?php else: ?>
        <?php if ($checksTotal === 0): ?>
          <p class="muted hdt-uptime-empty"><?= $esc($t('Nessun check di monitoraggio nel periodo selezionato.')) ?></p>
        <?php endif; ?>
        <div class="availability-history hdt-uptime-strip" role="list" aria-label="<?= $esc($t('Storico disponibilità')) ?>">
          <?php foreach ($uptimeBuckets as $bucket): ?>
            <?php
              $bucketStatus = strtolower((string)($bucket['status'] ?? 'no_data'));
              if (!isset($uptimeStatusClasses[$bucketStatus])) {
                  $bucketStatus = 'no_data';
              }
              $bucketStart = (string)($bucket['start'] ?? '');
              $bucketEnd = (string)($bucket['end'] ?? '');
              $bucketStatusClass = $uptimeStatusClasses[$bucketStatus];
              $bucketCheckCount = (int)($bucket['check_count'] ?? 0);
              $bucketOkCount = (int)($bucket['ok_count'] ?? 0);
              $bucketFailCount = (int)($bucket['fail_count'] ?? 0);
              $bucketHasMaint = !empty($bucket['maintenance']);
              $bucketMaintNames = is_array($bucket['maintenance_windows'] ?? null) ? $bucket['maintenance_windows'] : [];
              $bucketSnmp = is_array($bucket['snmp_statuses'] ?? null) ? $bucket['snmp_statuses'] : [];
              $tipParts = [
                  $formatBucketRange($bucketStart, $bucketEnd),
                  $uptimeStatusLabels[$bucketStatus] ?? strtoupper($bucketStatus),
                  $bucketCheckCount . ' ' . $t('check'),
              ];
              if ($bucketCheckCount > 0) {
                  $tipParts[] = $bucketOkCount . ' OK / ' . $bucketFailCount . ' KO';
              }
              if (!empty($bucket['reason'])) {
                  $reasonCode = (string)$bucket['reason'];
                  $reasonLabel = $uptimeScanReasonLabels[$reasonCode] ?? $reasonCode;
                  $tipParts[] = $t('Motivo') . ': ' . $reasonLabel;
              }
              if ($bucketSnmp) {
                  $tipParts[] = 'SNMP: ' . implode(', ', array_map('strval', $bucketSnmp));
              }
              if ($bucketHasMaint) {
                  $tipParts[] = $t('Manutenzione') . ': ' . implode(', ', array_map('strval', $bucketMaintNames));
              }
              $tipText = implode(' · ', array_values(array_filter($tipParts, static fn($v) => $v !== '')));
              $bucketIsAnomaly = $bucketStatus !== 'up' || $bucketHasMaint;
              $cellClasses = 'avail-cell hdt-avail-cell ' . $bucketStatusClass . ($bucketHasMaint ? ' avail-maint' : '');
              $cellTitle = $tipText;
              $cellAria = $tipText;
            ?>
            <?php if ($bucketIsAnomaly): ?>
              <a class="<?= $esc($cellClasses) ?>"
                 href="?page=host_detail&amp;id=<?= $hostId ?>&amp;tab=activity&amp;uptime_window=<?= $esc($uptimeWindow) ?>&amp;act_from=<?= rawurlencode($bucketStart) ?>&amp;act_to=<?= rawurlencode($bucketEnd) ?>#activity"
                 role="listitem"
                 title="<?= $esc($cellTitle) ?>"
                 aria-label="<?= $esc($cellAria) ?>"
                 data-avail-status="<?= $esc($bucketStatus) ?>"
                 data-avail-start="<?= $esc($bucketStart) ?>"
                 data-avail-end="<?= $esc($bucketEnd) ?>"></a>
            <?php else: ?>
              <span class="<?= $esc($cellClasses) ?>"
                    role="listitem"
                    tabindex="0"
                    title="<?= $esc($cellTitle) ?>"
                    aria-label="<?= $esc($cellAria) ?>"
                    data-avail-status="<?= $esc($bucketStatus) ?>"></span>
            <?php endif; ?>
          <?php endforeach; ?>
        </div>
        <div class="availability-range muted hdt-uptime-range">
          <span><?= $esc($formatDate($uptimeRangeStart)) ?></span>
          <span><?= $esc($formatDate($uptimeRangeEnd)) ?></span>
        </div>
        <div class="hdt-uptime-kpis">
          <div class="hdt-kpi">
            <div class="hdt-kpi-label"><?= $esc($t('Flap / transizioni')) ?></div>
            <div class="hdt-kpi-value tabular-nums"><?= (int)$flapCount ?></div>
          </div>
          <div class="hdt-kpi">
            <div class="hdt-kpi-label"><?= $esc($t('Latenza media')) ?></div>
            <div class="hdt-kpi-value tabular-nums"><?= $latencyAvg !== null ? $esc(number_format((float)$latencyAvg, 1)) . ' ms' : '—' ?></div>
          </div>
          <div class="hdt-kpi">
            <div class="hdt-kpi-label"><?= $esc($t('Latenza p95')) ?></div>
            <div class="hdt-kpi-value tabular-nums"><?= $latencyP95 !== null ? (int)$latencyP95 . ' ms' : '—' ?></div>
          </div>
          <div class="hdt-kpi">
            <div class="hdt-kpi-label"><?= $esc($t('Check totali')) ?></div>
            <div class="hdt-kpi-value tabular-nums"><?= (int)$checksTotal ?></div>
          </div>
        </div>
        <p class="muted hdt-uptime-hint">
          <?= $esc($t('Le celle senza dati sono escluse dal calcolo uptime. La manutenzione è un indicatore non bloccante e non maschera lo stato DOWN reale.')) ?>
        </p>
      <?php endif; ?>
    </div>

    <div class="card hdt-identity-card" id="identity">
      <div class="section-header-between">
        <div>
          <h3 style="margin:0;"><?= $esc($t('Identità di rete / DHCP')) ?></h3>
          <p class="muted" style="margin:4px 0 0;">
            <?= $esc($t('Segnali forti, medi e deboli di fingerprint, storico IP e candidati di unione da revisionare.')) ?>
          </p>
        </div>
        <div class="hdt-identity-badges">
          <?php if ($dhcpMoved): ?>
            <span class="badge badge-dhcp-moved tabular-nums" title="<?= $esc($dhcpMovedTitle) ?>">DHCP moved</span>
          <?php endif; ?>
          <?php if ($identityMacRandomized): ?>
            <span class="badge hdt-mac-random"><?= $esc($t('MAC randomizzato')) ?></span>
          <?php endif; ?>
          <?php if (isset($identityFp['fp_hash']) && $identityFp['fp_hash']): ?>
            <span class="badge"><?= $esc($t('Fingerprint / Identità')) ?></span>
          <?php endif; ?>
        </div>
      </div>

      <div class="identity-fp-grid">
        <div class="identity-fp-item">
          <span class="muted">MAC</span>
          <code title="<?= $esc($identityMac !== '' ? $identityMac : '—') ?>"><?= $esc($identityMac !== '' ? $identityMac : '—') ?></code>
          <span class="muted">
            <?= $esc($identityMacRandomized ? $t('MAC randomizzato') : $t('MAC forte')) ?>
          </span>
        </div>
        <div class="identity-fp-item">
          <span class="muted"><?= $esc($t('FQDN normalizzato')) ?></span>
          <code title="<?= $esc((string)($identityFp['fqdn_norm'] ?? '')) ?>"><?= $esc((string)($identityFp['fqdn_norm'] ?? '—')) ?></code>
        </div>
        <div class="identity-fp-item">
          <span class="muted">TLS SHA-256</span>
          <?php $identityTls = (string)($identityFp['tls_sha256'] ?? ''); ?>
          <code title="<?= $esc($identityTls !== '' ? $identityTls : '—') ?>"><?= $esc($identityTls !== '' ? mb_strimwidth($identityTls, 0, 24, '…', 'UTF-8') : '—') ?></code>
        </div>
        <div class="identity-fp-item">
          <span class="muted">SSH SHA-256</span>
          <?php $identitySsh = (string)($identityFp['ssh_sha256'] ?? ''); ?>
          <code title="<?= $esc($identitySsh !== '' ? $identitySsh : '—') ?>"><?= $esc($identitySsh !== '' ? mb_strimwidth($identitySsh, 0, 24, '…', 'UTF-8') : '—') ?></code>
        </div>
        <div class="identity-fp-item">
          <span class="muted">SNMP ID</span>
          <?php $identitySnmp = (string)($identityFp['snmp_id'] ?? ''); ?>
          <code title="<?= $esc($identitySnmp !== '' ? $identitySnmp : '—') ?>"><?= $esc($identitySnmp !== '' ? mb_strimwidth($identitySnmp, 0, 36, '…', 'UTF-8') : '—') ?></code>
        </div>
        <div class="identity-fp-item">
          <span class="muted"><?= $esc($t('Port signature hash')) ?></span>
          <?php $identityPorts = (string)($identityFp['port_sig_hash'] ?? ''); ?>
          <code title="<?= $esc($identityPorts !== '' ? $identityPorts : '—') ?>"><?= $esc($identityPorts !== '' ? mb_strimwidth($identityPorts, 0, 24, '…', 'UTF-8') : '—') ?></code>
        </div>
        <div class="identity-fp-item">
          <span class="muted"><?= $esc($t('Hash fingerprint')) ?></span>
          <?php $identityFpHash = (string)($identityFp['fp_hash'] ?? ''); ?>
          <code title="<?= $esc($identityFpHash !== '' ? $identityFpHash : '—') ?>"><?= $esc($identityFpHash !== '' ? mb_strimwidth($identityFpHash, 0, 24, '…', 'UTF-8') : '—') ?></code>
          <span class="muted tabular-nums"><?= $esc($formatDate($identityFp['updated_at'] ?? null, '—')) ?></span>
        </div>
      </div>

      <h4 class="hdt-subheading"><?= $esc($t('Storico indirizzi IP')) ?></h4>
      <?php if (!$hostIpHistory): ?>
        <div class="hdt-empty-state">
          <p class="muted"><?= $esc($t('Nessuno storico IP disponibile.')) ?></p>
        </div>
      <?php else: ?>
        <div class="hdt-table-wrap">
          <table class="hdt-ip-history-table">
            <thead>
              <tr>
                <th>IP</th>
                <th><?= $esc($t('Prima rilevazione')) ?></th>
                <th><?= $esc($t('Ultima attività')) ?></th>
                <th><?= $esc($t('Stato')) ?></th>
              </tr>
            </thead>
            <tbody>
              <?php foreach ($hostIpHistory as $ih): ?>
                <?php $ihCurrent = !empty($ih['is_current']); ?>
                <tr class="<?= $ihCurrent ? 'is-current' : 'is-history' ?>">
                  <td><code class="tabular-nums"><?= $esc((string)($ih['ip'] ?? '—')) ?></code></td>
                  <td class="tabular-nums"><?= $esc($formatDate($ih['first_seen'] ?? null, '—')) ?></td>
                  <td class="tabular-nums"><?= $esc($formatDate($ih['last_seen'] ?? null, '—')) ?></td>
                  <td>
                    <span class="badge <?= $ihCurrent ? 'badge-up' : 'badge-dhcp-moved' ?>">
                      <?= $esc($ihCurrent ? $t('Corrente') : $t('Storico')) ?>
                    </span>
                  </td>
                </tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        </div>
      <?php endif; ?>

      <h4 class="hdt-subheading"><?= $esc($t('Candidati identità in revisione')) ?> (<?= count($hostIdentityCandidates) ?>)</h4>
      <?php if (!$hostIdentityCandidates): ?>
        <div class="hdt-empty-state">
          <p class="muted"><?= $esc($t('Nessun candidato identità in revisione per questo nodo.')) ?></p>
        </div>
      <?php else: ?>
        <div class="identity-candidate-list">
          <?php foreach ($hostIdentityCandidates as $cand): ?>
            <?php
              $candId = (int)($cand['id'] ?? 0);
              $candStatus = (string)($cand['status'] ?? 'pending');
              $candScore = (int)($cand['score'] ?? 0);
              $candSource = is_array($cand['source'] ?? null) ? $cand['source'] : null;
              $candTarget = is_array($cand['target'] ?? null) ? $cand['target'] : null;
              $candSourceLabel = $candSource
                  ? trim((string)($candSource['ip_address'] ?? '—') . ((string)($candSource['hostname'] ?? '') !== '' ? ' (' . (string)$candSource['hostname'] . ')' : ''))
                  : ('#' . (int)($cand['source_host_id'] ?? 0));
              $candTargetLabel = $candTarget
                  ? trim((string)($candTarget['ip_address'] ?? '—') . ((string)($candTarget['hostname'] ?? '') !== '' ? ' (' . (string)$candTarget['hostname'] . ')' : ''))
                  : ('#' . (int)($cand['target_host_id'] ?? 0));
              $candSummary = (string)($cand['reason_summary'] ?? '');
            ?>
            <div class="identity-candidate-card" data-candidate-id="<?= $candId ?>">
              <div class="identity-candidate-head">
                <div>
                  <strong><?= $esc($t('Nodo sorgente')) ?>:</strong> <?= $esc($candSourceLabel) ?>
                  <span class="muted">→</span>
                  <strong><?= $esc($t('Nodo destinazione')) ?>:</strong> <?= $esc($candTargetLabel) ?>
                </div>
                <div class="identity-candidate-meta">
                  <span class="badge <?= $candStatus === 'rejected' ? 'badge-down' : ($candStatus === 'merged' ? 'badge-up' : 'badge-health-warning') ?>">
                    <?= $esc($candStatus) ?>
                  </span>
                  <span class="badge tabular-nums"><?= $esc($t('Punteggio')) ?> <?= $candScore ?></span>
                  <span class="muted tabular-nums"><?= $esc($formatDate($cand['created_at'] ?? null, '—')) ?></span>
                </div>
              </div>
              <?php if ($candSummary !== ''): ?>
                <div class="identity-candidate-reasons muted"><?= $esc($candSummary) ?></div>
              <?php endif; ?>
              <?php if ($candStatus === 'pending'): ?>
                <?php if ($isAdmin): ?>
                  <div class="identity-candidate-actions">
                    <form method="post" class="inline-form"
                          data-confirm="<?= $esc($t('Unire il nodo {source} nel nodo {target}? L\'operazione sposta i dati e mantiene stabile l\'host_id di destinazione.', ['source' => $candSourceLabel, 'target' => $candTargetLabel])) ?>">
                      <input type="hidden" name="action" value="merge_identity_candidate">
                      <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
                      <input type="hidden" name="tab" value="<?= $esc($activeTab) ?>">
                      <input type="hidden" name="candidate_id" value="<?= $candId ?>">
                      <button type="submit" class="btn btn-sm btn-primary"><?= $esc($t('Unisci')) ?></button>
                    </form>
                    <form method="post" class="inline-form"
                          data-confirm="<?= $esc($t('Rifiutare il candidato identità #{id}?', ['id' => $candId])) ?>">
                      <input type="hidden" name="action" value="reject_identity_candidate">
                      <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
                      <input type="hidden" name="tab" value="<?= $esc($activeTab) ?>">
                      <input type="hidden" name="candidate_id" value="<?= $candId ?>">
                      <button type="submit" class="btn btn-sm"><?= $esc($t('Rifiuta')) ?></button>
                    </form>
                  </div>
                <?php else: ?>
                  <p class="muted"><?= $esc($t('Azione disponibile solo per gli amministratori.')) ?></p>
                <?php endif; ?>
              <?php endif; ?>
            </div>
          <?php endforeach; ?>
        </div>
      <?php endif; ?>

      <?php if ($hostIdentitySwaps): ?>
        <h4 class="hdt-subheading"><?= $esc($t('Swap MAC / certificati')) ?></h4>
        <div class="hdt-swap-list">
          <?php foreach ($hostIdentitySwaps as $swap): ?>
            <?php
              $swapKind = (string)($swap['kind'] ?? '');
              $swapOld = (string)($swap['old_value'] ?? '');
              $swapNew = (string)($swap['new_value'] ?? '');
            ?>
            <div class="hdt-swap-item">
              <span class="badge hdt-swap-kind badge-health-warning">
                <?= $esc($swapKind === 'mac' ? $t('MAC swap') : ($swapKind === 'cert' ? $t('Cert swap') : $swapKind)) ?>
              </span>
              <span>
                <code title="<?= $esc($swapOld) ?>"><?= $esc($swapOld !== '' ? mb_strimwidth($swapOld, 0, 20, '…', 'UTF-8') : '—') ?></code>
                <span class="muted">→</span>
                <code title="<?= $esc($swapNew) ?>"><?= $esc($swapNew !== '' ? mb_strimwidth($swapNew, 0, 20, '…', 'UTF-8') : '—') ?></code>
              </span>
              <span class="muted tabular-nums"><?= $esc((string)($swap['ip_address'] ?? '')) ?> · <?= $esc($formatDate($swap['created_at'] ?? null, '—')) ?></span>
            </div>
          <?php endforeach; ?>
        </div>
      <?php else: ?>
        <h4 class="hdt-subheading"><?= $esc($t('Swap MAC / certificati')) ?></h4>
        <p class="muted"><?= $esc($t('Nessuno swap MAC o certificato rilevato.')) ?></p>
      <?php endif; ?>
    </div>

    <div class="card">
      <h3><?= $esc($t('Ownership & Context')) ?></h3>
      <h4 class="hdt-subheading"><?= $esc($t('Utenti e Referenti Assegnati')) ?></h4>
      <?php $hostAssignments = is_array($host['assignments'] ?? null) ? $host['assignments'] : []; ?>
      <?php $responsibilityLabels = [
          'technical' => $t('Referente Tecnico'),
          'administrative' => $t('Referente Amministrativo'),
          'assignee' => $t('Assegnatario'),
      ]; ?>
      <?php $assignmentKindLabels = [
          'user' => $t('Utente Sistema'),
          'contact' => $t('Referente'),
          'group' => $t('Gruppo'),
      ]; ?>
      <?php if (!$hostAssignments): ?>
        <div class="hdt-empty-state">
          <p class="muted"><?= $esc($t('Nessun utente o referente assegnato a questo nodo.')) ?></p>
          <?php if ($canWriteHosts): ?>
            <div class="toolbar-row">
              <button type="button" class="btn btn-sm btn-primary" data-open-modal="modal-assign-contact">
                <?= $esc($t('Assegna Referente / Assegnatario')) ?>
              </button>
            </div>
          <?php endif; ?>
        </div>
      <?php else: ?>
        <div class="host-assignments-wrap">
          <table class="host-assignments-table">
            <thead>
              <tr>
                <th><?= $esc($t('Responsabilità')) ?></th>
                <th><?= $esc($t('Tipo')) ?></th>
                <th><?= $esc($t('Assegnatario')) ?></th>
                <th>Email</th>
                <th><?= $esc($t('Note')) ?></th>
              </tr>
            </thead>
            <tbody>
              <?php foreach ($hostAssignments as $ha): ?>
                <?php
                  $haKind = (string)($ha['assignment_kind'] ?? '');
                  $haResp = (string)($ha['responsibility'] ?? 'assignee');
                  $haName = '';
                  $haEmail = '';
                  if ($haKind === 'user') {
                      $haName = (string)($ha['user_name'] ?? '');
                      $haEmail = (string)($ha['user_email'] ?? '');
                  } elseif ($haKind === 'contact') {
                      $haName = (string)($ha['contact_name'] ?? '');
                      $haEmail = (string)($ha['contact_email'] ?? '');
                  } elseif ($haKind === 'group') {
                      $haName = (string)($ha['group_name'] ?? '');
                  }
                  if ($haName === '') {
                      $fallbackId = (int)($ha[$haKind . '_id'] ?? 0);
                      $haName = $fallbackId > 0 ? ('#' . $fallbackId) : '—';
                  }
                ?>
                <tr>
                  <td><span class="badge"><?= $esc($responsibilityLabels[$haResp] ?? $haResp) ?></span></td>
                  <td><?= $esc($assignmentKindLabels[$haKind] ?? $haKind) ?></td>
                  <td><strong><?= $esc($haName) ?></strong></td>
                  <td><?= $haEmail !== '' ? $esc($haEmail) : '<span class="muted">—</span>' ?></td>
                  <td class="muted"><?= $esc((string)($ha['notes'] ?? '—')) ?></td>
                </tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        </div>
      <?php endif; ?>

      <div class="hdt-context-grid">
        <div>
          <h4 class="hdt-subheading"><?= $esc($t('Contesto')) ?></h4>
          <dl class="hdt-kv-list">
            <dt><?= $esc($t('Rilevanza del Nodo')) ?></dt>
            <dd><span class="badge crit-<?= $esc($crit) ?>"><?= $esc($critLabel) ?></span></dd>
            <dt><?= $esc($t('Sistema operativo')) ?></dt>
            <dd><?= $esc(!empty($host['os_guess']) ? (string)$host['os_guess'] : '—') ?></dd>
            <dt><?= $esc($t('Ruolo dispositivo')) ?></dt>
            <dd><?= $esc(!empty($host['device_role']) ? (string)$host['device_role'] : '—') ?></dd>
            <dt><?= $esc($t('Rete')) ?></dt>
            <dd><?= $esc($networkName !== '' ? $networkName : '—') ?></dd>
            <dt><?= $esc($t('Sito')) ?></dt>
            <dd><?= $esc($siteName !== '' ? $siteName : '—') ?></dd>
            <dt><?= $esc($t('Agente')) ?></dt>
            <dd><?= $esc($agentName !== '' ? $agentName : '—') ?></dd>
          </dl>
        </div>
        <div>
          <div class="section-header-between hdt-notes-heading">
            <h4 class="hdt-subheading"><?= $esc($t('Note del Nodo')) ?></h4>
            <?php if ($canWriteHosts): ?>
              <button type="button" class="btn btn-sm" data-open-modal="modal-add-note"><?= $esc($t('Aggiungi Nota')) ?></button>
            <?php endif; ?>
          </div>
          <?php $hostNotes = is_array($host['notes'] ?? null) ? $host['notes'] : []; ?>
          <?php if (!$hostNotes): ?>
            <div class="hdt-empty-state">
              <p class="muted"><?= $esc($t('Nessuna nota registrata per questo nodo.')) ?></p>
              <?php if ($canWriteHosts): ?>
                <button type="button" class="btn btn-sm btn-primary" data-open-modal="modal-add-note"><?= $esc($t('Aggiungi Nota')) ?></button>
              <?php endif; ?>
            </div>
          <?php else: ?>
            <div class="hdt-notes-list">
              <?php foreach ($hostNotes as $hn): ?>
                <div class="hdt-note-item">
                  <div class="muted hdt-note-meta">
                    <?= $esc($formatDate($hn['created_at'] ?? null)) ?> ·
                    <?= $esc((string)($hn['author_name'] ?? '-')) ?>
                  </div>
                  <div><?= nl2br($esc((string)($hn['note'] ?? ''))) ?></div>
                </div>
              <?php endforeach; ?>
            </div>
          <?php endif; ?>
        </div>
      </div>
    </div>

    <div class="card">
      <h3><?= $esc($t('Exposure & Tech')) ?></h3>
      <div class="hdt-tag-section">
        <h4 class="hdt-subheading"><?= $esc($t('Tag rilevanti')) ?></h4>
        <div class="hdt-tag-cloud">
          <span id="hostTagsDisplay" data-empty-label="<?= $esc($t('Nessun tag rilevante.')) ?>">
            <?php if (!$relevantTags): ?>
              <span class="muted"><?= $esc($t('Nessun tag rilevante.')) ?></span>
            <?php else: ?>
              <?php foreach ($relevantTags as $rt): ?>
                <?php $rtName = (string)($rt['name'] ?? ''); ?>
                <button type="button" class="badge tag-link" data-tag-hosts="<?= $esc($rtName) ?>" title="<?= $esc($rtName) ?>"><?= $esc($rtName) ?></button>
              <?php endforeach; ?>
            <?php endif; ?>
          </span>
          <details class="hdt-tech-details" id="hostTechDetails" <?= $techTags ? '' : 'hidden' ?>>
            <summary>
              <span class="badge hdt-tech-chip" id="hostTechSummary"><?= $esc($t('+{n} headers', ['n' => count($techTags)])) ?></span>
            </summary>
            <div class="hdt-tag-cloud" id="hostTechTagsDisplay">
              <?php foreach ($techTags as $tt): ?>
                <?php $ttName = (string)($tt['name'] ?? ''); ?>
                <button type="button" class="badge tag-link hdt-tech-tag" data-tag-hosts="<?= $esc($ttName) ?>" title="<?= $esc($ttName) ?>">
                  <?= $esc(preg_replace('/^tech:/i', '', $ttName) ?? $ttName) ?>
                </button>
              <?php endforeach; ?>
            </div>
          </details>
        </div>
      </div>

      <h4 class="hdt-subheading"><?= $esc($t('Tecnologie rilevate')) ?></h4>
      <?php if (!$technologies): ?>
        <div class="hdt-empty-state">
          <p class="muted"><?= $esc($t('Nessuna tecnologia rilevata per questo nodo.')) ?></p>
        </div>
      <?php else: ?>
        <div class="hdt-table-wrap">
          <table class="hdt-tech-table">
            <thead>
              <tr>
                <th><?= $esc($t('Tecnologia')) ?></th>
                <th><?= $esc($t('Vendor')) ?></th>
                <th><?= $esc($t('Versione')) ?></th>
                <th><?= $esc($t('Sorgente')) ?></th>
                <th><?= $esc($t('Confidenza')) ?></th>
              </tr>
            </thead>
            <tbody>
              <?php foreach ($technologies as $techItem): ?>
                <?php
                  $techKeyValue = trim((string)($techItem['tech_key'] ?? ''));
                  $techVersionValue = trim((string)($techItem['version_norm'] ?? ''));
                  if ($techVersionValue === '') {
                      $techVersionValue = trim((string)($techItem['detected_version'] ?? ''));
                  }
                  $techDistroValue = trim((string)($techItem['distro_tag'] ?? ''));
                  $techConfidenceValue = strtolower(trim((string)($techItem['confidence'] ?? 'medium')));
                ?>
                <tr>
                  <td>
                    <strong><?= $esc((string)($techItem['name'] ?? '—')) ?></strong>
                    <?php if ($techKeyValue !== ''): ?>
                      <div class="hdt-tech-key"><code><?= $esc($techKeyValue) ?></code></div>
                    <?php endif; ?>
                  </td>
                  <td><?= $esc((string)($techItem['vendor'] ?? '—')) ?></td>
                  <td>
                    <span class="tabular-nums"><?= $esc($techVersionValue !== '' ? $techVersionValue : '—') ?></span>
                    <?php if ($techDistroValue !== ''): ?>
                      <span class="badge hdt-tech-distro"><?= $esc($techDistroValue) ?></span>
                    <?php endif; ?>
                  </td>
                  <td class="muted"><?= $esc((string)($techItem['source'] ?? '—')) ?></td>
                  <td>
                    <span class="badge <?= $techConfidenceValue === 'low' ? 'port-unverified-badge' : '' ?>">
                      <?= $esc($techConfidenceValue !== '' ? $techConfidenceValue : '—') ?>
                    </span>
                  </td>
                </tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        </div>
      <?php endif; ?>
    </div>

    <div class="card">
      <h3><?= $esc($t('Porte & Daemon Rilevati')) ?></h3>
      <?php
        $portDiagnosticText = static function (array $port) use ($t): string {
            $codes = is_array($port['fingerprint_diagnostic']['codes'] ?? null)
                ? $port['fingerprint_diagnostic']['codes']
                : [];
            $labels = [];
            foreach ($codes as $code) {
                $label = match ((string)$code) {
                    'port_service_mismatch' => $t('Il servizio/daemon non corrisponde alla porta tipica'),
                    'dns_proxy_possible' => $t('Possibile NAT/redirect o DNS proxy'),
                    'host_fingerprint_conflict' => $t('Fingerprint in conflitto con il contesto dell\'host'),
                    default => (string)$code,
                };
                if ($label !== '' && !in_array($label, $labels, true)) {
                    $labels[] = $label;
                }
            }
            return implode(' · ', $labels);
        };
      ?>
      <div class="ports-table-wrap">
        <table class="ports-table">
          <thead>
            <tr>
              <th><?= $esc($t('Porta')) ?></th>
              <th><?= $esc($t('Stato')) ?></th>
              <th><?= $esc($t('Servizio')) ?></th>
              <th><?= $esc($t('Daemon & Versione')) ?></th>
              <th><?= $esc($t('Banner')) ?></th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($ports as $p): ?>
              <?php
                $portState = (string)($p['state'] ?? 'open');
                $portStateLabel = $portState === 'open_filtered' ? 'open|filtered' : $portState;
                $portStateClass = $portState === 'open' ? 'badge-up' : ($portState === 'closed' ? 'badge-down' : '');
                $portService = (string)($p['service_name'] ?? '');
                $portDaemon = trim((string)($p['daemon_name'] ?? '') . ' ' . (string)($p['daemon_version'] ?? ''));
                $bannerRaw = preg_replace('/[\x00-\x1F\x7F]/', ' ', (string)($p['banner_raw'] ?? '')) ?? '';
                $bannerRaw = preg_replace('/\s+/', ' ', $bannerRaw) ?? $bannerRaw;
                $bannerKind = (string)($p['banner_kind'] ?? ($bannerRaw !== '' ? 'text' : 'none'));
                $bannerPreview = (string)($p['banner_preview'] ?? mb_substr(trim($bannerRaw), 0, 180));
                $bannerHex = (string)($p['banner_hex_preview'] ?? '');
                $bannerSize = $p['banner_binary_size'] ?? null;
                $bannerTruncated = !empty($p['banner_truncated']);
                $diagText = $portDiagnosticText($p);
                $portCveMatches = is_array($p['cve_matches'] ?? null) ? $p['cve_matches'] : [];
                $portCveCount = isset($p['cve_count']) ? (int)$p['cve_count'] : count($portCveMatches);
                $portKevCount = isset($p['kev_count']) ? (int)$p['kev_count'] : 0;
                $portPrimaryTechKey = trim((string)($p['primary_tech_key'] ?? ''));
                if ($portPrimaryTechKey === '' && $portCveMatches) {
                    $portPrimaryTechKey = trim((string)($portCveMatches[0]['tech_key'] ?? ''));
                }
                $portReviewCount = isset($p['needs_review_count']) ? (int)$p['needs_review_count'] : 0;
                $portUnverifiedCount = isset($p['unverified_count']) ? (int)$p['unverified_count'] : 0;
                $portCveFilterUrl = $portPrimaryTechKey !== ''
                    ? '?page=intel&cve_tech=' . rawurlencode($portPrimaryTechKey) . '#cve-feed'
                    : '?page=intel#cve-feed';
                $portKevFilterUrl = $portPrimaryTechKey !== ''
                    ? '?page=intel&cve_tech=' . rawurlencode($portPrimaryTechKey) . '&kev_only=1#cve-feed'
                    : '?page=intel&kev_only=1#cve-feed';
                $portCveTitleParts = [];
                foreach ($portCveMatches as $matchItem) {
                    $matchCveId = (string)($matchItem['cve_id'] ?? '');
                    if ($matchCveId === '') {
                        continue;
                    }
                    $matchStatus = (string)($matchItem['status'] ?? '');
                    $matchKev = !empty($matchItem['is_kev']) ? ' KEV' : '';
                    $matchLabel = $matchCveId . $matchKev . ($matchStatus !== '' ? ' [' . $matchStatus . ']' : '');
                    if (!in_array($matchLabel, $portCveTitleParts, true)) {
                        $portCveTitleParts[] = $matchLabel;
                    }
                }
                $portCveTitle = implode(', ', array_slice($portCveTitleParts, 0, 8));
              ?>
              <tr>
                <td>
                  <code><?= $esc(strtoupper((string)($p['protocol'] ?? '')) . '/' . (int)($p['port_number'] ?? 0)) ?></code>
                  <?php if ($portCveCount > 0): ?>
                    <div class="port-cve-badges">
                      <?php if ($canReadIntel): ?>
                        <a class="badge port-cve-badge tabular-nums"
                           href="<?= $esc($portCveFilterUrl) ?>"
                           title="<?= $esc($t('CVE rilevati per questa porta') . ($portCveTitle !== '' ? ': ' . $portCveTitle : '')) ?>">
                          CVE <?= $portCveCount ?>
                        </a>
                        <?php if ($portKevCount > 0): ?>
                          <a class="badge badge-kev port-kev-badge tabular-nums"
                             href="<?= $esc($portKevFilterUrl) ?>"
                             title="<?= $esc($t('KEV rilevati per questa porta')) ?>">
                            KEV <?= $portKevCount ?>
                          </a>
                        <?php endif; ?>
                      <?php else: ?>
                        <span class="badge port-cve-badge tabular-nums"
                              title="<?= $esc($t('CVE rilevati per questa porta') . ($portCveTitle !== '' ? ': ' . $portCveTitle : '')) ?>">
                          CVE <?= $portCveCount ?>
                        </span>
                        <?php if ($portKevCount > 0): ?>
                          <span class="badge badge-kev port-kev-badge tabular-nums"
                                title="<?= $esc($t('KEV rilevati per questa porta')) ?>">
                            KEV <?= $portKevCount ?>
                          </span>
                        <?php endif; ?>
                      <?php endif; ?>
                      <?php if ($portReviewCount > 0): ?>
                        <span class="badge port-review-badge tabular-nums"
                              title="<?= $esc($t('Da revisionare: versione pacchetto distro con possibile backport')) ?>">
                          <?= $esc($t('Da revisionare')) ?> <?= $portReviewCount ?>
                        </span>
                      <?php endif; ?>
                      <?php if ($portUnverifiedCount > 0): ?>
                        <span class="badge port-unverified-badge tabular-nums"
                              title="<?= $esc($t('Fingerprint sospetto: corrispondenze CVE non verificate')) ?>">
                          <?= $esc($t('Non verificato')) ?> <?= $portUnverifiedCount ?>
                        </span>
                      <?php endif; ?>
                    </div>
                  <?php endif; ?>
                </td>
                <td>
                  <span class="badge <?= $portStateClass ?>"><?= $esc($portStateLabel) ?></span>
                </td>
                <td>
                  <?= $portService !== '' ? $esc($portService) : '<span class="muted">—</span>' ?>
                  <?php if ($diagText !== ''): ?>
                    <span class="badge fingerprint-warning"
                          title="<?= $esc($diagText) ?>"
                          aria-label="<?= $esc($t('Fingerprint sospetto') . ': ' . $diagText) ?>">
                      <i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i>
                      <?= $esc($t('Fingerprint sospetto')) ?>
                    </span>
                  <?php endif; ?>
                </td>
                <td><?= $portDaemon !== '' ? $esc($portDaemon) : '<span class="muted">—</span>' ?></td>
                <td>
                  <?php if ($bannerKind === 'none' || ($bannerKind !== 'binary' && $bannerRaw === '')): ?>
                    <span class="muted">—</span>
                  <?php elseif ($bannerKind === 'binary'): ?>
                    <details class="banner-details">
                      <summary>
                        <span class="badge banner-badge banner-binary"><?= $esc($t('payload binario')) ?></span>
                        <?php if ($bannerSize !== null): ?><span class="muted">(<?= (int)$bannerSize ?> B)</span><?php endif; ?>
                      </summary>
                      <div class="banner-expand">
                        <div class="muted"><?= $esc($t('estratto hex (troncato)')) ?></div>
                        <pre class="banner-pre"><?= $esc($bannerHex !== '' ? $bannerHex : '—') ?></pre>
                      </div>
                    </details>
                  <?php else: ?>
                    <details class="banner-details">
                      <summary>
                        <span class="badge banner-badge"><?= $esc($t('risposta grezza')) ?></span>
                        <code class="banner-preview"><?= $esc($bannerPreview) ?></code>
                      </summary>
                      <div class="banner-expand">
                        <div class="muted">
                          <?= $esc($t('estratto testuale (troncato)')) ?>
                          <?php if ($bannerTruncated): ?> · <?= $esc($t('troncato')) ?><?php endif; ?>
                        </div>
                        <pre class="banner-pre"><?= $esc($bannerRaw) ?></pre>
                      </div>
                    </details>
                  <?php endif; ?>
                </td>
              </tr>
            <?php endforeach; ?>
            <?php if (!$ports): ?><tr><td colspan="5" class="muted"><?= $esc($t('Nessuna porta rilevata.')) ?></td></tr><?php endif; ?>
          </tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="vulns" class="hdt-panel" role="tabpanel" aria-labelledby="tab-vulns"
           data-hdt-panel="vulns" <?= $activeTab === 'vulns' ? '' : 'hidden' ?>>
    <div class="card">
      <div class="section-header-between">
        <div>
          <h3 style="margin:0;"><?= $esc($t('Security & Vulns')) ?></h3>
          <p class="muted" style="margin:4px 0 0;"><?= $esc($t('Postura di sicurezza, scansioni nuclei e vulnerabilità correlate al nodo.')) ?></p>
        </div>
        <a class="btn btn-sm" href="?page=vulnerabilities&amp;host_id=<?= $hostId ?>">
          <?= $esc($t('Apri vista vulnerabilità')) ?>
        </a>
      </div>

      <div class="hdt-security-status">
        <div class="hdt-security-status-item">
          <span class="hdt-kpi-label"><?= $esc($t('Rischio (nuclei)')) ?></span>
          <span class="badge risk-<?= $esc($risk) ?>"><?= $esc($riskLabel) ?></span>
        </div>
        <div class="hdt-security-status-item">
          <span class="hdt-kpi-label"><?= $esc($t('Scansione vulnerabilità (nuclei)')) ?></span>
          <span class="badge <?= $vulnEnabled ? 'badge-up' : 'badge-down' ?>">
            <?= $esc($vulnEnabled ? $t('Abilitata') : $t('Disabilitata')) ?>
          </span>
        </div>
        <div class="hdt-security-status-item">
          <span class="hdt-kpi-label"><?= $esc($t('Ultima scansione nuclei')) ?></span>
          <span class="tabular-nums"><?= $esc($formatDate($lastNucleiScan['created_at'] ?? null, $t('Nessuna scansione'))) ?></span>
        </div>
      </div>

      <?php if (!$vulnEnabled): ?>
        <div class="hdt-hint hdt-hint-warning">
          <i class="fa-solid fa-circle-info" aria-hidden="true"></i>
          <span><?= $esc($t('Scansione vulnerabilità disabilitata per questo nodo: le scansioni nuclei non vengono eseguite. Abilitala da Modifica → Abilita scansione vulnerabilità (nuclei).')) ?></span>
          <?php if ($canWriteHosts): ?>
            <button type="button" class="btn btn-sm" data-open-modal="modal-edit-host"><?= $esc($t('Modifica')) ?></button>
          <?php endif; ?>
        </div>
      <?php else: ?>
        <div class="hdt-hint">
          <i class="fa-solid fa-circle-check" aria-hidden="true"></i>
          <span><?= $esc($t('Scansione vulnerabilità abilitata: i risultati nuclei vengono aggiornati durante le scansioni del nodo.')) ?></span>
        </div>
      <?php endif; ?>
    </div>

    <?php if ($canReadLlm): ?>
      <?php
        $llmProviders = is_array($llmData['providers'] ?? null) ? $llmData['providers'] : [];
        $llmContext = is_array($llmData['context'] ?? null) ? $llmData['context'] : [];
        $llmLatest = is_array($llmData['latest'] ?? null) ? $llmData['latest'] : null;
        $llmEnabled = !empty($llmData['llm_enabled']);
        $llmAvailableProviders = array_values(array_filter($llmProviders, static fn($p) => !empty($p['available'])));
        $llmDefaultProvider = (string)($llmData['default_provider'] ?? 'openwebui');
        $llmSelectedProvider = (string)($llmLatest['provider'] ?? $llmDefaultProvider);
        $llmSelectedIsAvailable = false;
        foreach ($llmAvailableProviders as $availableProvider) {
            if ((string)($availableProvider['id'] ?? '') === $llmSelectedProvider) {
                $llmSelectedIsAvailable = true;
                break;
            }
        }
        if (!$llmSelectedIsAvailable) {
            $llmSelectedProvider = $llmAvailableProviders
                ? (string)($llmAvailableProviders[0]['id'] ?? $llmDefaultProvider)
                : $llmDefaultProvider;
        }
        $llmLatestResult = is_array($llmLatest['result'] ?? null) ? $llmLatest['result'] : [];
        $llmRiskDelta = is_array($llmLatestResult['risk_delta'] ?? null) ? $llmLatestResult['risk_delta'] : [];
        $llmCorrelations = is_array($llmLatestResult['correlations'] ?? null) ? $llmLatestResult['correlations'] : [];
        $llmQuickWins = is_array($llmLatestResult['quick_wins'] ?? null) ? $llmLatestResult['quick_wins'] : [];
        $llmBlindSpots = is_array($llmLatestResult['blind_spots'] ?? null) ? $llmLatestResult['blind_spots'] : [];
        $llmLatestJson = json_encode($llmLatestResult, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT) ?: '{}';
        $llmScopeLabels = ['local' => $t('Locale'), 'cloud' => $t('Cloud')];
        $llmJustCached = is_array($llmResult) && !empty($llmResult['cached']);
        $llmSelectedExternal = false;
        foreach ($llmProviders as $providerItem) {
            if ((string)($providerItem['id'] ?? '') === $llmSelectedProvider) {
                $llmSelectedExternal = !empty($providerItem['requires_external_confirmation']);
                break;
            }
        }
      ?>
      <div class="card llm-analysis-card" id="llmAnalysis"
           data-label-copied="<?= $esc($t('JSON copiato negli appunti.')) ?>"
           data-label-copy-failed="<?= $esc($t('Copia non riuscita.')) ?>"
           data-export-filename="nidan-host-<?= $hostId ?>-ai-assessment.json">
        <div class="section-header-between">
          <div>
            <h3 style="margin:0;"><?= $esc($t('Analisi di Rischio LLM')) ?></h3>
            <p class="muted" style="margin:4px 0 0;">
              <?= $esc($t('Analisi on-demand del contesto oggettivo del nodo; nessuna chiamata LLM automatica al caricamento pagina.')) ?>
            </p>
          </div>
          <div class="llm-header-badges">
            <?php if ($llmLatest): ?>
              <span class="badge <?= !empty($llmLatest['cache_fresh']) ? 'badge-up' : '' ?>">
                <?= $esc(!empty($llmLatest['cache_fresh']) ? $t('Cache valida') : $t('Risultato salvato')) ?>
              </span>
              <?php if ($llmJustCached): ?>
                <span class="badge badge-up"><?= $esc($t('Cache hit')) ?></span>
              <?php elseif (is_array($llmResult)): ?>
                <span class="badge"><?= $esc($t('Nuovo calcolo')) ?></span>
              <?php endif; ?>
            <?php endif; ?>
          </div>
        </div>

        <?php if (!$llmData): ?>
          <div class="hdt-empty-state">
            <p class="muted"><?= $esc($t('Endpoint analisi LLM non disponibile o permessi insufficienti.')) ?></p>
          </div>
        <?php else: ?>
          <div class="llm-context-stats">
            <div class="hdt-kpi">
              <div class="hdt-kpi-label"><?= $esc($t('Payload stimato')) ?></div>
              <div class="hdt-kpi-value tabular-nums"><?= (int)($llmContext['context_chars'] ?? 0) ?> <?= $esc($t('caratteri')) ?> · ~<?= (int)($llmContext['estimated_tokens'] ?? 0) ?> token</div>
            </div>
            <div class="hdt-kpi">
              <div class="hdt-kpi-label"><?= $esc($t('Limite contesto')) ?></div>
              <div class="hdt-kpi-value tabular-nums"><?= (int)($llmContext['max_context_chars'] ?? 0) ?> <?= $esc($t('caratteri')) ?></div>
            </div>
            <div class="hdt-kpi">
              <div class="hdt-kpi-label"><?= $esc($t('Porte incluse')) ?></div>
              <div class="hdt-kpi-value tabular-nums"><?= (int)($llmContext['ports_included'] ?? 0) ?>/<?= (int)($llmContext['ports_total'] ?? 0) ?></div>
            </div>
            <div class="hdt-kpi">
              <div class="hdt-kpi-label"><?= $esc($t('CVE incluse')) ?></div>
              <div class="hdt-kpi-value tabular-nums"><?= (int)($llmContext['cves_included'] ?? 0) ?>/<?= (int)($llmContext['cves_total'] ?? 0) ?></div>
            </div>
            <div class="hdt-kpi">
              <div class="hdt-kpi-label"><?= $esc($t('Pruning')) ?></div>
              <div class="hdt-kpi-value tabular-nums">tech: <?= (int)($llmContext['tech_tags_omitted'] ?? 0) ?> · banner: <?= (int)($llmContext['banners_truncated'] ?? 0) ?></div>
            </div>
          </div>

          <?php if (!$llmEnabled): ?>
            <div class="hdt-hint hdt-hint-warning">
              <i class="fa-solid fa-circle-info" aria-hidden="true"></i>
              <span><?= $esc($t('Analisi LLM disabilitata nella configurazione backend (LLM_ENABLED).')) ?></span>
            </div>
          <?php elseif (!$llmAvailableProviders): ?>
            <div class="hdt-hint hdt-hint-warning">
              <i class="fa-solid fa-circle-info" aria-hidden="true"></i>
              <span><?= $esc($t('Nessun provider LLM disponibile: verificare configurazione .env, chiavi API e conferma endpoint esterni.')) ?></span>
            </div>
          <?php endif; ?>

          <?php if ($llmLatest): ?>
            <div class="llm-result">
              <div class="llm-result-head">
                <div>
                  <strong><?= $esc((string)($llmLatest['provider'] ?? '')) ?></strong>
                  <span class="muted">· <?= $esc((string)($llmLatest['model'] ?? '')) ?> · </span>
                  <span class="tabular-nums muted"><?= $esc($formatDate($llmLatest['created_at'] ?? null)) ?></span>
                  <?php if (!empty($llmLatest['prompt_hash'])): ?>
                    <span class="muted">· hash <code><?= $esc(substr((string)$llmLatest['prompt_hash'], 0, 12)) ?></code></span>
                  <?php endif; ?>
                  <?php if (!empty($llmLatest['cache_expires_at'])): ?>
                    <span class="muted">· <?= $esc($t('valido fino al')) ?> <span class="tabular-nums"><?= $esc($formatDate($llmLatest['cache_expires_at'])) ?></span></span>
                  <?php endif; ?>
                </div>
                <div class="llm-result-actions">
                  <button type="button" class="btn btn-sm" data-copy-llm><?= $esc($t('Copia JSON')) ?></button>
                  <button type="button" class="btn btn-sm" data-export-llm><?= $esc($t('Esporta JSON')) ?></button>
                </div>
              </div>
              <div class="llm-result-grid">
                <div class="llm-result-block">
                  <h4><?= $esc($t('Variazione rischio')) ?></h4>
                  <?php $llmDirection = strtolower((string)($llmRiskDelta['direction'] ?? 'unknown')); ?>
                  <span class="badge <?= in_array($llmDirection, ['increased'], true) ? 'badge-down' : ($llmDirection === 'decreased' ? 'badge-up' : '') ?>">
                    <?= $esc($llmDirection) ?>
                  </span>
                  <?php if (isset($llmRiskDelta['score']) && $llmRiskDelta['score'] !== null): ?>
                    <span class="tabular-nums muted">score <?= $esc(number_format((float)$llmRiskDelta['score'], 2)) ?></span>
                  <?php endif; ?>
                  <p class="llm-block-text"><?= $esc((string)($llmRiskDelta['summary'] ?? '') !== '' ? (string)$llmRiskDelta['summary'] : '—') ?></p>
                </div>
                <div class="llm-result-block">
                  <h4><?= $esc($t('Correlazioni')) ?></h4>
                  <?php if ($llmCorrelations): ?>
                    <ul class="llm-list"><?php foreach ($llmCorrelations as $item): ?><li><?= $esc((string)$item) ?></li><?php endforeach; ?></ul>
                  <?php else: ?><p class="muted">—</p><?php endif; ?>
                </div>
                <div class="llm-result-block">
                  <h4><?= $esc($t('Quick wins')) ?></h4>
                  <?php if ($llmQuickWins): ?>
                    <ul class="llm-list"><?php foreach ($llmQuickWins as $item): ?><li><?= $esc((string)$item) ?></li><?php endforeach; ?></ul>
                  <?php else: ?><p class="muted">—</p><?php endif; ?>
                </div>
                <div class="llm-result-block">
                  <h4><?= $esc($t('Blind spots')) ?></h4>
                  <?php if ($llmBlindSpots): ?>
                    <ul class="llm-list"><?php foreach ($llmBlindSpots as $item): ?><li><?= $esc((string)$item) ?></li><?php endforeach; ?></ul>
                  <?php else: ?><p class="muted">—</p><?php endif; ?>
                </div>
              </div>
              <script type="application/json" id="llmAssessmentJson"><?= $llmLatestJson ?></script>
            </div>
          <?php else: ?>
            <div class="hdt-empty-state">
              <p class="muted"><?= $esc($t('Nessuna analisi LLM eseguita per questo nodo.')) ?></p>
            </div>
          <?php endif; ?>

          <?php if ($canWriteLlm && $llmAvailableProviders): ?>
            <form method="post" class="llm-form" data-llm-form>
              <input type="hidden" name="action" value="run_llm_assessment">
              <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
              <input type="hidden" name="tab" value="vulns">
              <div class="grid-2">
                <label><?= $esc($t('Provider / modello')) ?>
                  <select name="provider" id="llmProviderSelect">
                    <?php foreach ($llmProviders as $provider): ?>
                      <?php
                        $providerId = (string)($provider['id'] ?? '');
                        $providerAvailable = !empty($provider['available']);
                        $providerScope = (string)($provider['scope'] ?? 'cloud');
                        $providerLabel = (string)($provider['label'] ?? $providerId);
                        $providerModel = (string)($provider['model'] ?? '');
                        $providerReason = (string)($provider['reason'] ?? '');
                      ?>
                      <option value="<?= $esc($providerId) ?>"
                              data-external="<?= !empty($provider['requires_external_confirmation']) ? '1' : '0' ?>"
                              <?= $providerId === $llmSelectedProvider ? 'selected' : '' ?>
                              <?= $providerAvailable ? '' : 'disabled' ?>>
                        <?= $esc($providerLabel) ?> (<?= $esc($llmScopeLabels[$providerScope] ?? $providerScope) ?>)
                        <?= $providerModel !== '' ? ' — ' . $esc($providerModel) : '' ?>
                        <?= !$providerAvailable && $providerReason !== '' ? ' [' . $esc($providerReason) . ']' : '' ?>
                      </option>
                    <?php endforeach; ?>
                  </select>
                </label>
                <label class="checkbox-inline llm-refresh-check">
                  <input type="checkbox" name="refresh" value="1" class="checkbox-auto">
                  <span><?= $esc($t('Forza nuovo calcolo (ignora cache)')) ?></span>
                </label>
              </div>
              <div id="llmExternalConfirmWrap" <?= $llmSelectedExternal ? '' : 'hidden' ?>>
                <label class="checkbox-inline">
                  <input type="checkbox" name="confirm_external" value="1" class="checkbox-auto" id="llmConfirmExternal" <?= $llmSelectedExternal ? 'required' : 'disabled' ?>>
                  <span><?= $esc($t('Confermo invio contesto a endpoint LLM esterno')) ?></span>
                </label>
              </div>
              <div class="modal-actions llm-form-actions">
                <button type="submit" class="btn btn-primary"><?= $esc($t('Analizza rischio con LLM')) ?></button>
              </div>
            </form>
          <?php endif; ?>
        <?php endif; ?>
      </div>
    <?php endif; ?>

    <?php
      $tlsCertificates = is_array($host['tls_certificates'] ?? null) ? $host['tls_certificates'] : [];
      $tlsStatusLabels = [
          'ok' => $t('OK'),
          'warning' => $t('Attenzione'),
          'critical' => $t('Critico'),
          'expired' => $t('Scaduto'),
          'error' => $t('Errore'),
      ];
      $tlsStatusClasses = [
          'ok' => 'badge-up',
          'warning' => 'badge-health-warning',
          'critical' => 'badge-down',
          'expired' => 'badge-down',
          'error' => 'badge-down',
      ];
    ?>
    <div class="card tls-certificates-card" id="tlsCertificates">
      <div class="section-header-between">
        <div>
          <h3 style="margin:0;"><?= $esc($t('Certificati TLS / SSL')) ?></h3>
          <p class="muted" style="margin:4px 0 0;">
            <?= $esc($t('Ultimi metadati verificati dal worker TLS sugli endpoint HTTPS del nodo.')) ?>
          </p>
        </div>
        <?php if ($tlsCertificates): ?>
          <span class="badge"><?= count($tlsCertificates) ?> endpoint</span>
        <?php endif; ?>
      </div>
      <?php if (!$tlsCertificates): ?>
        <div class="hdt-empty-state">
          <p class="muted"><?= $esc($t('Nessuna verifica TLS registrata per questo nodo.')) ?></p>
        </div>
      <?php else: ?>
        <div class="hdt-table-wrap">
          <table class="hdt-tls-table">
            <thead>
              <tr>
                <th><?= $esc($t('Stato')) ?></th>
                <th><?= $esc($t('Endpoint')) ?></th>
                <th><?= $esc($t('Giorni residui')) ?></th>
                <th><?= $esc($t('Scadenza')) ?></th>
                <th><?= $esc($t('Emittente')) ?></th>
                <th><?= $esc($t('TLS')) ?></th>
                <th><?= $esc($t('Ultimo check')) ?></th>
              </tr>
            </thead>
            <tbody>
              <?php foreach ($tlsCertificates as $cert): ?>
                <?php
                  $certStatus = strtolower((string)($cert['status'] ?? 'error'));
                  $certPort = (int)($cert['port'] ?? 0);
                  $certSni = (string)($cert['sni_host'] ?? '');
                  $certDays = $cert['days_remaining'] ?? null;
                  $certNotAfter = $cert['not_after'] ?? null;
                  $certIssuer = (string)($cert['issuer_cn'] ?? $cert['subject_cn'] ?? '—');
                  $certTls = trim((string)($cert['tls_version'] ?? '') . ' ' . (string)($cert['cipher_suite'] ?? ''));
                  $certFlags = [];
                  if (!empty($cert['is_self_signed'])) { $certFlags[] = $t('Self-signed'); }
                  if (isset($cert['is_chain_valid']) && !$cert['is_chain_valid']) { $certFlags[] = $t('Catena non valida'); }
                  if (isset($cert['is_hostname_match']) && !$cert['is_hostname_match']) { $certFlags[] = $t('Hostname mismatch'); }
                ?>
                <tr data-tls-status="<?= $esc($certStatus) ?>">
                  <td>
                    <span class="badge <?= $esc($tlsStatusClasses[$certStatus] ?? '') ?>">
                      <?= $esc($tlsStatusLabels[$certStatus] ?? strtoupper($certStatus)) ?>
                    </span>
                    <?php foreach ($certFlags as $flag): ?>
                      <span class="badge hdt-tls-flag"><?= $esc($flag) ?></span>
                    <?php endforeach; ?>
                    <?php if (!empty($cert['last_error'])): ?>
                      <div class="muted hdt-tls-error"><?= $esc((string)$cert['last_error']) ?></div>
                    <?php endif; ?>
                  </td>
                  <td>
                    <code>:<?= $certPort ?></code>
                    <?php if ($certSni !== ''): ?>
                      <div class="muted"><?= $esc($certSni) ?></div>
                    <?php endif; ?>
                  </td>
                  <td class="tabular-nums">
                    <?= $certDays !== null ? (int)$certDays : '—' ?>
                  </td>
                  <td class="tabular-nums"><?= $esc($formatDate($certNotAfter, '—')) ?></td>
                  <td>
                    <?= $esc($certIssuer) ?>
                    <?php if (!empty($cert['subject_cn']) && (string)$cert['subject_cn'] !== $certIssuer): ?>
                      <div class="muted">CN: <?= $esc((string)$cert['subject_cn']) ?></div>
                    <?php endif; ?>
                  </td>
                  <td class="muted"><?= $certTls !== '' ? $esc($certTls) : '—' ?></td>
                  <td class="tabular-nums muted"><?= $esc($formatDate($cert['checked_at'] ?? null, '—')) ?></td>
                </tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        </div>
      <?php endif; ?>
    </div>

    <div class="card">
      <h3><?= $esc($t('Vulnerabilità del Nodo')) ?></h3>
      <div class="hdt-table-wrap">
        <table class="hdt-vuln-table">
          <thead>
            <tr>
              <th>CVE</th>
              <th><?= $esc($t('Titolo')) ?></th>
              <th><?= $esc($t('Severità')) ?></th>
              <th><?= $esc($t('Stato')) ?></th>
              <?php if ($canWriteVulns): ?><th><?= $esc($t('Aggiorna')) ?></th><?php endif; ?>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($vulns as $v): ?>
              <?php
                $vulnCve = (string)($v['cve_id'] ?? '');
                $vulnSeverity = strtolower((string)($v['severity'] ?? 'none'));
                $vulnStatus = (string)($v['status'] ?? 'open');
                $isKevFinding = !empty($v['is_kev']);
              ?>
              <tr>
                <td>
                  <?php if ($vulnCve !== ''): ?>
                    <a href="?page=intel&amp;q=<?= urlencode($vulnCve) ?>#cve-feed" title="<?= $esc($t('Apri in Intel')) ?>">
                      <code><?= $esc($vulnCve) ?></code>
                    </a>
                  <?php else: ?>
                    <span class="muted">—</span>
                  <?php endif; ?>
                  <?php if ($isKevFinding): ?>
                    <span class="badge badge-kev">KEV</span>
                  <?php endif; ?>
                </td>
                <td>
                  <?= $esc((string)($v['title'] ?? '—')) ?>
                  <?php if (!empty($v['evidence'])): ?>
                    <br><span class="muted"><?= $esc((string)$v['evidence']) ?></span>
                  <?php endif; ?>
                  <?php if ($isKevFinding && !empty($v['kev_ransomware'])): ?>
                    <br><span class="muted">Ransomware: <?= $esc((string)$v['kev_ransomware']) ?></span>
                  <?php endif; ?>
                  <?php if ($isKevFinding && !empty($v['kev_due_date'])): ?>
                    <br><span class="muted">KEV due: <?= $esc($formatDate($v['kev_due_date'])) ?></span>
                  <?php endif; ?>
                </td>
                <td>
                  <span class="badge sev-<?= $esc($vulnSeverity) ?>"><?= $esc($severityLabels[$vulnSeverity] ?? strtoupper($vulnSeverity)) ?></span>
                  <?php if (isset($v['cvss_score']) && $v['cvss_score'] !== null): ?>
                    <span class="muted tabular-nums">CVSS <?= $esc(number_format((float)$v['cvss_score'], 1)) ?></span>
                  <?php endif; ?>
                </td>
                <td><span class="badge"><?= $esc($vulnStatusLabels[$vulnStatus] ?? $vulnStatus) ?></span></td>
                <?php if ($canWriteVulns): ?>
                  <td>
                    <form method="post" class="hdt-vuln-form">
                      <input type="hidden" name="action" value="update_vuln_status">
                      <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
                      <input type="hidden" name="tab" value="vulns">
                      <input type="hidden" name="hv_id" value="<?= (int)($v['id'] ?? 0) ?>">
                      <select name="status" aria-label="<?= $esc($t('Stato')) ?>">
                        <?php foreach (['open', 'mitigated', 'accepted_risk', 'false_positive', 'closed'] as $stOpt): ?>
                          <option value="<?= $esc($stOpt) ?>" <?= $vulnStatus === $stOpt ? 'selected' : '' ?>><?= $esc($vulnStatusLabels[$stOpt] ?? $stOpt) ?></option>
                        <?php endforeach; ?>
                      </select>
                      <input type="text" name="notes" placeholder="<?= $esc($t('note')) ?>" style="width:120px;">
                      <button type="submit" class="btn btn-sm"><?= $esc($t('Salva')) ?></button>
                    </form>
                  </td>
                <?php endif; ?>
              </tr>
            <?php endforeach; ?>
            <?php if (!$vulns): ?>
              <tr><td colspan="<?= $canWriteVulns ? 5 : 4 ?>" class="muted"><?= $esc($t('Nessuna vulnerabilità rilevata.')) ?></td></tr>
            <?php endif; ?>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h3><?= $esc($t('Storico Scansioni Vulnerabilità (nuclei)')) ?></h3>
      <?php if (!$nucleiScans): ?>
        <p class="muted"><?= $esc($t('Nessuna scansione nuclei registrata per questo nodo.')) ?></p>
      <?php else: ?>
        <div class="hdt-table-wrap">
          <table class="hdt-nuclei-table">
            <thead><tr><th><?= $esc($t('Data / Ora')) ?></th><th><?= $esc($t('Livello')) ?></th><th>Findings</th><th><?= $esc($t('Dettagli')) ?></th></tr></thead>
            <tbody>
              <?php foreach ($nucleiScans as $scan): ?>
                <?php
                  $scanRisk = (string)($scan['risk_level'] ?? 'normal');
                  $scanFindings = (array)($scan['findings_json'] ?? []);
                ?>
                <tr>
                  <td class="muted tabular-nums"><?= $esc($formatDate($scan['created_at'] ?? null)) ?></td>
                  <td>
                    <span class="badge risk-<?= $esc($scanRisk) ?>">
                      <?= $esc($riskLevelLabels[$scanRisk] ?? $scanRisk) ?>
                    </span>
                  </td>
                  <td>
                    <?= $esc($t('Totale')) ?>: <?= (int)($scan['findings_count'] ?? 0) ?><br>
                    <span class="muted tabular-nums">
                      C: <?= (int)($scan['critical_count'] ?? 0) ?> ·
                      H: <?= (int)($scan['high_count'] ?? 0) ?> ·
                      M: <?= (int)($scan['medium_count'] ?? 0) ?> ·
                      L: <?= (int)($scan['low_count'] ?? 0) ?> ·
                      I: <?= (int)($scan['info_count'] ?? 0) ?>
                    </span>
                  </td>
                  <td>
                    <?php if (!$scanFindings): ?>
                      <span class="muted"><?= $esc($t('Nessun finding')) ?></span>
                    <?php else: ?>
                      <details>
                        <summary><?= count($scanFindings) ?> findings</summary>
                        <ul class="hdt-findings-list">
                          <?php foreach ($scanFindings as $finding): ?>
                            <li>
                              <strong><?= $esc((string)($finding['name'] ?? $finding['template_id'] ?? '')) ?></strong>
                              <span class="badge sev-<?= $esc(strtolower((string)($finding['severity'] ?? 'none'))) ?>"><?= $esc((string)($finding['severity'] ?? 'info')) ?></span>
                              <?php if (!empty($finding['matched_at'])): ?>
                                <br><code><?= $esc((string)$finding['matched_at']) ?></code>
                              <?php endif; ?>
                            </li>
                          <?php endforeach; ?>
                        </ul>
                      </details>
                    <?php endif; ?>
                  </td>
                </tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        </div>
      <?php endif; ?>
    </div>
  </section>

  <section id="activity" class="hdt-panel" role="tabpanel" aria-labelledby="tab-activity"
           data-hdt-panel="activity" <?= $activeTab === 'activity' ? '' : 'hidden' ?>>
    <?php if ($activityDetailError !== null || is_array($activityDetail)): ?>
      <?php
        $detailFrom = (string)($activityDetail['from'] ?? $activityFrom);
        $detailTo = (string)($activityDetail['to'] ?? $activityTo);
        $detailChecks = is_array($activityDetail['checks'] ?? null) ? $activityDetail['checks'] : [];
        $detailScanObs = is_array($activityDetail['scan_observations'] ?? null) ? $activityDetail['scan_observations'] : [];
        $detailEvents = is_array($activityDetail['events'] ?? null) ? $activityDetail['events'] : [];
        $detailMaint = is_array($activityDetail['maintenance_windows'] ?? null) ? $activityDetail['maintenance_windows'] : [];
        $detailTruncated = !empty($activityDetail['checks_truncated']);
      ?>
      <div class="card hdt-drilldown-card" id="uptimeDrilldown">
        <div class="section-header-between">
          <div>
            <h3 style="margin:0;"><?= $esc($t('Dettaglio finestra selezionata')) ?></h3>
            <p class="muted" style="margin:4px 0 0;">
              <?= $esc($formatBucketRange($detailFrom, $detailTo)) ?>
            </p>
          </div>
          <a class="btn btn-sm" href="?page=host_detail&amp;id=<?= $hostId ?>&amp;tab=activity&amp;uptime_window=<?= $esc($uptimeWindow) ?>#activity">
            <?= $esc($t('Chiudi dettaglio')) ?>
          </a>
        </div>

        <?php if ($activityDetailError !== null): ?>
          <p class="alert alert-err"><?= $esc($t('Errore caricamento dettaglio finestra: {error}', ['error' => $activityDetailError])) ?></p>
        <?php else: ?>
          <?php if ($detailMaint): ?>
            <p class="host-maintenance-row">
              <span class="badge badge-maintenance"><?= $esc($t('MAINT')) ?></span>
              <?php foreach ($detailMaint as $dm): ?>
                <?php $dmId = (int)($dm['id'] ?? 0); ?>
                <a class="badge badge-maintenance" href="<?= $dmId > 0 ? '?page=maintenance&amp;window_id=' . $dmId : '?page=maintenance' ?>">
                  <?= $esc((string)($dm['name'] ?? ('#' . $dmId))) ?>
                </a>
              <?php endforeach; ?>
            </p>
          <?php endif; ?>

          <h4 class="hdt-subheading"><?= $esc($t('Check di monitoraggio')) ?> (<?= count($detailChecks) ?>)</h4>
          <?php if (!$detailChecks): ?>
            <div class="hdt-empty-state">
              <p class="muted"><?= $esc($t('Nessun check di monitoraggio nella finestra selezionata.')) ?></p>
            </div>
          <?php else: ?>
            <div class="hdt-table-wrap">
              <table class="hdt-drilldown-table">
                <thead>
                  <tr>
                    <th><?= $esc($t('Data/Ora')) ?></th>
                    <th><?= $esc($t('Monitor')) ?></th>
                    <th><?= $esc($t('Stato')) ?></th>
                    <th><?= $esc($t('Latenza')) ?></th>
                    <th><?= $esc($t('Dettaglio')) ?></th>
                  </tr>
                </thead>
                <tbody>
                  <?php foreach ($detailChecks as $chk): ?>
                    <?php
                      $chkOk = !empty($chk['ok']);
                      $monitorLabel = trim((string)($chk['monitor_name'] ?? ''));
                      if ($monitorLabel === '') {
                          $monitorLabel = strtoupper((string)($chk['monitor_type'] ?? 'monitor'));
                      }
                      $monitorPort = $chk['monitor_port'] ?? null;
                      if ($monitorPort !== null && $monitorPort !== '') {
                          $monitorLabel .= ':' . (int)$monitorPort;
                      }
                      $monitorPath = trim((string)($chk['monitor_path'] ?? ''));
                      if ($monitorPath !== '') {
                          $monitorLabel .= $monitorPath;
                      }
                    ?>
                    <tr>
                      <td class="tabular-nums"><?= $esc($formatDate($chk['checked_at'] ?? null)) ?></td>
                      <td><?= $esc($monitorLabel) ?></td>
                      <td>
                        <span class="badge <?= $chkOk ? 'badge-up' : 'badge-down' ?>">
                          <?= $esc($chkOk ? $t('UP') : $t('DOWN')) ?>
                        </span>
                      </td>
                      <td class="tabular-nums">
                        <?= isset($chk['latency_ms']) && $chk['latency_ms'] !== null ? (int)$chk['latency_ms'] . ' ms' : '—' ?>
                      </td>
                      <td class="muted"><?= !empty($chk['detail']) ? $esc((string)$chk['detail']) : '—' ?></td>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
            <?php if ($detailTruncated): ?>
              <p class="muted"><?= $esc($t('Elenco check troncato: mostra i primi 200 risultati della finestra.')) ?></p>
            <?php endif; ?>
          <?php endif; ?>

          <?php if ($detailScanObs): ?>
            <h4 class="hdt-subheading"><?= $esc($t('Scansioni periodiche')) ?> (<?= count($detailScanObs) ?>)</h4>
            <div class="hdt-table-wrap">
              <table class="hdt-drilldown-table">
                <thead>
                  <tr>
                    <th><?= $esc($t('Data/Ora')) ?></th>
                    <th><?= $esc($t('Stato')) ?></th>
                    <th><?= $esc($t('Porte aperte')) ?></th>
                    <th><?= $esc($t('Origine')) ?></th>
                    <th><?= $esc($t('Job')) ?></th>
                  </tr>
                </thead>
                <tbody>
                  <?php foreach ($detailScanObs as $so): ?>
                    <?php
                      $soUp = !empty($so['is_up']);
                      $soOrigin = (string)($so['origin'] ?? '');
                      $soOriginLabel = match ($soOrigin) {
                          'scan_observation' => $t('Scansione'),
                          'scan_event' => $t('Evento scansione'),
                          'last_scan' => $t('Ultima scansione'),
                          default => $soOrigin !== '' ? $soOrigin : '—',
                      };
                    ?>
                    <tr>
                      <td class="tabular-nums"><?= $esc($formatDate($so['observed_at'] ?? null)) ?></td>
                      <td><span class="badge <?= $soUp ? 'badge-up' : 'badge-down' ?>"><?= $esc($soUp ? $t('UP') : $t('DOWN')) ?></span></td>
                      <td class="tabular-nums"><?= (int)($so['open_ports_count'] ?? 0) ?></td>
                      <td class="muted"><?= $esc($soOriginLabel) ?></td>
                      <td class="tabular-nums"><?= !empty($so['scan_job_id']) ? '#' . (int)$so['scan_job_id'] : '—' ?></td>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
          <?php endif; ?>

          <h4 class="hdt-subheading"><?= $esc($t('Eventi di rete')) ?> (<?= count($detailEvents) ?>)</h4>
          <?php if (!$detailEvents): ?>
            <div class="hdt-empty-state">
              <p class="muted"><?= $esc($t('Nessun evento di rete nella finestra selezionata.')) ?></p>
            </div>
          <?php else: ?>
            <div class="hdt-table-wrap">
              <table class="hdt-drilldown-table">
                <thead>
                  <tr>
                    <th><?= $esc($t('Data/Ora')) ?></th>
                    <th><?= $esc($t('Tipo')) ?></th>
                    <th><?= $esc($t('Descrizione')) ?></th>
                    <th><?= $esc($t('Stato')) ?></th>
                  </tr>
                </thead>
                <tbody>
                  <?php foreach ($detailEvents as $dev): ?>
                    <?php
                      $devType = (string)($dev['event_type'] ?? '');
                      $devRequiresAck = !empty($dev['requires_ack']);
                      $devAck = !empty($dev['acknowledged']);
                    ?>
                    <tr>
                      <td class="tabular-nums"><?= $esc($formatDate($dev['detected_at'] ?? null)) ?></td>
                      <td><?= $esc($eventTypeLabels[$devType] ?? $devType) ?></td>
                      <td><?= $esc((string)($dev['summary'] ?? '')) ?></td>
                      <td>
                        <?php if ($devRequiresAck && !$devAck): ?>
                          <span class="badge hdt-badge-actionable">Actionable Unacked</span>
                        <?php else: ?>
                          <span class="badge"><?= $esc($devAck ? $t('Gestito') : $t('Non gestito')) ?></span>
                        <?php endif; ?>
                      </td>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
          <?php endif; ?>
        <?php endif; ?>
      </div>
    <?php endif; ?>

    <?php
      $timeline = [];
      foreach ($hostEvents as $evItem) {
          $evType = (string)($evItem['event_type'] ?? '');
          $evAck = !empty($evItem['acknowledged']);
          $evRequiresAck = !empty($evItem['requires_ack']);
          $timeline[] = [
              'kind' => 'event',
              'kind_label' => $t('Evento di rete'),
              'timestamp' => (string)($evItem['detected_at'] ?? ''),
              'title' => $eventTypeLabels[$evType] ?? $evType,
              'summary' => (string)($evItem['summary'] ?? ''),
              'severity' => (string)($evItem['severity'] ?? 'info'),
              'requires_ack' => $evRequiresAck,
              'acknowledged' => $evAck,
              'link' => '?page=events&amp;q=' . urlencode($hostIpValue) . '&amp;only_unacknowledged=1',
          ];
      }
      $timelinePortHistory = is_array($host['port_history'] ?? null) && $host['port_history'] !== []
          ? $host['port_history']
          : $history;
      foreach (array_slice($timelinePortHistory, 0, 40) as $phItem) {
          $phType = (string)($phItem['event_type'] ?? '');
          $phProto = strtoupper((string)($phItem['protocol'] ?? ''));
          $phPort = (int)($phItem['port_number'] ?? 0);
          $phState = (string)($phItem['state'] ?? '');
          $phDaemon = trim((string)($phItem['daemon_name'] ?? '') . ' ' . (string)($phItem['daemon_version'] ?? ''));
          $timeline[] = [
              'kind' => 'port',
              'kind_label' => $t('Cambio porta'),
              'timestamp' => (string)($phItem['observed_at'] ?? ''),
              'title' => $portHistoryEventLabels[$phType] ?? $phType,
              'summary' => $phProto . '/' . $phPort . ' · ' . ($phState !== '' ? $phState : '—')
                  . ($phDaemon !== '' ? ' · ' . $phDaemon : ''),
              'severity' => in_array($phType, ['opened'], true) ? 'medium' : 'info',
              'requires_ack' => false,
              'acknowledged' => true,
              'link' => '',
          ];
      }
      foreach ($maintenanceHistory as $mwItem) {
          $mwId = (int)($mwItem['id'] ?? 0);
          $mwStatus = (string)($mwItem['status'] ?? 'scheduled');
          $mwReason = trim((string)($mwItem['reason'] ?? ''));
          $mwScope = $scopeTypeLabels[(string)($mwItem['scope_type'] ?? 'global')] ?? (string)($mwItem['scope_type'] ?? 'global');
          $timeline[] = [
              'kind' => 'maintenance',
              'kind_label' => $t('Finestra di manutenzione'),
              'timestamp' => (string)($mwItem['starts_at'] ?? ''),
              'title' => (string)($mwItem['name'] ?? ('#' . $mwId)),
              'summary' => ($mwReason !== '' ? $mwReason . ' · ' : '')
                  . $mwScope
                  . ' · ' . $formatDate($mwItem['ends_at'] ?? null),
              'severity' => $mwStatus === 'active' ? 'warning' : 'info',
              'requires_ack' => false,
              'acknowledged' => true,
              'link' => $mwId > 0 ? '?page=maintenance&amp;window_id=' . $mwId : '',
              'maintenance_status' => $mwStatus,
          ];
      }
      usort($timeline, static function (array $a, array $b): int {
          $ta = strtotime((string)$a['timestamp']) ?: 0;
          $tb = strtotime((string)$b['timestamp']) ?: 0;
          return $tb <=> $ta;
      });
      $timeline = array_slice($timeline, 0, 40);
    ?>

    <div class="card">
      <div class="section-header-between">
        <div>
          <h3 style="margin:0;"><?= $esc($t('Activity & Changes')) ?></h3>
          <p class="muted" style="margin:4px 0 0;"><?= $esc($t('Eventi di rete, cambi porte e finestre di manutenzione.')) ?></p>
        </div>
        <a class="btn btn-sm" href="?page=events&amp;q=<?= urlencode($hostIpValue) ?>">
          <?= $esc($t('Apri eventi del nodo')) ?>
        </a>
      </div>
      <?php if (!$timeline): ?>
        <div class="hdt-empty-state">
          <p class="muted"><?= $esc($t('Nessuna attività registrata per questo nodo.')) ?></p>
        </div>
      <?php else: ?>
        <ul class="hdt-timeline">
          <?php foreach ($timeline as $tl): ?>
            <?php
              $tlKind = (string)$tl['kind'];
              $tlSeverity = (string)($tl['severity'] ?? 'info');
              $tlActionable = !empty($tl['requires_ack']) && empty($tl['acknowledged']);
            ?>
            <li class="hdt-timeline-item hdt-timeline-<?= $esc($tlKind) ?>">
              <span class="hdt-timeline-marker hdt-timeline-marker-<?= $esc($tlKind) ?> severity-<?= $esc($tlSeverity) ?>" aria-hidden="true"></span>
              <div class="hdt-timeline-body">
                <div class="hdt-timeline-head">
                  <span class="badge hdt-timeline-kind"><?= $esc($tl['kind_label']) ?></span>
                  <strong class="hdt-timeline-title"><?= $esc((string)$tl['title']) ?></strong>
                  <?php if ($tlActionable): ?>
                    <span class="badge hdt-badge-actionable">Actionable Unacked</span>
                  <?php endif; ?>
                  <?php if (!empty($tl['maintenance_status'])): ?>
                    <span class="badge <?= $tl['maintenance_status'] === 'active' ? 'badge-maintenance' : '' ?>">
                      <?= $esc($maintenanceStatusLabels[(string)$tl['maintenance_status']] ?? (string)$tl['maintenance_status']) ?>
                    </span>
                  <?php endif; ?>
                  <?php if ($tlKind === 'event' && $tlActionable): ?>
                    <span class="badge badge-down"><?= $esc($t('Richiede ACK')) ?></span>
                  <?php endif; ?>
                </div>
                <?php if ((string)$tl['summary'] !== ''): ?>
                  <div class="hdt-timeline-summary"><?= $esc((string)$tl['summary']) ?></div>
                <?php endif; ?>
                <?php if (!empty($tl['link'])): ?>
                  <a class="hdt-timeline-link" href="<?= $tl['link'] ?>"><?= $esc($t('Dettagli')) ?></a>
                <?php endif; ?>
              </div>
              <time class="hdt-timeline-time" datetime="<?= $esc((string)$tl['timestamp']) ?>"><?= $esc($formatDate($tl['timestamp'])) ?></time>
            </li>
          <?php endforeach; ?>
        </ul>
      <?php endif; ?>
    </div>

    <div class="card">
      <h3><?= $esc($t('Storico Porte')) ?></h3>
      <div class="hdt-table-wrap">
        <table class="hdt-history-table">
          <thead><tr><th><?= $esc($t('Data/Ora')) ?></th><th><?= $esc($t('Porta')) ?></th><th><?= $esc($t('Evento')) ?></th><th><?= $esc($t('Stato')) ?></th><th><?= $esc($t('Daemon')) ?></th></tr></thead>
          <tbody>
            <?php foreach ($history as $hItem): ?>
              <?php
                $histType = (string)($hItem['event_type'] ?? '');
                $histDaemon = trim((string)($hItem['daemon_name'] ?? '') . ' ' . (string)($hItem['daemon_version'] ?? ''));
              ?>
              <tr>
                <td class="tabular-nums"><?= $esc($formatDate($hItem['observed_at'] ?? null)) ?></td>
                <td><code><?= $esc(strtoupper((string)($hItem['protocol'] ?? '')) . '/' . (int)($hItem['port_number'] ?? 0)) ?></code></td>
                <td><?= $esc($portHistoryEventLabels[$histType] ?? $histType) ?></td>
                <td><?= $esc((string)($hItem['state'] ?? '')) ?></td>
                <td><?= $esc($histDaemon !== '' ? $histDaemon : '—') ?></td>
              </tr>
            <?php endforeach; ?>
            <?php if (!$history): ?><tr><td colspan="5" class="muted"><?= $esc($t('Nessun evento registrato.')) ?></td></tr><?php endif; ?>
          </tbody>
        </table>
      </div>
      <div class="pagination">
        <span class="muted"><?= $esc($t('Pagina {page} di {pages} — {total} eventi', ['page' => $historyPage, 'pages' => $historyTotalPages, 'total' => $historyTotal])) ?></span>
        <?php if ($historyPage > 1): ?>
          <a class="btn btn-sm" href="<?= $esc($historyPageUrl($historyPage - 1)) ?>">‹ <?= $esc($t('Prec')) ?></a>
        <?php endif; ?>
        <?php $startPage = max(1, $historyPage - 2); $endPage = min($historyTotalPages, $historyPage + 2); ?>
        <?php for ($p = $startPage; $p <= $endPage; $p++): ?>
          <a class="btn btn-sm <?= $p === $historyPage ? 'btn-primary' : '' ?>" href="<?= $esc($historyPageUrl($p)) ?>"
             <?= $p === $historyPage ? 'aria-current="page"' : '' ?>><?= $p ?></a>
        <?php endfor; ?>
        <?php if ($historyPage < $historyTotalPages): ?>
          <a class="btn btn-sm" href="<?= $esc($historyPageUrl($historyPage + 1)) ?>"><?= $esc($t('Succ')) ?> ›</a>
        <?php endif; ?>
      </div>
    </div>
  </section>

  <section id="diagnostics" class="hdt-panel" role="tabpanel" aria-labelledby="tab-diagnostics"
           data-hdt-panel="diagnostics" <?= $activeTab === 'diagnostics' ? '' : 'hidden' ?>>
    <div class="card">
      <h3><?= $esc($t('Errori SNMP')) ?></h3>
      <p class="muted"><?= $esc($t('auth_failed, timeout e unsupported sono stati diagnostici SNMP e non indicano un nodo DOWN.')) ?></p>
      <?php if (!$snmpDiagnostics): ?>
        <div class="hdt-empty-state">
          <p class="muted"><?= $esc($t('Nessuna diagnostica SNMP registrata per questo nodo.')) ?></p>
        </div>
      <?php else: ?>
        <ul class="hdt-diag-list">
          <?php foreach ($snmpDiagnostics as $diag): ?>
            <?php
              $diagStatus = strtolower((string)($diag['status'] ?? 'unknown'));
              $diagClass = in_array($diagStatus, ['auth_failed', 'timeout', 'unsupported'], true) ? 'badge-down' : '';
            ?>
            <li class="hdt-diag-item">
              <div class="hdt-diag-head">
                <span class="badge <?= $diagClass ?>"><?= $esc($snmpStatusLabels[$diagStatus] ?? $diagStatus) ?></span>
                <?php if (!empty($diag['profile_name'])): ?>
                  <span class="muted"><?= $esc($t('Profilo SNMP')) ?>: <?= $esc((string)$diag['profile_name']) ?></span>
                <?php endif; ?>
                <time class="hdt-timeline-time" datetime="<?= $esc((string)($diag['created_at'] ?? '')) ?>">
                  <?= $esc($formatDate($diag['created_at'] ?? ($diag['observed_at'] ?? null))) ?>
                </time>
              </div>
              <?php if (!empty($diag['error'])): ?>
                <div class="hdt-diag-error"><?= $esc((string)$diag['error']) ?></div>
              <?php endif; ?>
            </li>
          <?php endforeach; ?>
        </ul>
      <?php endif; ?>
    </div>

    <div class="card">
      <h3><?= $esc($t('Banner grezzi')) ?></h3>
      <?php
        $diagnosticBanners = [];
        foreach ($ports as $dp) {
            $dpKind = (string)($dp['banner_kind'] ?? 'none');
            $dpRaw = (string)($dp['banner_raw'] ?? '');
            if ($dpKind !== 'none' && ($dpKind === 'binary' || $dpRaw !== '')) {
                $diagnosticBanners[] = $dp;
            }
        }
      ?>
      <?php if (!$diagnosticBanners): ?>
        <div class="hdt-empty-state">
          <p class="muted"><?= $esc($t('Nessun banner grezzo disponibile per questo nodo.')) ?></p>
        </div>
      <?php else: ?>
        <div class="hdt-table-wrap">
          <table class="hdt-banner-table">
            <thead><tr><th><?= $esc($t('Porta')) ?></th><th><?= $esc($t('Banner')) ?></th></tr></thead>
            <tbody>
              <?php foreach ($diagnosticBanners as $dp): ?>
                <?php
                  $dpProto = strtoupper((string)($dp['protocol'] ?? ''));
                  $dpPort = (int)($dp['port_number'] ?? 0);
                  $dpKind = (string)($dp['banner_kind'] ?? 'none');
                  $dpRaw = preg_replace('/[\x00-\x1F\x7F]/', ' ', (string)($dp['banner_raw'] ?? '')) ?? '';
                  $dpRaw = preg_replace('/\s+/', ' ', $dpRaw) ?? $dpRaw;
                  $dpPreview = (string)($dp['banner_preview'] ?? mb_substr(trim($dpRaw), 0, 180));
                  $dpHex = (string)($dp['banner_hex_preview'] ?? '');
                  $dpSize = $dp['banner_binary_size'] ?? null;
                  $dpTruncated = !empty($dp['banner_truncated']);
                ?>
                <tr>
                  <td><code><?= $esc($dpProto . '/' . $dpPort) ?></code></td>
                  <td>
                    <?php if ($dpKind === 'binary'): ?>
                      <details class="banner-details">
                        <summary>
                          <span class="badge banner-badge banner-binary"><?= $esc($t('payload binario')) ?></span>
                          <?php if ($dpSize !== null): ?><span class="muted">(<?= (int)$dpSize ?> B)</span><?php endif; ?>
                        </summary>
                        <div class="banner-expand">
                          <div class="muted"><?= $esc($t('estratto hex (troncato)')) ?></div>
                          <pre class="banner-pre"><?= $esc($dpHex !== '' ? $dpHex : '—') ?></pre>
                        </div>
                      </details>
                    <?php else: ?>
                      <details class="banner-details">
                        <summary>
                          <span class="badge banner-badge"><?= $esc($t('risposta grezza')) ?></span>
                          <code class="banner-preview"><?= $esc($dpPreview) ?></code>
                        </summary>
                        <div class="banner-expand">
                          <div class="muted">
                            <?= $esc($t('estratto testuale (troncato)')) ?>
                            <?php if ($dpTruncated): ?> · <?= $esc($t('troncato')) ?><?php endif; ?>
                          </div>
                          <pre class="banner-pre"><?= $esc($dpRaw) ?></pre>
                        </div>
                      </details>
                    <?php endif; ?>
                  </td>
                </tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        </div>
      <?php endif; ?>
    </div>

    <div class="card">
      <h3><?= $esc($t('Metadati di ingest')) ?></h3>
      <p class="muted"><?= $esc($t('Dati tecnici e di rilevamento del nodo, separati dal flusso operativo principale.')) ?></p>
      <dl class="hdt-kv-list">
        <dt>ID</dt>
        <dd><code><?= (int)($host['id'] ?? 0) ?></code></dd>
        <dt><?= $esc($t('Prima rilevazione')) ?></dt>
        <dd class="tabular-nums"><?= $esc($formatDate($host['first_seen_at'] ?? ($ingest['first_seen_at'] ?? null))) ?></dd>
        <dt><?= $esc($t('Ultima attività')) ?></dt>
        <dd class="tabular-nums"><?= $esc($formatDate($host['last_seen_at'] ?? ($ingest['last_seen_at'] ?? null))) ?></dd>
        <dt><?= $esc($t('Ultima scansione')) ?></dt>
        <dd class="tabular-nums"><?= $esc($formatDate($host['last_scanned_at'] ?? ($ingest['last_scanned_at'] ?? null), $t('Non scansionato'))) ?></dd>
        <dt>MAC</dt>
        <dd><code><?= $esc($macValue !== '' ? $macValue : '—') ?></code></dd>
        <dt><?= $esc($t('Fingerprint completo')) ?></dt>
        <dd><code><?= $esc($fingerprintValue !== '' ? $fingerprintValue : '—') ?></code></dd>
        <dt><?= $esc($t('Sistema operativo')) ?></dt>
        <dd><?= $esc(!empty($host['os_guess']) ? (string)$host['os_guess'] : (!empty($ingest['os_guess']) ? (string)$ingest['os_guess'] : '—')) ?></dd>
        <dt><?= $esc($t('Ruolo dispositivo')) ?></dt>
        <dd><?= $esc(!empty($host['device_role']) ? (string)$host['device_role'] : (!empty($ingest['device_role']) ? (string)$ingest['device_role'] : '—')) ?></dd>
        <dt><?= $esc($t('Rete')) ?></dt>
        <dd>
          <?= $esc($networkName !== '' ? $networkName : '—') ?>
          <?php if (!empty($host['network_cidr'])): ?>
            <code><?= $esc((string)$host['network_cidr']) ?></code>
          <?php endif; ?>
        </dd>
        <dt><?= $esc($t('Sito')) ?></dt>
        <dd><?= $esc($siteName !== '' ? $siteName : '—') ?></dd>
        <dt><?= $esc($t('Agente')) ?></dt>
        <dd><?= $esc($agentName !== '' ? $agentName : '—') ?></dd>
      </dl>
    </div>
  </section>

  <?php if ($canWriteHosts): ?>
  <div class="toolbar-row hdt-legacy-actions">
    <button type="button" class="btn btn-primary" data-open-modal="modal-edit-host"><?= $esc($t('Modifica')) ?></button>
    <button type="button" class="btn" data-open-modal="modal-assign-contact"><?= $esc($t('Assegna Referente / Assegnatario')) ?></button>
    <button type="button" class="btn" data-open-modal="modal-add-note"><?= $esc($t('Aggiungi Nota')) ?></button>
  </div>

  <dialog id="modal-edit-host" class="modal" aria-labelledby="modal-edit-host-title">
    <div class="modal-header">
      <h3 id="modal-edit-host-title"><?= $esc($t('Modifica Nodo')) ?></h3>
      <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
    </div>
    <div class="modal-body">
      <form method="post">
        <input type="hidden" name="action" value="update_host_settings">
        <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
        <input type="hidden" name="tab" value="<?= $esc($activeTab) ?>">
        <label><?= $esc($t('Rilevanza del Nodo')) ?>
          <select name="criticality">
            <?php foreach ($criticalityLabels as $key => $label): ?>
              <option value="<?= $esc($key) ?>" <?= $crit === $key ? 'selected' : '' ?>>
                <?= $esc($label) ?>
              </option>
            <?php endforeach; ?>
          </select>
        </label>
        <label class="checkbox-inline">
          <input type="checkbox" name="vuln_scan_enabled" value="1" class="checkbox-auto" <?= $vulnEnabled ? 'checked' : '' ?>>
          <?= $esc($t('Abilita scansione vulnerabilità (nuclei)')) ?>
        </label>
        <div class="modal-actions">
          <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
          <button type="submit" class="btn btn-primary"><?= $esc($t('Salva Modifiche')) ?></button>
        </div>
      </form>
      <hr style="border:0; border-top:1px solid var(--border-subtle); margin:18px 0;">
      <?php $hostTags = (array)($host['tags'] ?? []); ?>
      <h4 style="margin:0 0 10px;"><?= $esc($t('Tag')) ?></h4>
      <div id="editHostTagsList" style="display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px;"
           data-empty-label="<?= $esc($t('Nessun tag associato.')) ?>"
           data-remove-label="<?= $esc($t('Rimuovi Tag')) ?>">
        <?php if (!$hostTags): ?>
          <span class="muted"><?= $esc($t('Nessun tag associato.')) ?></span>
        <?php else: ?>
          <?php foreach ($hostTags as $tag): ?>
            <?php $tagId = (int)($tag['id'] ?? 0); ?>
            <span class="tag-chip">
              <span class="badge"><?= $esc((string)($tag['name'] ?? '')) ?></span>
              <button type="button" class="btn btn-sm" data-tag-detach data-tag-id="<?= $tagId ?>" title="<?= $esc($t('Rimuovi Tag')) ?>" aria-label="<?= $esc($t('Rimuovi Tag')) ?>">
                <i class="fa-solid fa-xmark" aria-hidden="true"></i>
              </button>
            </span>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>
      <p id="editHostTagsStatus" class="muted" hidden></p>
      <h4 style="margin:0 0 10px;"><?= $esc($t('Aggiungi Tag')) ?></h4>
      <form method="post" data-tag-add-form
            data-empty-label="<?= $esc($t('Il nome del tag è obbligatorio.')) ?>"
            data-error-label="<?= $esc($t('Errore associazione tag.')) ?>">
        <input type="hidden" name="action" value="create_tag_and_attach">
        <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
        <input type="hidden" name="tab" value="<?= $esc($activeTab) ?>">
        <label><?= $esc($t('Nome Tag')) ?>
          <input type="text" name="tag_name" placeholder="<?= $esc($t('es. prod, dmz, db')) ?>" required>
        </label>
        <div class="modal-actions">
          <button type="submit" class="btn"><?= $esc($t('Applica Tag')) ?></button>
        </div>
      </form>
      <hr style="border:0; border-top:1px solid var(--border-subtle); margin:18px 0;">
      <h4 style="margin:0 0 6px;"><?= $esc($t('Zona pericolosa')) ?></h4>
      <p class="muted" style="margin:0 0 10px;"><?= $esc($t('Questa operazione elimina definitivamente il nodo e tutti i dati associati.')) ?></p>
      <form method="post"
            data-confirm="<?= $esc($t('Dimenticare il nodo {ip}? Tutti i dati associati (porte, storico, vulnerabilità, note, tag, monitor, eventi) verranno eliminati definitivamente.', ['ip' => $hostIpValue])) ?>">
        <input type="hidden" name="action" value="forget_host">
        <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
        <button type="submit" class="btn btn-danger">
          <i class="fa-solid fa-trash-can" aria-hidden="true"></i> <?= $esc($t('Dimentica nodo')) ?>
        </button>
      </form>
    </div>
  </dialog>

  <dialog id="modal-assign-contact" class="modal" aria-labelledby="modal-assign-contact-title">
    <div class="modal-header">
      <h3 id="modal-assign-contact-title"><?= $esc($t('Assegna Referente / Assegnatario')) ?></h3>
      <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
    </div>
    <form method="post" class="modal-body">
      <input type="hidden" name="action" value="assign_host">
      <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
      <input type="hidden" name="tab" value="<?= $esc($activeTab) ?>">
      <div class="grid-2">
        <label><?= $esc($t('Ruolo sul Nodo')) ?>
          <select name="responsibility">
            <option value="technical"><?= $esc($t('Referente Tecnico')) ?></option>
            <option value="administrative"><?= $esc($t('Referente Amministrativo')) ?></option>
            <option value="assignee"><?= $esc($t('Assegnatario')) ?></option>
          </select>
        </label>
        <label><?= $esc($t('Tipo Destinatario')) ?>
          <select name="assignment_kind">
            <option value="contact"><?= $esc($t('Referente in Anagrafica')) ?></option>
            <option value="group"><?= $esc($t('Gruppo (ID)')) ?></option>
            <option value="user"><?= $esc($t('Utente Sistema (ID)')) ?></option>
          </select>
        </label>
        <label><?= $esc($t('Referente in Anagrafica')) ?>
          <select name="contact_id">
            <option value="">—</option>
            <?php foreach ($contacts as $c): ?>
              <option value="<?= (int)$c['id'] ?>"><?= $esc((string)$c['last_name'] . ' ' . $c['first_name'] . ' (' . $c['tax_code'] . ')') ?></option>
            <?php endforeach; ?>
          </select>
        </label>
        <label><?= $esc($t('ID Gruppo')) ?> <input type="number" name="group_id" min="1" placeholder="<?= $esc($t('solo per tipo Gruppo')) ?>"></label>
        <label><?= $esc($t('ID Utente')) ?> <input type="number" name="user_id" min="1" placeholder="<?= $esc($t('solo per tipo Utente')) ?>"></label>
      </div>
      <label><?= $esc($t('Note')) ?> <input type="text" name="notes"></label>
      <div class="modal-actions">
        <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
        <button type="submit" class="btn btn-primary"><?= $esc($t('Salva Assegnazione')) ?></button>
      </div>
    </form>
  </dialog>

  <dialog id="modal-add-note" class="modal" aria-labelledby="modal-add-note-title">
    <div class="modal-header">
      <h3 id="modal-add-note-title"><?= $esc($t('Aggiungi Nota')) ?></h3>
      <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
    </div>
    <form method="post" class="modal-body">
      <input type="hidden" name="action" value="add_note">
      <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
      <input type="hidden" name="tab" value="<?= $esc($activeTab) ?>">
      <label><?= $esc($t('Nota')) ?>
        <textarea name="note" rows="5" required placeholder="<?= $esc($t('Scrivi una nota sul nodo...')) ?>"></textarea>
      </label>
      <div class="modal-actions">
        <button type="button" class="btn" data-close-modal><?= $esc($t('Annulla')) ?></button>
        <button type="submit" class="btn btn-primary"><?= $esc($t('Salva Nota')) ?></button>
      </div>
    </form>
  </dialog>
  <?php endif; ?>

  <?php
    $tagHostsTitle = $t('Nodi con tag');
    $tagHostsLoading = $t('Caricamento nodi...');
    $tagHostsEmpty = $t('Nessun nodo con questo tag.');
    $tagHostsError = $t('Errore caricamento nodi.');
    $tagHostsNetworkError = $t('Errore di comunicazione con il server.');
  ?>
  <dialog id="modal-tag-hosts" class="modal" aria-labelledby="modal-tag-hosts-title"
          data-label-loading="<?= $esc($tagHostsLoading) ?>"
          data-label-empty="<?= $esc($tagHostsEmpty) ?>"
          data-label-error="<?= $esc($tagHostsError) ?>"
          data-label-network-error="<?= $esc($tagHostsNetworkError) ?>">
    <div class="modal-header">
      <h3 id="modal-tag-hosts-title"><?= $esc($tagHostsTitle) ?> <span id="tagHostsTagName"></span></h3>
      <button type="button" class="modal-close" data-close-modal aria-label="<?= $esc($t('Chiudi')) ?>">×</button>
    </div>
    <div class="modal-body">
      <p id="tagHostsLoading" class="muted"><?= $esc($tagHostsLoading) ?></p>
      <div id="tagHostsError" class="alert alert-err" hidden></div>
      <p id="tagHostsEmpty" class="muted" hidden><?= $esc($tagHostsEmpty) ?></p>
      <table id="tagHostsTable" hidden>
        <thead><tr><th>IP</th><th>Hostname</th><th><?= $esc($t('Stato')) ?></th></tr></thead>
        <tbody id="tagHostsTableBody"></tbody>
      </table>
      <div class="modal-actions">
        <button type="button" class="btn" data-close-modal><?= $esc($t('Chiudi')) ?></button>
      </div>
    </div>
  </dialog>
<?php endif; ?>
</div>
<script src="/js/modals.js" defer></script>
<script src="/js/host_detail.js" defer></script>
