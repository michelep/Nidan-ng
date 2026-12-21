-- 0009: Gerarchia di rete, profili SNMP, topologia, policy ACK e routing notifiche
--
-- - Aggiunge `sites` (gerarchia auto-referenziata) e collega reti/host.
-- - Aggiunge profili SNMP con credenziali cifrate e archi di topologia.
-- - Estende eventi con severità e requires_ack, con indice per il debito ACK.
-- - Aggiunge policy ACK configurabili (default + override per sito).
-- - Estende i canali di notifica con criticità ammesse, severità minima, override e delivery mode.
--
-- Nota: `hosts.ip_address` resta UNIQUE per retrocompatibilità con query e ingest esistenti.

CREATE TABLE IF NOT EXISTS sites (
    id              INT NOT NULL AUTO_INCREMENT,
    name            VARCHAR(150) NOT NULL,
    code            VARCHAR(64) NULL,
    parent_site_id  INT NULL,
    description     TEXT NULL,
    created_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_sites_name (name),
    KEY idx_sites_parent (parent_site_id),
    CONSTRAINT fk_sites_parent
        FOREIGN KEY (parent_site_id) REFERENCES sites (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ack_policies (
    id                      INT NOT NULL AUTO_INCREMENT,
    name                    VARCHAR(150) NOT NULL,
    ack_criticalities_json  JSON NULL,
    override_high_severity  TINYINT(1) NOT NULL DEFAULT 1,
    bulk_spike_threshold    INT NOT NULL DEFAULT 5,
    is_default              TINYINT(1) NOT NULL DEFAULT 0,
    site_id                 INT NULL,
    created_at              DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at              DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_ack_policies_name (name),
    KEY idx_ack_policies_default (is_default),
    KEY idx_ack_policies_site (site_id),
    CONSTRAINT fk_ack_policies_site
        FOREIGN KEY (site_id) REFERENCES sites (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO ack_policies (name, ack_criticalities_json, override_high_severity, bulk_spike_threshold, is_default)
SELECT 'Default', JSON_ARRAY('critical', 'important'), 1, 5, 1
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM ack_policies WHERE is_default = 1);

ALTER TABLE scan_networks
    ADD COLUMN site_id INT NULL AFTER name,
    ADD COLUMN vlan_id INT NULL AFTER site_id,
    ADD COLUMN default_criticality ENUM('critical', 'important', 'relevant', 'normal', 'negligible')
        NOT NULL DEFAULT 'normal' AFTER vlan_id,
    ADD KEY idx_scan_networks_site (site_id),
    ADD CONSTRAINT fk_scan_networks_site
        FOREIGN KEY (site_id) REFERENCES sites (id)
        ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE hosts
    ADD COLUMN site_id INT NULL AFTER ip_address,
    ADD COLUMN network_id INT NULL AFTER site_id,
    ADD COLUMN device_role VARCHAR(64) NULL AFTER network_id,
    ADD KEY idx_hosts_status_criticality (status, criticality),
    ADD KEY idx_hosts_site_status (site_id, status),
    ADD KEY idx_hosts_network_id (network_id),
    ADD CONSTRAINT fk_hosts_site
        FOREIGN KEY (site_id) REFERENCES sites (id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    ADD CONSTRAINT fk_hosts_network
        FOREIGN KEY (network_id) REFERENCES scan_networks (id)
        ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE IF NOT EXISTS snmp_profiles (
    id                      INT NOT NULL AUTO_INCREMENT,
    name                    VARCHAR(150) NOT NULL,
    version                 ENUM('v1', 'v2c', 'v3') NOT NULL DEFAULT 'v2c',
    security_level          VARCHAR(32) NULL,
    username                VARCHAR(120) NULL,
    auth_protocol           VARCHAR(32) NULL,
    priv_protocol           VARCHAR(32) NULL,
    community_encrypted     TEXT NULL,
    auth_password_encrypted TEXT NULL,
    priv_password_encrypted TEXT NULL,
    port                    INT NOT NULL DEFAULT 161,
    timeout_seconds         DECIMAL(5, 2) NOT NULL DEFAULT 2.00,
    retries                 INT NOT NULL DEFAULT 1,
    is_active               TINYINT(1) NOT NULL DEFAULT 1,
    created_by              INT NULL,
    created_at              DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at              DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_snmp_profiles_name (name),
    KEY idx_snmp_profiles_active (is_active),
    CONSTRAINT fk_snmp_profiles_created_by
        FOREIGN KEY (created_by) REFERENCES users (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS topology_edges (
    id                INT NOT NULL AUTO_INCREMENT,
    source_host_id    INT NOT NULL,
    target_host_id    INT NULL,
    protocol          ENUM('lldp', 'cdp', 'manual', 'fdb') NOT NULL,
    local_if          VARCHAR(120) NULL,
    remote_sys_name   VARCHAR(255) NULL,
    remote_chassis_id VARCHAR(120) NULL,
    remote_port       VARCHAR(120) NULL,
    agent_id          INT NULL,
    stale_count       INT NOT NULL DEFAULT 0,
    first_seen_at     DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    last_seen_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY idx_topology_edges_source (source_host_id, protocol),
    KEY idx_topology_edges_target (target_host_id),
    KEY idx_topology_edges_last_seen (last_seen_at),
    CONSTRAINT fk_topology_edges_source
        FOREIGN KEY (source_host_id) REFERENCES hosts (id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_topology_edges_target
        FOREIGN KEY (target_host_id) REFERENCES hosts (id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_topology_edges_agent
        FOREIGN KEY (agent_id) REFERENCES scan_agents (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE network_change_events
    ADD COLUMN severity ENUM('info', 'low', 'medium', 'high', 'critical')
        NOT NULL DEFAULT 'info' AFTER event_type,
    ADD COLUMN requires_ack TINYINT(1) NOT NULL DEFAULT 0 AFTER severity,
    ADD KEY idx_nce_ack_requires (acknowledged, requires_ack, detected_at);

UPDATE network_change_events
SET severity = CASE
    WHEN event_type IN ('vulnerability_discovered', 'nuclei_scan') THEN 'high'
    WHEN event_type = 'host_down' THEN 'medium'
    WHEN event_type IN ('service_discovered', 'service_changed', 'service_closed', 'monitor_notification') THEN 'low'
    ELSE 'info'
END
WHERE severity = 'info';

UPDATE network_change_events e
LEFT JOIN hosts h ON h.id = e.host_id
SET e.requires_ack = CASE
    WHEN h.criticality IN ('critical', 'important') OR e.severity IN ('high', 'critical') THEN 1
    ELSE 0
END;

ALTER TABLE notification_channels
    ADD COLUMN allowed_criticalities_json JSON NULL AFTER config,
    ADD COLUMN min_severity ENUM('info', 'low', 'medium', 'high', 'critical')
        NOT NULL DEFAULT 'info' AFTER allowed_criticalities_json,
    ADD COLUMN include_high_sev_override TINYINT(1) NULL DEFAULT NULL AFTER min_severity,
    ADD COLUMN delivery_mode ENUM('realtime', 'digest_15m', 'digest_1h')
        NOT NULL DEFAULT 'realtime' AFTER include_high_sev_override;

UPDATE notification_channels
SET allowed_criticalities_json = JSON_EXTRACT(config, '$.criticality_levels')
WHERE JSON_VALID(config)
  AND JSON_EXTRACT(config, '$.criticality_levels') IS NOT NULL;

UPDATE notification_channels
SET include_high_sev_override = 1
WHERE JSON_VALID(config)
  AND JSON_UNQUOTE(JSON_EXTRACT(config, '$.override_high_severity')) IN ('true', '1');
