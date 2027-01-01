-- 0025: Fingerprinting DHCP-aware, storico IP e candidati identità per riconciliazione nodi
--
-- Aggiunge host_fingerprints (segnali forti/medi/deboli), host_ip_history (indirizzi
-- correnti e storici per nodo) e host_identity_candidates (revisione manuale Admin).

CREATE TABLE IF NOT EXISTS host_fingerprints (
    id                 BIGINT NOT NULL AUTO_INCREMENT,
    host_id            INT NOT NULL,
    mac                VARCHAR(17) NULL,
    is_mac_randomized  TINYINT(1) NOT NULL DEFAULT 0,
    fqdn_norm          VARCHAR(255) NULL,
    tls_sha256         VARCHAR(64) NULL,
    ssh_sha256         VARCHAR(64) NULL,
    snmp_id            VARCHAR(255) NULL,
    port_sig_hash      VARCHAR(64) NULL,
    fp_hash            VARCHAR(64) NULL,
    updated_at         DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_host_fingerprints_host (host_id),
    KEY idx_host_fingerprints_mac (mac, is_mac_randomized),
    KEY idx_host_fingerprints_fqdn (fqdn_norm),
    KEY idx_host_fingerprints_tls (tls_sha256),
    KEY idx_host_fingerprints_ssh (ssh_sha256),
    KEY idx_host_fingerprints_snmp (snmp_id),
    KEY idx_host_fingerprints_ports (port_sig_hash),
    KEY idx_host_fingerprints_fp_hash (fp_hash),
    CONSTRAINT fk_host_fingerprints_host
        FOREIGN KEY (host_id) REFERENCES hosts (id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS host_ip_history (
    id         BIGINT NOT NULL AUTO_INCREMENT,
    host_id    INT NOT NULL,
    ip         VARCHAR(45) NOT NULL,
    first_seen DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    last_seen  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    is_current TINYINT(1) NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    UNIQUE KEY uq_host_ip_history_host_ip (host_id, ip),
    KEY idx_host_ip_history_host_current (host_id, is_current),
    KEY idx_host_ip_history_ip_current (ip, is_current),
    KEY idx_host_ip_history_last_seen (last_seen),
    CONSTRAINT fk_host_ip_history_host
        FOREIGN KEY (host_id) REFERENCES hosts (id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS host_identity_candidates (
    id             BIGINT NOT NULL AUTO_INCREMENT,
    source_host_id INT NULL,
    target_host_id INT NULL,
    score          INT NOT NULL DEFAULT 0,
    reasons_json   LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(reasons_json)),
    status         VARCHAR(16) NOT NULL DEFAULT 'pending',
    created_at     DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    resolved_at    DATETIME(6) NULL,
    resolved_by    INT NULL,
    PRIMARY KEY (id),
    KEY idx_host_identity_candidates_status (status, created_at),
    KEY idx_host_identity_candidates_source (source_host_id, status),
    KEY idx_host_identity_candidates_target (target_host_id, status),
    CONSTRAINT fk_host_identity_candidates_source
        FOREIGN KEY (source_host_id) REFERENCES hosts (id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_host_identity_candidates_target
        FOREIGN KEY (target_host_id) REFERENCES hosts (id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_host_identity_candidates_user
        FOREIGN KEY (resolved_by) REFERENCES users (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
