-- 0022: Metadati certificati SSL/TLS verificati periodicamente sugli endpoint HTTPS
--
-- Crea `host_tls_certificates` con vincolo univoco su (host_id, port, sni_host)
-- e indice su (not_after, status) per alert di scadenza e query di digest/LLM.

CREATE TABLE IF NOT EXISTS host_tls_certificates (
    id                 BIGINT NOT NULL AUTO_INCREMENT,
    host_id            INT NOT NULL,
    port               INT NOT NULL,
    sni_host           VARCHAR(255) NOT NULL DEFAULT '',
    subject_cn         VARCHAR(255) NULL,
    issuer_cn          VARCHAR(255) NULL,
    serial_sha256      VARCHAR(64) NULL,
    tls_version        VARCHAR(32) NULL,
    cipher_suite       VARCHAR(128) NULL,
    not_before         DATETIME(6) NULL,
    not_after          DATETIME(6) NULL,
    days_remaining     INT NULL,
    is_self_signed     TINYINT(1) NOT NULL DEFAULT 0,
    is_chain_valid     TINYINT(1) NOT NULL DEFAULT 0,
    is_hostname_match  TINYINT(1) NOT NULL DEFAULT 0,
    status             ENUM('ok', 'warning', 'critical', 'expired', 'error') NOT NULL DEFAULT 'error',
    last_error         TEXT NULL,
    checked_at         DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    created_at         DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at         DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_host_tls_certificates_endpoint (host_id, port, sni_host),
    KEY idx_host_tls_certificates_expiry (not_after, status),
    KEY idx_host_tls_certificates_status (status),
    CONSTRAINT fk_host_tls_certificates_host
        FOREIGN KEY (host_id) REFERENCES hosts (id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
