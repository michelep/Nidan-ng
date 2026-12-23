-- 0019: Configurazione, run e rollup della retention dati
--
-- Aggiunge `retention_policies` (policy per dataset storico), `retention_runs`
-- (storico esecuzioni/dry-run) e `monitor_checks_rollups` (aggregati giornalieri
-- dei check di monitoring). Aggiunge indici temporali per purge batch efficiente
-- e la feature ACL `retention` con seed read/write per Admins.

CREATE TABLE IF NOT EXISTS retention_policies (
    id                    INT NOT NULL AUTO_INCREMENT,
    dataset_key           VARCHAR(64) NOT NULL,
    raw_retention_days    INT NOT NULL,
    rollup_retention_days INT NULL,
    mode                  ENUM('delete', 'rollup_then_delete') NOT NULL DEFAULT 'delete',
    batch_size            INT NOT NULL DEFAULT 5000,
    enabled               TINYINT(1) NOT NULL DEFAULT 1,
    last_run_at           DATETIME(6) NULL,
    last_status           VARCHAR(32) NULL,
    last_deleted_rows     BIGINT NOT NULL DEFAULT 0,
    created_at            DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at            DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_retention_policies_dataset_key (dataset_key),
    KEY idx_retention_policies_enabled (enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS retention_runs (
    id            BIGINT NOT NULL AUTO_INCREMENT,
    started_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    finished_at   DATETIME(6) NULL,
    status        ENUM('running', 'ok', 'partial', 'failed') NOT NULL DEFAULT 'running',
    dry_run       TINYINT(1) NOT NULL DEFAULT 0,
    summary_json  LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(summary_json)),
    error_message TEXT NULL,
    PRIMARY KEY (id),
    KEY idx_retention_runs_started_at (started_at),
    KEY idx_retention_runs_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS monitor_checks_rollups (
    id              BIGINT NOT NULL AUTO_INCREMENT,
    host_id         INT NOT NULL,
    monitor_id      INT NOT NULL,
    bucket_date     DATE NOT NULL,
    checks_total    INT NOT NULL DEFAULT 0,
    checks_ok       INT NOT NULL DEFAULT 0,
    checks_failed   INT NOT NULL DEFAULT 0,
    latency_samples INT NOT NULL DEFAULT 0,
    latency_sum_ms  BIGINT NOT NULL DEFAULT 0,
    latency_min_ms  INT NULL,
    latency_max_ms  INT NULL,
    updated_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_monitor_checks_rollups_bucket (host_id, monitor_id, bucket_date),
    KEY idx_monitor_checks_rollups_bucket_date (bucket_date),
    CONSTRAINT fk_monitor_checks_rollups_host
        FOREIGN KEY (host_id) REFERENCES hosts (id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_monitor_checks_rollups_monitor
        FOREIGN KEY (monitor_id) REFERENCES host_monitors (id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE host_monitor_checks
    ADD KEY idx_monitor_checks_checked_at (checked_at);

ALTER TABLE port_history
    ADD KEY idx_port_history_observed_at (observed_at);

ALTER TABLE action_logs
    ADD KEY idx_action_logs_created_at (created_at);

ALTER TABLE notification_history
    ADD KEY idx_notification_history_created_at (created_at);

INSERT IGNORE INTO retention_policies
    (dataset_key, raw_retention_days, rollup_retention_days, mode, batch_size, enabled)
VALUES
    ('monitor_checks', 30, 180, 'rollup_then_delete', 5000, 1),
    ('port_history', 90, NULL, 'delete', 5000, 1),
    ('action_logs', 365, NULL, 'delete', 5000, 1),
    ('notification_history', 90, NULL, 'delete', 5000, 1);

INSERT INTO group_acl_rules (group_id, feature, can_read, can_write)
SELECT g.id, 'retention', 1, 1
FROM user_groups g
WHERE g.name = 'Admins'
ON DUPLICATE KEY UPDATE can_read = 1, can_write = 1;
