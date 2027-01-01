-- 0028: Affidabilità monitoring: heartbeat worker, lease claim e indici due-selection
--
-- Aggiunge worker_heartbeats per liveness dei loop background, campi lease su
-- host_monitors per claim atomico/stale recovery e indici compositi per la selezione due.

CREATE TABLE IF NOT EXISTS worker_heartbeats (
    id              BIGINT NOT NULL AUTO_INCREMENT,
    worker_name     VARCHAR(120) NOT NULL,
    pid             INT NULL,
    started_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    last_run_at     DATETIME(6) NULL,
    last_ok_at      DATETIME(6) NULL,
    last_error      TEXT NULL,
    processed_count INT NOT NULL DEFAULT 0,
    duration_ms     INT NULL,
    created_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_worker_heartbeats_worker_name (worker_name),
    KEY idx_worker_heartbeats_last_ok (last_ok_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE host_monitors
    ADD COLUMN locked_by VARCHAR(120) NULL AFTER next_check_at,
    ADD COLUMN locked_until DATETIME(6) NULL AFTER locked_by,
    ADD COLUMN lease_token VARCHAR(64) NULL AFTER locked_until,
    ADD COLUMN last_result_token VARCHAR(64) NULL AFTER lease_token;
ALTER TABLE host_monitors
    ADD KEY idx_host_monitors_due_agent (is_enabled, agent_id, next_check_at),
    ADD KEY idx_host_monitors_due (is_enabled, next_check_at),
    ADD KEY idx_host_monitors_lease (locked_until);
