-- 0023: Osservazioni leggere di disponibilità host dai risultati delle scansioni periodiche
--
-- Permette il fallback uptime 24h/48h quando un host non ha monitoraggio attivo
-- in host_monitor_checks. Una riga per (scan_job_id, host_id) con indice temporale.

CREATE TABLE IF NOT EXISTS host_scan_observations (
    id               BIGINT NOT NULL AUTO_INCREMENT,
    host_id          INT NOT NULL,
    scan_job_id      INT NULL,
    observed_at      DATETIME(6) NOT NULL,
    is_up            TINYINT(1) NOT NULL DEFAULT 0,
    open_ports_count INT NOT NULL DEFAULT 0,
    created_at       DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_host_scan_observations_job_host (scan_job_id, host_id),
    KEY idx_host_scan_observations_host_time (host_id, observed_at),
    KEY idx_host_scan_observations_time (observed_at),
    CONSTRAINT fk_host_scan_observations_host
        FOREIGN KEY (host_id) REFERENCES hosts (id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_host_scan_observations_job
        FOREIGN KEY (scan_job_id) REFERENCES scan_jobs (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
