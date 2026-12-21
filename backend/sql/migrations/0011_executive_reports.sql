-- 0011: Report Esecutivi e schedulazione report
--
-- Aggiunge la tabella `report_schedules` (cadenza, perimetro, canale opzionale) e
-- `executive_reports` (snapshot JSON, artefatto generato e stato asincrono).
-- Aggiunge inoltre la feature ACL `reports` con seed read/write per Admins.

CREATE TABLE IF NOT EXISTS report_schedules (
    id           INT NOT NULL AUTO_INCREMENT,
    name         VARCHAR(150) NOT NULL,
    scope_type   ENUM('global', 'site', 'network') NOT NULL DEFAULT 'global',
    scope_id     INT NULL,
    time_range   VARCHAR(16) NOT NULL DEFAULT '24h',
    format       ENUM('html', 'pdf', 'json', 'csv') NOT NULL DEFAULT 'pdf',
    language     VARCHAR(8) NOT NULL DEFAULT 'en',
    cadence      ENUM('manual', 'weekly', 'monthly', 'cron') NOT NULL DEFAULT 'manual',
    cron_expr    VARCHAR(100) NULL,
    channel_id   INT NULL,
    is_enabled   TINYINT(1) NOT NULL DEFAULT 1,
    last_run_at  DATETIME(6) NULL,
    next_run_at  DATETIME(6) NULL,
    created_by   INT NULL,
    created_at   DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at   DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY idx_report_schedules_due (is_enabled, next_run_at),
    KEY idx_report_schedules_channel (channel_id),
    CONSTRAINT fk_report_schedules_channel
        FOREIGN KEY (channel_id) REFERENCES notification_channels (id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_report_schedules_user
        FOREIGN KEY (created_by) REFERENCES users (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS executive_reports (
    id             INT NOT NULL AUTO_INCREMENT,
    scope_type     ENUM('global', 'site', 'network') NOT NULL DEFAULT 'global',
    scope_id       INT NULL,
    time_range     VARCHAR(16) NOT NULL DEFAULT '24h',
    format         ENUM('html', 'pdf', 'json', 'csv') NOT NULL DEFAULT 'html',
    language       VARCHAR(8) NOT NULL DEFAULT 'en',
    status         ENUM('queued', 'running', 'completed', 'failed') NOT NULL DEFAULT 'queued',
    summary_json   JSON NULL,
    file_path      VARCHAR(512) NULL,
    error_message  TEXT NULL,
    requested_by   INT NULL,
    schedule_id    INT NULL,
    created_at     DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    started_at     DATETIME(6) NULL,
    finished_at    DATETIME(6) NULL,
    PRIMARY KEY (id),
    KEY idx_executive_reports_status (status, created_at),
    KEY idx_executive_reports_scope (scope_type, scope_id),
    KEY idx_executive_reports_requested_by (requested_by),
    KEY idx_executive_reports_schedule (schedule_id),
    CONSTRAINT fk_executive_reports_user
        FOREIGN KEY (requested_by) REFERENCES users (id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_executive_reports_schedule
        FOREIGN KEY (schedule_id) REFERENCES report_schedules (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO group_acl_rules (group_id, feature, can_read, can_write)
SELECT g.id, 'reports', 1, 1
FROM user_groups g
WHERE g.name = 'Admins'
ON DUPLICATE KEY UPDATE can_read = 1, can_write = 1;
