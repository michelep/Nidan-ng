-- 0021: Preferenze Daily Digest opt-in e registro invii idempotente
--
-- Aggiunge `user_digest_preferences` (enabled=0 di default) e
-- `user_digest_deliveries` con vincolo univoco (user_id, digest_date).

CREATE TABLE IF NOT EXISTS user_digest_preferences (
    id                       BIGINT NOT NULL AUTO_INCREMENT,
    user_id                  INT NOT NULL,
    enabled                  TINYINT(1) NOT NULL DEFAULT 0,
    delivery_time            VARCHAR(5) NOT NULL DEFAULT '08:00',
    timezone                 VARCHAR(64) NOT NULL DEFAULT 'UTC',
    channel                  VARCHAR(32) NOT NULL DEFAULT 'email',
    min_severity             ENUM('info', 'low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    only_actionable_unacked  TINYINT(1) NOT NULL DEFAULT 0,
    include_kev              TINYINT(1) NOT NULL DEFAULT 1,
    include_maintenance      TINYINT(1) NOT NULL DEFAULT 1,
    scope_mode               ENUM('all', 'critical', 'assigned') NOT NULL DEFAULT 'all',
    skip_if_empty            TINYINT(1) NOT NULL DEFAULT 1,
    created_at               DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at               DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_user_digest_preferences_user (user_id),
    CONSTRAINT fk_user_digest_preferences_user
        FOREIGN KEY (user_id) REFERENCES users (id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS user_digest_deliveries (
    id            BIGINT NOT NULL AUTO_INCREMENT,
    user_id       INT NOT NULL,
    digest_date   DATE NOT NULL,
    status        ENUM('sent', 'skipped', 'failed') NOT NULL DEFAULT 'skipped',
    summary_json  LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(summary_json)),
    error_message TEXT NULL,
    sent_at       DATETIME(6) NULL,
    created_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_user_digest_deliveries_user_date (user_id, digest_date),
    KEY idx_user_digest_deliveries_user_created (user_id, created_at),
    CONSTRAINT fk_user_digest_deliveries_user
        FOREIGN KEY (user_id) REFERENCES users (id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
