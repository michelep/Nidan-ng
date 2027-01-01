-- 0024: Cache controllo aggiornamenti GitHub e dismissal notifiche per utente
--
-- Aggiunge `system_update_checks` (cache TTL/ETag per repo+channel) e
-- `user_update_dismissals` (versioni dismissate dall'utente), più ACL `updates` Admins.

CREATE TABLE IF NOT EXISTS system_update_checks (
    id               BIGINT NOT NULL AUTO_INCREMENT,
    repo             VARCHAR(120) NOT NULL,
    channel          VARCHAR(32) NOT NULL DEFAULT 'stable',
    current_version  VARCHAR(32) NOT NULL,
    latest_version   VARCHAR(32) NULL,
    release_url      VARCHAR(512) NULL,
    etag             VARCHAR(255) NULL,
    status           VARCHAR(32) NOT NULL DEFAULT 'unknown',
    last_error       TEXT NULL,
    notified_version VARCHAR(32) NULL,
    checked_at       DATETIME(6) NULL,
    created_at       DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at       DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_system_update_checks_repo_channel (repo, channel),
    KEY idx_system_update_checks_checked_at (checked_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS user_update_dismissals (
    id                BIGINT NOT NULL AUTO_INCREMENT,
    user_id           INT NOT NULL,
    dismissed_version VARCHAR(32) NOT NULL,
    dismissed_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_user_update_dismissals_user_version (user_id, dismissed_version),
    KEY idx_user_update_dismissals_user (user_id, dismissed_at),
    CONSTRAINT fk_user_update_dismissals_user
        FOREIGN KEY (user_id) REFERENCES users (id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO group_acl_rules (group_id, feature, can_read, can_write)
SELECT g.id, 'updates', 1, 1
FROM user_groups g
WHERE g.name = 'Admins'
ON DUPLICATE KEY UPDATE can_read = 1, can_write = 1;
