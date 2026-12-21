-- 0015: Finestre di manutenzione (maintenance windows / mute rules)
--
-- Aggiunge la tabella `maintenance_windows` con scope host/network/site/change_request/global,
-- finestra temporale UTC, flag di soppressione notifiche/ACK actionable e collegamento opzionale
-- ai Change Request. Aggiunge inoltre la feature ACL `maintenance` per il gruppo Admins.

CREATE TABLE IF NOT EXISTS maintenance_windows (
    id                        INT NOT NULL AUTO_INCREMENT,
    name                      VARCHAR(150) NOT NULL,
    reason                    TEXT NULL,
    scope_type                ENUM('host', 'network', 'site', 'change_request', 'global') NOT NULL DEFAULT 'global',
    scope_id                  INT NULL,
    change_request_id         INT NULL,
    starts_at                 DATETIME(6) NOT NULL,
    ends_at                   DATETIME(6) NOT NULL,
    is_active                 TINYINT(1) NOT NULL DEFAULT 1,
    status                    ENUM('scheduled', 'active', 'expired', 'cancelled') NOT NULL DEFAULT 'scheduled',
    suppress_notifications    TINYINT(1) NOT NULL DEFAULT 1,
    suppress_ack_actionable   TINYINT(1) NOT NULL DEFAULT 1,
    created_by                INT NULL,
    created_at                DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at                DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY idx_maintenance_windows_scope (scope_type, scope_id, starts_at, ends_at),
    KEY idx_maintenance_windows_time (starts_at, ends_at),
    KEY idx_maintenance_windows_active (is_active, status, starts_at, ends_at),
    KEY idx_maintenance_windows_change_request (change_request_id),
    KEY idx_maintenance_windows_created_by (created_by),
    CONSTRAINT fk_maintenance_windows_change_request
        FOREIGN KEY (change_request_id) REFERENCES change_requests (id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_maintenance_windows_user
        FOREIGN KEY (created_by) REFERENCES users (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO group_acl_rules (group_id, feature, can_read, can_write)
SELECT g.id, 'maintenance', 1, 1
FROM user_groups g
WHERE g.name = 'Admins'
ON DUPLICATE KEY UPDATE can_read = 1, can_write = 1;
