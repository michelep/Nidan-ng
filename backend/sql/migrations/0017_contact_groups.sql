-- 0017: Gruppi funzionali referenti separati dai gruppi ACL utenti
--
-- Crea `contact_groups` e `contact_group_members` per raggruppare i referenti
-- (contatti) per funzione/ruolo senza riutilizzare `user_groups`/`user_group_members`
-- usati per utenti e ACL.

CREATE TABLE IF NOT EXISTS contact_groups (
    id          INT NOT NULL AUTO_INCREMENT,
    name        VARCHAR(120) NOT NULL,
    description TEXT NULL,
    created_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_contact_groups_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS contact_group_members (
    id          INT NOT NULL AUTO_INCREMENT,
    group_id    INT NOT NULL,
    contact_id  INT NOT NULL,
    created_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_contact_group_members (group_id, contact_id),
    KEY idx_contact_group_members_contact (contact_id),
    CONSTRAINT fk_contact_group_members_group
        FOREIGN KEY (group_id) REFERENCES contact_groups (id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_contact_group_members_contact
        FOREIGN KEY (contact_id) REFERENCES contacts (id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
