-- 0018: Backfill gruppi funzionali referenti da eventuali assegnazioni legacy
--
-- Preserva eventuali membership di referenti salvate in `user_group_members`
-- (member_type='contact'), copiandole nei nuovi `contact_groups` /
-- `contact_group_members` e rimuovendo le righe legacy dalla tabella ACL utenti.

INSERT INTO contact_groups (name, description, created_at, updated_at)
SELECT ug.name, ug.description, ug.created_at, ug.updated_at
FROM user_groups ug
WHERE EXISTS (
    SELECT 1 FROM user_group_members m
    WHERE m.group_id = ug.id AND m.member_type = 'contact'
)
ON DUPLICATE KEY UPDATE
    description = COALESCE(VALUES(description), contact_groups.description);

INSERT IGNORE INTO contact_group_members (group_id, contact_id, created_at)
SELECT cg.id, m.contact_id, m.created_at
FROM user_group_members m
JOIN user_groups ug ON ug.id = m.group_id
JOIN contact_groups cg ON cg.name = ug.name
WHERE m.member_type = 'contact' AND m.contact_id IS NOT NULL;

DELETE FROM user_group_members WHERE member_type = 'contact';
