-- 0010: Feature ACL dedicata per la Network Map
--
-- Aggiunge la feature `network_map` e abilita read/write per il gruppo Admins.

INSERT INTO group_acl_rules (group_id, feature, can_read, can_write)
SELECT g.id, 'network_map', 1, 1
FROM user_groups g
WHERE g.name = 'Admins'
ON DUPLICATE KEY UPDATE can_read = 1, can_write = 1;
