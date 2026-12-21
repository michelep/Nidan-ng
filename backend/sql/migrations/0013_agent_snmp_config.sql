-- 0013: Configurazione SNMP opzionale per agente
--
-- Aggiunge a `scan_agents` il profilo SNMP selezionato (FK opzionale verso
-- `snmp_profiles`, senza credenziali salvate sull'agente) e gli eventuali seed
-- IP/CIDR usati per la fase SNMP.

ALTER TABLE scan_agents
    ADD COLUMN snmp_profile_id INT NULL AFTER capabilities,
    ADD COLUMN snmp_seed_ips TEXT NULL AFTER snmp_profile_id,
    ADD KEY idx_scan_agents_snmp_profile (snmp_profile_id),
    ADD CONSTRAINT fk_scan_agents_snmp_profile
        FOREIGN KEY (snmp_profile_id) REFERENCES snmp_profiles (id)
        ON DELETE SET NULL ON UPDATE CASCADE;
