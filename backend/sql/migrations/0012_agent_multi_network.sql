-- 0012: Assegnazione multipla degli agenti ai segmenti di rete
--
-- Crea la tabella di associazione `scan_agent_networks` (relazione molti-a-molti
-- agenti <-> reti), migra le assegnazioni singole esistenti da `scan_agents.network_id`
-- e rimuove la vecchia colonna.

CREATE TABLE IF NOT EXISTS scan_agent_networks (
    agent_id    INT NOT NULL,
    network_id  INT NOT NULL,
    created_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (agent_id, network_id),
    KEY idx_scan_agent_networks_network (network_id),
    CONSTRAINT fk_scan_agent_networks_agent
        FOREIGN KEY (agent_id) REFERENCES scan_agents (id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_scan_agent_networks_network
        FOREIGN KEY (network_id) REFERENCES scan_networks (id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO scan_agent_networks (agent_id, network_id)
SELECT id, network_id
FROM scan_agents
WHERE network_id IS NOT NULL;

ALTER TABLE scan_agents
    DROP FOREIGN KEY scan_agents_ibfk_1,
    DROP INDEX network_id,
    DROP COLUMN network_id;
