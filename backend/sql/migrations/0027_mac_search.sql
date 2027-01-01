-- 0027: Ricerca MAC normalizzata su hosts/host_fingerprints e storico MAC per nodo
--
-- Aggiunge mac_norm (12 hex lowercase) con indice a hosts e host_fingerprints,
-- crea host_mac_history per match MAC correnti e storici e popola i valori esistenti.

ALTER TABLE hosts
    ADD COLUMN mac_norm VARCHAR(12) NULL AFTER mac_address;
ALTER TABLE hosts
    ADD KEY idx_hosts_mac_norm (mac_norm);
UPDATE hosts
SET mac_norm = LOWER(REPLACE(REPLACE(REPLACE(mac_address, ':', ''), '-', ''), '.', ''))
WHERE mac_address IS NOT NULL AND mac_norm IS NULL;

ALTER TABLE host_fingerprints
    ADD COLUMN mac_norm VARCHAR(12) NULL AFTER mac;
ALTER TABLE host_fingerprints
    ADD KEY idx_host_fingerprints_mac_norm (mac_norm);
UPDATE host_fingerprints
SET mac_norm = LOWER(REPLACE(REPLACE(REPLACE(mac, ':', ''), '-', ''), '.', ''))
WHERE mac IS NOT NULL AND mac_norm IS NULL;

CREATE TABLE IF NOT EXISTS host_mac_history (
    id             BIGINT NOT NULL AUTO_INCREMENT,
    host_id        INT NOT NULL,
    mac            VARCHAR(17) NULL,
    mac_norm       VARCHAR(12) NOT NULL,
    is_randomized  TINYINT(1) NOT NULL DEFAULT 0,
    is_current     TINYINT(1) NOT NULL DEFAULT 1,
    first_seen     DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    last_seen      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_host_mac_history_host_mac (host_id, mac_norm),
    KEY idx_host_mac_history_mac_norm (mac_norm),
    KEY idx_host_mac_history_host_current (host_id, is_current),
    CONSTRAINT fk_host_mac_history_host
        FOREIGN KEY (host_id) REFERENCES hosts (id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO host_mac_history
    (host_id, mac, mac_norm, is_randomized, is_current, first_seen, last_seen)
SELECT h.id,
       h.mac_address,
       h.mac_norm,
       CASE
           WHEN h.mac_norm IS NOT NULL AND CHAR_LENGTH(h.mac_norm) = 12
                AND (CONV(SUBSTRING(h.mac_norm, 1, 2), 16, 10) & 2) <> 0 THEN 1
           ELSE 0
       END,
       1,
       h.first_seen_at,
       h.last_seen_at
FROM hosts h
WHERE h.mac_norm IS NOT NULL AND CHAR_LENGTH(h.mac_norm) = 12;

INSERT IGNORE INTO host_mac_history
    (host_id, mac, mac_norm, is_randomized, is_current, first_seen, last_seen)
SELECT fp.host_id,
       fp.mac,
       fp.mac_norm,
       fp.is_mac_randomized,
       1,
       CURRENT_TIMESTAMP(6),
       CURRENT_TIMESTAMP(6)
FROM host_fingerprints fp
WHERE fp.mac_norm IS NOT NULL AND CHAR_LENGTH(fp.mac_norm) = 12;
