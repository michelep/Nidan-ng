-- 0014: Indici per ricerca e paginazione reti (net-picker remoto)
--
-- Facilita la ricerca per nome/CIDR e il filtro per sito ordinato per nome,
-- mantenendo compatibilita con le query esistenti su scan_networks.

ALTER TABLE scan_networks
    ADD KEY idx_scan_networks_cidr (cidr),
    ADD KEY idx_scan_networks_site_name (site_id, name);
