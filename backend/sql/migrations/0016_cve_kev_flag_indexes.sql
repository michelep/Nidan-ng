-- 0016: Flag KEV esplicito e indici di ricerca/ordinamento CVE
--
-- Aggiunge su `cve_entries` flag `is_kev`, scadenza KEV e ransomware campaign use,
-- con backfill dai metadati `raw_json.kev` esistenti, più indici per i filtri del feed.

ALTER TABLE cve_entries
    ADD COLUMN is_kev TINYINT(1) NOT NULL DEFAULT 0 AFTER source_feed,
    ADD COLUMN kev_due_date DATETIME NULL AFTER is_kev,
    ADD COLUMN kev_ransomware VARCHAR(32) NULL AFTER kev_due_date,
    ADD KEY idx_cve_entries_kev (is_kev),
    ADD KEY idx_cve_entries_severity (severity),
    ADD KEY idx_cve_entries_cvss_v3 (cvss_v3_score),
    ADD KEY idx_cve_entries_published (published_at),
    ADD KEY idx_cve_entries_modified (modified_at);

UPDATE cve_entries
SET is_kev = 1
WHERE source_feed IN ('cisa_kev', 'nvd+cisa_kev')
   OR (
       raw_json IS NOT NULL
       AND JSON_VALID(raw_json)
       AND JSON_EXTRACT(raw_json, '$.kev') IS NOT NULL
   );

UPDATE cve_entries
SET
    kev_due_date = CASE
        WHEN JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.kev.dueDate')) REGEXP '^[0-9]{4}-[0-9]{2}-[0-9]{2}'
            THEN STR_TO_DATE(
                SUBSTRING(JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.kev.dueDate')), 1, 10),
                '%Y-%m-%d'
            )
        ELSE NULL
    END,
    kev_ransomware = NULLIF(
        JSON_UNQUOTE(JSON_EXTRACT(raw_json, '$.kev.knownRansomwareCampaignUse')),
        'null'
    )
WHERE is_kev = 1
  AND raw_json IS NOT NULL
  AND JSON_VALID(raw_json);
