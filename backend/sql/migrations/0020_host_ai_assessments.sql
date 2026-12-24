-- 0020: Analisi di rischio LLM on-demand e cache assessment per nodo
--
-- Aggiunge `host_ai_assessments` con indice (host_id, created_at) e cache key
-- basata su provider/modello/prompt_hash, più la feature ACL `llm` per Admins.

CREATE TABLE IF NOT EXISTS host_ai_assessments (
    id              BIGINT NOT NULL AUTO_INCREMENT,
    host_id         INT NOT NULL,
    provider        VARCHAR(32) NOT NULL,
    model           VARCHAR(120) NOT NULL,
    prompt_hash     VARCHAR(64) NOT NULL,
    result_json     LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(result_json)),
    context_chars   INT NOT NULL DEFAULT 0,
    estimated_tokens INT NOT NULL DEFAULT 0,
    created_by      INT NULL,
    created_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY idx_host_ai_assessments_host_time (host_id, created_at),
    KEY idx_host_ai_assessments_prompt (host_id, provider, model, prompt_hash, created_at),
    CONSTRAINT fk_host_ai_assessments_host
        FOREIGN KEY (host_id) REFERENCES hosts (id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_host_ai_assessments_user
        FOREIGN KEY (created_by) REFERENCES users (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO group_acl_rules (group_id, feature, can_read, can_write)
SELECT g.id, 'llm', 1, 1
FROM user_groups g
WHERE g.name = 'Admins'
ON DUPLICATE KEY UPDATE can_read = 1, can_write = 1;
