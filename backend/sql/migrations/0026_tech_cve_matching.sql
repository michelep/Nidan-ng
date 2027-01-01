-- 0026: Normalizzazione tecnologie, alias e matching CVE/KEV per nodo/porta
--
-- Aggiunge alias regex/alias->tech_key, campi normalizzati su host_technologies,
-- tabella host_cve_matches e seed alias/tecnologie comuni.

CREATE TABLE IF NOT EXISTS tech_aliases (
    id          BIGINT NOT NULL AUTO_INCREMENT,
    tech_key    VARCHAR(120) NOT NULL,
    alias       VARCHAR(128) NOT NULL DEFAULT '',
    regex       VARCHAR(255) NOT NULL DEFAULT '',
    cpe_prefix  VARCHAR(255) NULL,
    vendor      VARCHAR(120) NULL,
    category    VARCHAR(32) NOT NULL DEFAULT 'other',
    priority    INT NOT NULL DEFAULT 100,
    is_active   TINYINT(1) NOT NULL DEFAULT 1,
    created_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_tech_aliases_key_alias_regex (tech_key, alias, regex),
    KEY idx_tech_aliases_key (tech_key),
    KEY idx_tech_aliases_active (is_active, priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE technologies
    ADD COLUMN tech_key VARCHAR(120) NULL AFTER name;
ALTER TABLE technologies
    ADD KEY idx_technologies_tech_key (tech_key);

ALTER TABLE host_technologies
    ADD COLUMN port INT NULL AFTER port_id,
    ADD COLUMN proto VARCHAR(8) NULL AFTER port,
    ADD COLUMN tech_key VARCHAR(120) NULL AFTER proto,
    ADD COLUMN version_norm VARCHAR(100) NULL AFTER tech_key,
    ADD COLUMN distro_tag VARCHAR(64) NULL AFTER version_norm,
    ADD COLUMN last_seen DATETIME(6) NULL AFTER last_seen_at;
ALTER TABLE host_technologies
    ADD KEY idx_host_technologies_tech_key (tech_key),
    ADD KEY idx_host_technologies_host_port (host_id, port, proto);

CREATE TABLE IF NOT EXISTS host_cve_matches (
    id            BIGINT NOT NULL AUTO_INCREMENT,
    host_id       INT NOT NULL,
    cve_id        VARCHAR(32) NOT NULL,
    tech_key      VARCHAR(120) NOT NULL,
    port_id       INT NULL,
    port          INT NULL,
    proto         VARCHAR(8) NULL,
    version_norm  VARCHAR(100) NULL,
    distro_tag    VARCHAR(64) NULL,
    match_type    VARCHAR(32) NOT NULL DEFAULT 'version_range',
    confidence    VARCHAR(20) NOT NULL DEFAULT 'medium',
    is_kev        TINYINT(1) NOT NULL DEFAULT 0,
    status        VARCHAR(32) NOT NULL DEFAULT 'matched',
    matched_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY idx_host_cve_matches_host (host_id, status),
    KEY idx_host_cve_matches_host_port (host_id, port_id),
    KEY idx_host_cve_matches_cve (cve_id),
    KEY idx_host_cve_matches_tech_key (tech_key),
    KEY idx_host_cve_matches_kev (is_kev, status),
    CONSTRAINT fk_host_cve_matches_host
        FOREIGN KEY (host_id) REFERENCES hosts (id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_host_cve_matches_port
        FOREIGN KEY (port_id) REFERENCES ports (id)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

UPDATE technologies SET tech_key = LOWER(name) WHERE tech_key IS NULL OR tech_key = '';
UPDATE technologies SET cpe_prefix = 'cpe:2.3:a:openbsd:openssh' WHERE name = 'openssh' AND (cpe_prefix IS NULL OR cpe_prefix = '');
UPDATE technologies SET cpe_prefix = 'cpe:2.3:a:apache:http_server' WHERE name = 'apache' AND (cpe_prefix IS NULL OR cpe_prefix = '');
UPDATE technologies SET cpe_prefix = 'cpe:2.3:a:nginx:nginx' WHERE name = 'nginx' AND (cpe_prefix IS NULL OR cpe_prefix = '');
UPDATE technologies SET cpe_prefix = 'cpe:2.3:a:mariadb:mariadb' WHERE name = 'mariadb' AND (cpe_prefix IS NULL OR cpe_prefix = '');
UPDATE technologies SET cpe_prefix = 'cpe:2.3:a:oracle:mysql' WHERE name = 'mysql' AND (cpe_prefix IS NULL OR cpe_prefix = '');
UPDATE technologies SET cpe_prefix = 'cpe:2.3:a:postgresql:postgresql' WHERE name = 'postgresql' AND (cpe_prefix IS NULL OR cpe_prefix = '');
UPDATE technologies SET cpe_prefix = 'cpe:2.3:a:redis:redis' WHERE name = 'redis' AND (cpe_prefix IS NULL OR cpe_prefix = '');
UPDATE technologies SET cpe_prefix = 'cpe:2.3:a:php:php' WHERE name = 'php' AND (cpe_prefix IS NULL OR cpe_prefix = '');

INSERT IGNORE INTO technologies (name, tech_key, vendor, category, cpe_prefix, is_tracked)
VALUES
    ('samba', 'samba', 'samba', 'network_service', 'cpe:2.3:a:samba:samba', 1),
    ('bind', 'bind', 'isc', 'network_service', 'cpe:2.3:a:isc:bind', 1),
    ('dnsmasq', 'dnsmasq', 'thekelleys', 'network_service', 'cpe:2.3:a:thekelleys:dnsmasq', 1),
    ('openssl', 'openssl', 'openssl', 'other', 'cpe:2.3:a:openssl:openssl', 1),
    ('lighttpd', 'lighttpd', 'lighttpd', 'web_server', 'cpe:2.3:a:lighttpd:lighttpd', 1),
    ('vsftpd', 'vsftpd', 'beasts', 'network_service', 'cpe:2.3:a:beasts:vsftpd', 1),
    ('proftpd', 'proftpd', 'proftpd', 'network_service', 'cpe:2.3:a:proftpd:proftpd', 1),
    ('postfix', 'postfix', 'wietse_venema', 'network_service', 'cpe:2.3:a:wietse_venema:postfix', 1),
    ('exim', 'exim', 'exim', 'network_service', 'cpe:2.3:a:exim:exim', 1),
    ('dovecot', 'dovecot', 'dovecot', 'network_service', 'cpe:2.3:a:dovecot:dovecot', 1),
    ('dropbear', 'dropbear', 'matt_johnston', 'network_service', 'cpe:2.3:a:matt_johnston:dropbear', 1),
    ('busybox', 'busybox', 'busybox', 'other', 'cpe:2.3:a:busybox:busybox', 1);

INSERT IGNORE INTO tech_aliases (tech_key, alias, regex, cpe_prefix, vendor, category, priority, is_active)
VALUES
    ('openssh', '', 'openssh', 'cpe:2.3:a:openbsd:openssh', 'openbsd', 'network_service', 10, 1),
    ('openssh', 'sshd', '', 'cpe:2.3:a:openbsd:openssh', 'openbsd', 'network_service', 20, 1),
    ('apache', '', 'apache', 'cpe:2.3:a:apache:http_server', 'apache', 'web_server', 10, 1),
    ('apache', '', 'httpd', 'cpe:2.3:a:apache:http_server', 'apache', 'web_server', 15, 1),
    ('apache', 'apache2', '', 'cpe:2.3:a:apache:http_server', 'apache', 'web_server', 20, 1),
    ('nginx', '', 'nginx', 'cpe:2.3:a:nginx:nginx', 'nginx', 'web_server', 10, 1),
    ('samba', '', 'samba', 'cpe:2.3:a:samba:samba', 'samba', 'network_service', 10, 1),
    ('samba', 'smbd', '', 'cpe:2.3:a:samba:samba', 'samba', 'network_service', 20, 1),
    ('mariadb', '', 'mariadb', 'cpe:2.3:a:mariadb:mariadb', 'mariadb', 'database', 10, 1),
    ('mysql', '', 'mysql', 'cpe:2.3:a:oracle:mysql', 'oracle', 'database', 15, 1),
    ('postgresql', '', 'postgresql', 'cpe:2.3:a:postgresql:postgresql', 'postgresql', 'database', 10, 1),
    ('postgresql', '', 'postgres', 'cpe:2.3:a:postgresql:postgresql', 'postgresql', 'database', 15, 1),
    ('redis', '', 'redis', 'cpe:2.3:a:redis:redis', 'redis', 'database', 10, 1),
    ('php', '', 'php', 'cpe:2.3:a:php:php', 'php', 'runtime', 10, 1),
    ('bind', '', 'bind', 'cpe:2.3:a:isc:bind', 'isc', 'network_service', 10, 1),
    ('bind', '', 'named', 'cpe:2.3:a:isc:bind', 'isc', 'network_service', 15, 1),
    ('dnsmasq', '', 'dnsmasq', 'cpe:2.3:a:thekelleys:dnsmasq', 'thekelleys', 'network_service', 10, 1),
    ('openssl', '', 'openssl', 'cpe:2.3:a:openssl:openssl', 'openssl', 'other', 10, 1),
    ('lighttpd', '', 'lighttpd', 'cpe:2.3:a:lighttpd:lighttpd', 'lighttpd', 'web_server', 10, 1),
    ('vsftpd', '', 'vsftpd', 'cpe:2.3:a:beasts:vsftpd', 'beasts', 'network_service', 10, 1),
    ('proftpd', '', 'proftpd', 'cpe:2.3:a:proftpd:proftpd', 'proftpd', 'network_service', 10, 1),
    ('postfix', '', 'postfix', 'cpe:2.3:a:wietse_venema:postfix', 'wietse_venema', 'network_service', 10, 1),
    ('exim', '', 'exim', 'cpe:2.3:a:exim:exim', 'exim', 'network_service', 10, 1),
    ('dovecot', '', 'dovecot', 'cpe:2.3:a:dovecot:dovecot', 'dovecot', 'network_service', 10, 1),
    ('dropbear', '', 'dropbear', 'cpe:2.3:a:matt_johnston:dropbear', 'matt_johnston', 'network_service', 10, 1),
    ('busybox', '', 'busybox', 'cpe:2.3:a:busybox:busybox', 'busybox', 'other', 10, 1);
