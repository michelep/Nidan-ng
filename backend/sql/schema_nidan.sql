-- ============================================================================
-- Schema SQL MariaDB per Nidan-ng (allineato allo stato attuale del database)
--
-- Cosa fa questo script:
-- - Crea il database `nidan` (se non esistente) e seleziona charset/collation correnti.
-- - Definisce tutte le tabelle applicative: utenti/gruppi/ACL, reti, agenti,
--   pianificazioni, job di scansione, inventario host/porte/storico, eventi di rete,
--   tecnologie, CVE/CWE, vulnerabilità, change management, audit log, webhook,
--   monitoraggio attivo, notifiche, storico scansioni nuclei e migrazioni.
-- - Inizializza il gruppo `Admins` con accesso completo (read + write) su tutte le
--   funzionalità e inserisce le tecnologie di base monitorate.
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `nidan`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_general_ci;

USE `nidan`;


CREATE TABLE IF NOT EXISTS `users` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `username` varchar(120) NOT NULL,
  `email` varchar(255) NOT NULL,
  `auth_provider` enum('local','ldap') NOT NULL,
  `password_hash` varchar(255) DEFAULT NULL,
  `role` enum('admin','operator','viewer') NOT NULL,
  `language` varchar(8) NOT NULL DEFAULT 'en',
  `is_active` tinyint(1) NOT NULL,
  `last_login_at` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `username` (`username`),
  UNIQUE KEY `email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `contacts` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) DEFAULT NULL,
  `first_name` varchar(120) NOT NULL,
  `last_name` varchar(120) NOT NULL,
  `tax_code` varchar(16) NOT NULL,
  `email` varchar(255) NOT NULL,
  `notes` text DEFAULT NULL,
  `is_active` tinyint(1) NOT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `tax_code` (`tax_code`),
  KEY `user_id` (`user_id`),
  CONSTRAINT `contacts_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `contact_groups` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(120) NOT NULL,
  `description` text DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_contact_groups_name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `contact_group_members` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `group_id` int(11) NOT NULL,
  `contact_id` int(11) NOT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_contact_group_members` (`group_id`,`contact_id`),
  KEY `idx_contact_group_members_contact` (`contact_id`),
  CONSTRAINT `fk_contact_group_members_group` FOREIGN KEY (`group_id`) REFERENCES `contact_groups` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_contact_group_members_contact` FOREIGN KEY (`contact_id`) REFERENCES `contacts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `user_groups` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(120) NOT NULL,
  `description` text DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `user_group_members` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `group_id` int(11) NOT NULL,
  `member_type` enum('user','contact') NOT NULL,
  `user_id` int(11) DEFAULT NULL,
  `contact_id` int(11) DEFAULT NULL,
  `role_in_group` varchar(80) NOT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `group_id` (`group_id`),
  KEY `user_id` (`user_id`),
  KEY `contact_id` (`contact_id`),
  CONSTRAINT `user_group_members_ibfk_1` FOREIGN KEY (`group_id`) REFERENCES `user_groups` (`id`) ON DELETE CASCADE,
  CONSTRAINT `user_group_members_ibfk_2` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE,
  CONSTRAINT `user_group_members_ibfk_3` FOREIGN KEY (`contact_id`) REFERENCES `contacts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `group_acl_rules` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `group_id` int(11) NOT NULL,
  `feature` varchar(64) NOT NULL,
  `can_read` tinyint(1) NOT NULL,
  `can_write` tinyint(1) NOT NULL,
  `updated_by` int(11) DEFAULT NULL,
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_group_acl_feature` (`group_id`,`feature`),
  KEY `updated_by` (`updated_by`),
  CONSTRAINT `group_acl_rules_ibfk_1` FOREIGN KEY (`group_id`) REFERENCES `user_groups` (`id`) ON DELETE CASCADE,
  CONSTRAINT `group_acl_rules_ibfk_2` FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `sites` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `code` varchar(64) DEFAULT NULL,
  `parent_site_id` int(11) DEFAULT NULL,
  `description` text DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_sites_name` (`name`),
  KEY `idx_sites_parent` (`parent_site_id`),
  CONSTRAINT `sites_ibfk_1` FOREIGN KEY (`parent_site_id`) REFERENCES `sites` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `ack_policies` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `ack_criticalities_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`ack_criticalities_json`)),
  `override_high_severity` tinyint(1) NOT NULL DEFAULT 1,
  `bulk_spike_threshold` int(11) NOT NULL DEFAULT 5,
  `is_default` tinyint(1) NOT NULL DEFAULT 0,
  `site_id` int(11) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_ack_policies_name` (`name`),
  KEY `idx_ack_policies_default` (`is_default`),
  KEY `idx_ack_policies_site` (`site_id`),
  CONSTRAINT `ack_policies_ibfk_1` FOREIGN KEY (`site_id`) REFERENCES `sites` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `scan_networks` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `site_id` int(11) DEFAULT NULL,
  `vlan_id` int(11) DEFAULT NULL,
  `default_criticality` enum('critical','important','relevant','normal','negligible') NOT NULL DEFAULT 'normal',
  `cidr` varchar(64) NOT NULL,
  `description` text DEFAULT NULL,
  `is_active` tinyint(1) NOT NULL,
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`),
  KEY `created_by` (`created_by`),
  KEY `idx_scan_networks_site` (`site_id`),
  KEY `idx_scan_networks_cidr` (`cidr`),
  KEY `idx_scan_networks_site_name` (`site_id`,`name`),
  CONSTRAINT `scan_networks_ibfk_1` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE SET NULL,
  CONSTRAINT `scan_networks_ibfk_site` FOREIGN KEY (`site_id`) REFERENCES `sites` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `snmp_profiles` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `version` enum('v1','v2c','v3') NOT NULL DEFAULT 'v2c',
  `security_level` varchar(32) DEFAULT NULL,
  `username` varchar(120) DEFAULT NULL,
  `auth_protocol` varchar(32) DEFAULT NULL,
  `priv_protocol` varchar(32) DEFAULT NULL,
  `community_encrypted` text DEFAULT NULL,
  `auth_password_encrypted` text DEFAULT NULL,
  `priv_password_encrypted` text DEFAULT NULL,
  `port` int(11) NOT NULL DEFAULT 161,
  `timeout_seconds` decimal(5,2) NOT NULL DEFAULT 2.00,
  `retries` int(11) NOT NULL DEFAULT 1,
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_snmp_profiles_name` (`name`),
  KEY `idx_snmp_profiles_active` (`is_active`),
  CONSTRAINT `snmp_profiles_ibfk_created_by` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `scan_agents` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `token_hash` varchar(64) NOT NULL,
  `zone_label` varchar(120) DEFAULT NULL,
  `ip_address` varchar(45) DEFAULT NULL,
  `version` varchar(64) DEFAULT NULL,
  `capabilities` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`capabilities`)),
  `snmp_profile_id` int(11) DEFAULT NULL,
  `snmp_seed_ips` text DEFAULT NULL,
  `status` enum('online','offline','busy') NOT NULL,
  `is_active` tinyint(1) NOT NULL,
  `last_heartbeat` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`),
  UNIQUE KEY `token_hash` (`token_hash`),
  KEY `idx_scan_agents_snmp_profile` (`snmp_profile_id`),
  CONSTRAINT `fk_scan_agents_snmp_profile` FOREIGN KEY (`snmp_profile_id`) REFERENCES `snmp_profiles` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `scan_agent_networks` (
  `agent_id` int(11) NOT NULL,
  `network_id` int(11) NOT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`agent_id`,`network_id`),
  KEY `idx_scan_agent_networks_network` (`network_id`),
  CONSTRAINT `fk_scan_agent_networks_agent` FOREIGN KEY (`agent_id`) REFERENCES `scan_agents` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_scan_agent_networks_network` FOREIGN KEY (`network_id`) REFERENCES `scan_networks` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `scan_schedules` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `network_id` int(11) NOT NULL,
  `name` varchar(150) NOT NULL,
  `scan_type` enum('tcp','udp','both') NOT NULL,
  `scan_mode` enum('quick','standard','deep','banner_only') NOT NULL,
  `tcp_ports_spec` varchar(512) NOT NULL,
  `udp_ports_spec` varchar(512) NOT NULL,
  `timeout_seconds` decimal(4,2) NOT NULL,
  `concurrency` int(11) NOT NULL,
  `schedule_type` enum('manual','interval','cron') NOT NULL,
  `interval_minutes` int(11) DEFAULT NULL,
  `cron_expr` varchar(100) DEFAULT NULL,
  `is_enabled` tinyint(1) NOT NULL,
  `last_run_at` datetime DEFAULT NULL,
  `next_run_at` datetime DEFAULT NULL,
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `network_id` (`network_id`),
  KEY `created_by` (`created_by`),
  CONSTRAINT `scan_schedules_ibfk_1` FOREIGN KEY (`network_id`) REFERENCES `scan_networks` (`id`) ON DELETE CASCADE,
  CONSTRAINT `scan_schedules_ibfk_2` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `scan_jobs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `network_id` int(11) DEFAULT NULL,
  `schedule_id` int(11) DEFAULT NULL,
  `agent_id` int(11) DEFAULT NULL,
  `agent_name` varchar(150) DEFAULT NULL,
  `requested_by` int(11) DEFAULT NULL,
  `targets` text NOT NULL,
  `scan_type` enum('tcp','udp','both') NOT NULL,
  `scan_mode` enum('quick','standard','deep','banner_only') NOT NULL,
  `status` enum('queued','running','completed','failed') NOT NULL,
  `started_at` datetime DEFAULT NULL,
  `finished_at` datetime DEFAULT NULL,
  `result_payload` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`result_payload`)),
  `error_message` text DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `network_id` (`network_id`),
  KEY `schedule_id` (`schedule_id`),
  KEY `agent_id` (`agent_id`),
  KEY `requested_by` (`requested_by`),
  CONSTRAINT `scan_jobs_ibfk_1` FOREIGN KEY (`network_id`) REFERENCES `scan_networks` (`id`) ON DELETE SET NULL,
  CONSTRAINT `scan_jobs_ibfk_2` FOREIGN KEY (`schedule_id`) REFERENCES `scan_schedules` (`id`) ON DELETE SET NULL,
  CONSTRAINT `scan_jobs_ibfk_3` FOREIGN KEY (`agent_id`) REFERENCES `scan_agents` (`id`) ON DELETE SET NULL,
  CONSTRAINT `scan_jobs_ibfk_4` FOREIGN KEY (`requested_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `hosts` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `ip_address` varchar(45) NOT NULL,
  `site_id` int(11) DEFAULT NULL,
  `network_id` int(11) DEFAULT NULL,
  `device_role` varchar(64) DEFAULT NULL,
  `mac_address` varchar(17) DEFAULT NULL,
  `mac_norm` varchar(12) DEFAULT NULL,
  `fingerprint` varchar(80) DEFAULT NULL,
  `hostname` varchar(255) DEFAULT NULL,
  `os_guess` varchar(255) DEFAULT NULL,
  `status` enum('up','down','unknown') NOT NULL,
  `criticality` enum('critical','important','relevant','normal','negligible') NOT NULL DEFAULT 'normal',
  `vuln_scan_enabled` tinyint(1) NOT NULL DEFAULT 0,
  `risk_level` enum('critical','danger','warning','normal') NOT NULL DEFAULT 'normal',
  `first_seen_at` datetime NOT NULL DEFAULT current_timestamp(),
  `last_seen_at` datetime NOT NULL DEFAULT current_timestamp(),
  `last_scanned_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `ip_address` (`ip_address`),
  KEY `idx_hosts_fingerprint` (`fingerprint`),
  KEY `idx_hosts_mac_norm` (`mac_norm`),
  KEY `idx_hosts_status_criticality` (`status`,`criticality`),
  KEY `idx_hosts_site_status` (`site_id`,`status`),
  KEY `idx_hosts_network_id` (`network_id`),
  CONSTRAINT `hosts_ibfk_site` FOREIGN KEY (`site_id`) REFERENCES `sites` (`id`) ON DELETE SET NULL,
  CONSTRAINT `hosts_ibfk_network` FOREIGN KEY (`network_id`) REFERENCES `scan_networks` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `topology_edges` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `source_host_id` int(11) NOT NULL,
  `target_host_id` int(11) DEFAULT NULL,
  `protocol` enum('lldp','cdp','manual','fdb') NOT NULL,
  `local_if` varchar(120) DEFAULT NULL,
  `remote_sys_name` varchar(255) DEFAULT NULL,
  `remote_chassis_id` varchar(120) DEFAULT NULL,
  `remote_port` varchar(120) DEFAULT NULL,
  `agent_id` int(11) DEFAULT NULL,
  `stale_count` int(11) NOT NULL DEFAULT 0,
  `first_seen_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `last_seen_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`id`),
  KEY `idx_topology_edges_source` (`source_host_id`,`protocol`),
  KEY `idx_topology_edges_target` (`target_host_id`),
  KEY `idx_topology_edges_last_seen` (`last_seen_at`),
  CONSTRAINT `topology_edges_ibfk_source` FOREIGN KEY (`source_host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `topology_edges_ibfk_target` FOREIGN KEY (`target_host_id`) REFERENCES `hosts` (`id`) ON DELETE SET NULL,
  CONSTRAINT `topology_edges_ibfk_agent` FOREIGN KEY (`agent_id`) REFERENCES `scan_agents` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `tags` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(80) NOT NULL,
  `color` varchar(16) DEFAULT NULL,
  `description` varchar(255) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `host_tags` (
  `host_id` int(11) NOT NULL,
  `tag_id` int(11) NOT NULL,
  `assigned_by` int(11) DEFAULT NULL,
  `assigned_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`host_id`,`tag_id`),
  KEY `tag_id` (`tag_id`),
  KEY `assigned_by` (`assigned_by`),
  CONSTRAINT `host_tags_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_tags_ibfk_2` FOREIGN KEY (`tag_id`) REFERENCES `tags` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_tags_ibfk_3` FOREIGN KEY (`assigned_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `host_assignments` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `assignment_kind` enum('user','contact','group') NOT NULL,
  `user_id` int(11) DEFAULT NULL,
  `contact_id` int(11) DEFAULT NULL,
  `group_id` int(11) DEFAULT NULL,
  `responsibility` enum('technical','administrative','assignee') NOT NULL,
  `notes` varchar(500) DEFAULT NULL,
  `assigned_by` int(11) DEFAULT NULL,
  `assigned_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `host_id` (`host_id`),
  KEY `user_id` (`user_id`),
  KEY `contact_id` (`contact_id`),
  KEY `group_id` (`group_id`),
  KEY `assigned_by` (`assigned_by`),
  CONSTRAINT `host_assignments_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_assignments_ibfk_2` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_assignments_ibfk_3` FOREIGN KEY (`contact_id`) REFERENCES `contacts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_assignments_ibfk_4` FOREIGN KEY (`group_id`) REFERENCES `user_groups` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_assignments_ibfk_5` FOREIGN KEY (`assigned_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `host_notes` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `user_id` int(11) DEFAULT NULL,
  `author_name` varchar(150) DEFAULT NULL,
  `note` text NOT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`id`),
  KEY `idx_host_notes_host_time` (`host_id`,`created_at`),
  CONSTRAINT `host_notes_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_notes_ibfk_2` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `ports` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `port_number` int(11) NOT NULL,
  `protocol` enum('tcp','udp') NOT NULL,
  `state` enum('open','closed','filtered','open_filtered') NOT NULL,
  `service_name` varchar(120) DEFAULT NULL,
  `daemon_name` varchar(120) DEFAULT NULL,
  `daemon_version` varchar(100) DEFAULT NULL,
  `banner_raw` text DEFAULT NULL,
  `first_seen_at` datetime NOT NULL DEFAULT current_timestamp(),
  `last_seen_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_ports_host_port_proto` (`host_id`,`port_number`,`protocol`),
  CONSTRAINT `ports_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `port_history` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `port_id` int(11) DEFAULT NULL,
  `scan_job_id` int(11) DEFAULT NULL,
  `port_number` int(11) NOT NULL,
  `protocol` enum('tcp','udp') NOT NULL,
  `event_type` enum('opened','closed','banner_changed','daemon_changed','observed') NOT NULL,
  `state` enum('open','closed','filtered','open_filtered') NOT NULL,
  `service_name` varchar(120) DEFAULT NULL,
  `daemon_name` varchar(120) DEFAULT NULL,
  `daemon_version` varchar(100) DEFAULT NULL,
  `banner_hash` varchar(64) DEFAULT NULL,
  `banner_raw` text DEFAULT NULL,
  `observed_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `host_id` (`host_id`),
  KEY `port_id` (`port_id`),
  KEY `scan_job_id` (`scan_job_id`),
  KEY `idx_port_history_observed_at` (`observed_at`),
  CONSTRAINT `port_history_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `port_history_ibfk_2` FOREIGN KEY (`port_id`) REFERENCES `ports` (`id`) ON DELETE SET NULL,
  CONSTRAINT `port_history_ibfk_3` FOREIGN KEY (`scan_job_id`) REFERENCES `scan_jobs` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `network_change_events` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `scan_job_id` int(11) DEFAULT NULL,
  `network_id` int(11) DEFAULT NULL,
  `host_id` int(11) DEFAULT NULL,
  `port_id` int(11) DEFAULT NULL,
  `event_type` enum('host_discovered','host_up','host_down','host_removed','service_discovered','service_closed','service_changed','vulnerability_discovered','monitor_notification','nuclei_scan') NOT NULL,
  `severity` enum('info','low','medium','high','critical') NOT NULL DEFAULT 'info',
  `requires_ack` tinyint(1) NOT NULL DEFAULT 0,
  `ip_address` varchar(45) NOT NULL,
  `port_number` int(11) DEFAULT NULL,
  `protocol` enum('tcp','udp') DEFAULT NULL,
  `summary` varchar(255) NOT NULL,
  `details_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`details_json`)),
  `acknowledged` tinyint(1) NOT NULL,
  `acknowledged_by` int(11) DEFAULT NULL,
  `acknowledged_at` datetime DEFAULT NULL,
  `detected_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `scan_job_id` (`scan_job_id`),
  KEY `network_id` (`network_id`),
  KEY `host_id` (`host_id`),
  KEY `port_id` (`port_id`),
  KEY `acknowledged_by` (`acknowledged_by`),
  KEY `idx_nce_ack_requires` (`acknowledged`,`requires_ack`,`detected_at`),
  CONSTRAINT `network_change_events_ibfk_1` FOREIGN KEY (`scan_job_id`) REFERENCES `scan_jobs` (`id`) ON DELETE SET NULL,
  CONSTRAINT `network_change_events_ibfk_2` FOREIGN KEY (`network_id`) REFERENCES `scan_networks` (`id`) ON DELETE SET NULL,
  CONSTRAINT `network_change_events_ibfk_3` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `network_change_events_ibfk_4` FOREIGN KEY (`port_id`) REFERENCES `ports` (`id`) ON DELETE SET NULL,
  CONSTRAINT `network_change_events_ibfk_5` FOREIGN KEY (`acknowledged_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `technologies` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(120) NOT NULL,
  `tech_key` varchar(120) DEFAULT NULL,
  `vendor` varchar(120) DEFAULT NULL,
  `category` enum('os','web_server','database','runtime','network_service','other') NOT NULL,
  `cpe_prefix` varchar(255) DEFAULT NULL,
  `is_tracked` tinyint(1) NOT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_technologies_name_vendor` (`name`,`vendor`),
  KEY `idx_technologies_tech_key` (`tech_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `tech_aliases` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `tech_key` varchar(120) NOT NULL,
  `alias` varchar(128) NOT NULL DEFAULT '',
  `regex` varchar(255) NOT NULL DEFAULT '',
  `cpe_prefix` varchar(255) DEFAULT NULL,
  `vendor` varchar(120) DEFAULT NULL,
  `category` varchar(32) NOT NULL DEFAULT 'other',
  `priority` int(11) NOT NULL DEFAULT 100,
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_tech_aliases_key_alias_regex` (`tech_key`,`alias`,`regex`),
  KEY `idx_tech_aliases_key` (`tech_key`),
  KEY `idx_tech_aliases_active` (`is_active`,`priority`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `host_cve_matches` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `cve_id` varchar(32) NOT NULL,
  `tech_key` varchar(120) NOT NULL,
  `port_id` int(11) DEFAULT NULL,
  `port` int(11) DEFAULT NULL,
  `proto` varchar(8) DEFAULT NULL,
  `version_norm` varchar(100) DEFAULT NULL,
  `distro_tag` varchar(64) DEFAULT NULL,
  `match_type` varchar(32) NOT NULL DEFAULT 'version_range',
  `confidence` varchar(20) NOT NULL DEFAULT 'medium',
  `is_kev` tinyint(1) NOT NULL DEFAULT 0,
  `status` varchar(32) NOT NULL DEFAULT 'matched',
  `matched_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`id`),
  KEY `idx_host_cve_matches_host` (`host_id`,`status`),
  KEY `idx_host_cve_matches_host_port` (`host_id`,`port_id`),
  KEY `idx_host_cve_matches_cve` (`cve_id`),
  KEY `idx_host_cve_matches_tech_key` (`tech_key`),
  KEY `idx_host_cve_matches_kev` (`is_kev`,`status`),
  CONSTRAINT `fk_host_cve_matches_host` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_host_cve_matches_port` FOREIGN KEY (`port_id`) REFERENCES `ports` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `host_technologies` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `port_id` int(11) DEFAULT NULL,
  `port` int(11) DEFAULT NULL,
  `proto` varchar(8) DEFAULT NULL,
  `technology_id` int(11) NOT NULL,
  `tech_key` varchar(120) DEFAULT NULL,
  `detected_version` varchar(100) DEFAULT NULL,
  `version_norm` varchar(100) DEFAULT NULL,
  `distro_tag` varchar(64) DEFAULT NULL,
  `source` enum('scanner_fingerprint','banner','enrichment_plugin','manual') NOT NULL,
  `confidence` enum('high','medium','low') NOT NULL,
  `first_seen_at` datetime NOT NULL DEFAULT current_timestamp(),
  `last_seen_at` datetime NOT NULL DEFAULT current_timestamp(),
  `last_seen` datetime(6) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_host_tech_port_version` (`host_id`,`technology_id`,`port_id`,`detected_version`),
  KEY `port_id` (`port_id`),
  KEY `technology_id` (`technology_id`),
  KEY `idx_host_technologies_tech_key` (`tech_key`),
  KEY `idx_host_technologies_host_port` (`host_id`,`port`,`proto`),
  CONSTRAINT `host_technologies_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_technologies_ibfk_2` FOREIGN KEY (`port_id`) REFERENCES `ports` (`id`) ON DELETE SET NULL,
  CONSTRAINT `host_technologies_ibfk_3` FOREIGN KEY (`technology_id`) REFERENCES `technologies` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `cwe_entries` (
  `cwe_id` varchar(20) NOT NULL,
  `name` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `url` varchar(512) DEFAULT NULL,
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`cwe_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `cve_entries` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `cve_id` varchar(32) NOT NULL,
  `summary` text NOT NULL,
  `cvss_v3_score` decimal(3,1) DEFAULT NULL,
  `cvss_v4_score` decimal(3,1) DEFAULT NULL,
  `severity` enum('none','low','medium','high','critical') NOT NULL,
  `published_at` datetime DEFAULT NULL,
  `modified_at` datetime DEFAULT NULL,
  `source_feed` varchar(64) NOT NULL,
  `is_kev` tinyint(1) NOT NULL DEFAULT 0,
  `kev_due_date` datetime DEFAULT NULL,
  `kev_ransomware` varchar(32) DEFAULT NULL,
  `raw_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`raw_json`)),
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `cve_id` (`cve_id`),
  KEY `idx_cve_entries_kev` (`is_kev`),
  KEY `idx_cve_entries_severity` (`severity`),
  KEY `idx_cve_entries_cvss_v3` (`cvss_v3_score`),
  KEY `idx_cve_entries_published` (`published_at`),
  KEY `idx_cve_entries_modified` (`modified_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `cve_cwe_links` (
  `cve_id` varchar(32) NOT NULL,
  `cwe_id` varchar(20) NOT NULL,
  PRIMARY KEY (`cve_id`,`cwe_id`),
  KEY `cwe_id` (`cwe_id`),
  CONSTRAINT `cve_cwe_links_ibfk_1` FOREIGN KEY (`cve_id`) REFERENCES `cve_entries` (`cve_id`) ON DELETE CASCADE,
  CONSTRAINT `cve_cwe_links_ibfk_2` FOREIGN KEY (`cwe_id`) REFERENCES `cwe_entries` (`cwe_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `cve_affected_technologies` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `cve_id` varchar(32) NOT NULL,
  `technology_id` int(11) NOT NULL,
  `version_start_including` varchar(100) DEFAULT NULL,
  `version_start_excluding` varchar(100) DEFAULT NULL,
  `version_end_including` varchar(100) DEFAULT NULL,
  `version_end_excluding` varchar(100) DEFAULT NULL,
  `is_vulnerable` tinyint(1) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `cve_id` (`cve_id`),
  KEY `technology_id` (`technology_id`),
  CONSTRAINT `cve_affected_technologies_ibfk_1` FOREIGN KEY (`cve_id`) REFERENCES `cve_entries` (`cve_id`) ON DELETE CASCADE,
  CONSTRAINT `cve_affected_technologies_ibfk_2` FOREIGN KEY (`technology_id`) REFERENCES `technologies` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `vulnerabilities` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `cve_id` varchar(32) DEFAULT NULL,
  `external_ref` varchar(128) DEFAULT NULL,
  `title` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `severity` enum('none','low','medium','high','critical') NOT NULL,
  `cvss_score` decimal(3,1) DEFAULT NULL,
  `remediation` text DEFAULT NULL,
  `reference_url` varchar(512) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `cve_id` (`cve_id`),
  CONSTRAINT `vulnerabilities_ibfk_1` FOREIGN KEY (`cve_id`) REFERENCES `cve_entries` (`cve_id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `host_vulnerabilities` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `port_id` int(11) DEFAULT NULL,
  `vulnerability_id` int(11) NOT NULL,
  `source` enum('cve_matcher','enrichment_plugin','scanner','manual') NOT NULL,
  `status` enum('open','mitigated','accepted_risk','false_positive','closed') NOT NULL,
  `evidence` text DEFAULT NULL,
  `notes` text DEFAULT NULL,
  `first_detected_at` datetime NOT NULL DEFAULT current_timestamp(),
  `last_seen_at` datetime NOT NULL DEFAULT current_timestamp(),
  `resolved_at` datetime DEFAULT NULL,
  `updated_by` int(11) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `host_id` (`host_id`),
  KEY `port_id` (`port_id`),
  KEY `vulnerability_id` (`vulnerability_id`),
  KEY `updated_by` (`updated_by`),
  CONSTRAINT `host_vulnerabilities_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_vulnerabilities_ibfk_2` FOREIGN KEY (`port_id`) REFERENCES `ports` (`id`) ON DELETE SET NULL,
  CONSTRAINT `host_vulnerabilities_ibfk_3` FOREIGN KEY (`vulnerability_id`) REFERENCES `vulnerabilities` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_vulnerabilities_ibfk_4` FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `change_requests` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `code` varchar(64) NOT NULL,
  `title` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `change_type` enum('standard','normal','emergency') NOT NULL,
  `status` enum('draft','pending_approval','approved','in_progress','completed','rolled_back','rejected','cancelled') NOT NULL,
  `planned_start_at` datetime DEFAULT NULL,
  `planned_end_at` datetime DEFAULT NULL,
  `actual_start_at` datetime DEFAULT NULL,
  `actual_end_at` datetime DEFAULT NULL,
  `requested_by_user_id` int(11) DEFAULT NULL,
  `approved_by_user_id` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `code` (`code`),
  KEY `requested_by_user_id` (`requested_by_user_id`),
  KEY `approved_by_user_id` (`approved_by_user_id`),
  CONSTRAINT `change_requests_ibfk_1` FOREIGN KEY (`requested_by_user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL,
  CONSTRAINT `change_requests_ibfk_2` FOREIGN KEY (`approved_by_user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `change_host_links` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `change_id` int(11) NOT NULL,
  `host_id` int(11) NOT NULL,
  `expected_changes` text DEFAULT NULL,
  `drift_status` enum('pending','compliant','unexpected_drift','unverified') NOT NULL,
  `verified_at` datetime DEFAULT NULL,
  `notes` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_change_host` (`change_id`,`host_id`),
  KEY `host_id` (`host_id`),
  CONSTRAINT `change_host_links_ibfk_1` FOREIGN KEY (`change_id`) REFERENCES `change_requests` (`id`) ON DELETE CASCADE,
  CONSTRAINT `change_host_links_ibfk_2` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `maintenance_windows` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `reason` text DEFAULT NULL,
  `scope_type` enum('host','network','site','change_request','global') NOT NULL DEFAULT 'global',
  `scope_id` int(11) DEFAULT NULL,
  `change_request_id` int(11) DEFAULT NULL,
  `starts_at` datetime(6) NOT NULL,
  `ends_at` datetime(6) NOT NULL,
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `status` enum('scheduled','active','expired','cancelled') NOT NULL DEFAULT 'scheduled',
  `suppress_notifications` tinyint(1) NOT NULL DEFAULT 1,
  `suppress_ack_actionable` tinyint(1) NOT NULL DEFAULT 1,
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  KEY `idx_maintenance_windows_scope` (`scope_type`,`scope_id`,`starts_at`,`ends_at`),
  KEY `idx_maintenance_windows_time` (`starts_at`,`ends_at`),
  KEY `idx_maintenance_windows_active` (`is_active`,`status`,`starts_at`,`ends_at`),
  KEY `idx_maintenance_windows_change_request` (`change_request_id`),
  KEY `idx_maintenance_windows_created_by` (`created_by`),
  CONSTRAINT `fk_maintenance_windows_change_request` FOREIGN KEY (`change_request_id`) REFERENCES `change_requests` (`id`) ON DELETE SET NULL,
  CONSTRAINT `fk_maintenance_windows_user` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `action_logs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) DEFAULT NULL,
  `username` varchar(120) DEFAULT NULL,
  `action` varchar(100) NOT NULL,
  `entity_type` varchar(64) DEFAULT NULL,
  `entity_id` varchar(64) DEFAULT NULL,
  `description` varchar(500) NOT NULL,
  `metadata_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`metadata_json`)),
  `ip_address` varchar(45) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `user_id` (`user_id`),
  KEY `idx_action_logs_created_at` (`created_at`),
  CONSTRAINT `action_logs_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `webhook_endpoints` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `url` varchar(512) NOT NULL,
  `secret` varchar(255) DEFAULT NULL,
  `event_types` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`event_types`)),
  `is_active` tinyint(1) NOT NULL,
  `created_by` int(11) DEFAULT NULL,
  `last_status` varchar(32) DEFAULT NULL,
  `last_triggered_at` datetime DEFAULT NULL,
  `last_error` text DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`),
  KEY `created_by` (`created_by`),
  CONSTRAINT `webhook_endpoints_ibfk_1` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `notification_channels` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `channel_type` enum('mail','telegram','webhook') NOT NULL,
  `config` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`config`)),
  `allowed_criticalities_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`allowed_criticalities_json`)),
  `min_severity` enum('info','low','medium','high','critical') NOT NULL DEFAULT 'info',
  `include_high_sev_override` tinyint(1) DEFAULT NULL,
  `delivery_mode` enum('realtime','digest_15m','digest_1h') NOT NULL DEFAULT 'realtime',
  `is_active` tinyint(1) NOT NULL,
  `created_by` int(11) DEFAULT NULL,
  `last_status` varchar(32) DEFAULT NULL,
  `last_triggered_at` datetime DEFAULT NULL,
  `last_error` text DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`),
  KEY `created_by` (`created_by`),
  CONSTRAINT `notification_channels_ibfk_1` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `host_monitors` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `name` varchar(150) DEFAULT NULL,
  `monitor_type` enum('ping','tcp','http') NOT NULL,
  `port` int(11) DEFAULT NULL,
  `path` varchar(512) DEFAULT NULL,
  `use_tls` tinyint(1) NOT NULL,
  `is_enabled` tinyint(1) NOT NULL,
  `check_interval_seconds` int(11) NOT NULL,
  `timeout_seconds` decimal(5,2) NOT NULL,
  `failure_threshold` int(11) NOT NULL,
  `action_type` enum('none','webhook','notification') NOT NULL,
  `action_webhook_id` int(11) DEFAULT NULL,
  `action_notification_id` int(11) DEFAULT NULL,
  `agent_id` int(11) DEFAULT NULL,
  `last_status` enum('unknown','up','down') NOT NULL,
  `consecutive_failures` int(11) NOT NULL,
  `consecutive_successes` int(11) NOT NULL,
  `last_checked_at` datetime DEFAULT NULL,
  `last_success_at` datetime DEFAULT NULL,
  `last_failure_at` datetime DEFAULT NULL,
  `last_error` varchar(500) DEFAULT NULL,
  `next_check_at` datetime DEFAULT NULL,
  `locked_by` varchar(120) DEFAULT NULL,
  `locked_until` datetime(6) DEFAULT NULL,
  `lease_token` varchar(64) DEFAULT NULL,
  `last_result_token` varchar(64) DEFAULT NULL,
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `host_id` (`host_id`),
  KEY `action_webhook_id` (`action_webhook_id`),
  KEY `action_notification_id` (`action_notification_id`),
  KEY `agent_id` (`agent_id`),
  KEY `idx_host_monitors_due_agent` (`is_enabled`,`agent_id`,`next_check_at`),
  KEY `idx_host_monitors_due` (`is_enabled`,`next_check_at`),
  KEY `idx_host_monitors_lease` (`locked_until`),
  KEY `created_by` (`created_by`),
  CONSTRAINT `host_monitors_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_monitors_ibfk_2` FOREIGN KEY (`action_webhook_id`) REFERENCES `webhook_endpoints` (`id`) ON DELETE SET NULL,
  CONSTRAINT `host_monitors_ibfk_3` FOREIGN KEY (`action_notification_id`) REFERENCES `notification_channels` (`id`) ON DELETE SET NULL,
  CONSTRAINT `host_monitors_ibfk_4` FOREIGN KEY (`agent_id`) REFERENCES `scan_agents` (`id`) ON DELETE SET NULL,
  CONSTRAINT `host_monitors_ibfk_5` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `worker_heartbeats` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `worker_name` varchar(120) NOT NULL,
  `pid` int(11) DEFAULT NULL,
  `started_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `last_run_at` datetime(6) DEFAULT NULL,
  `last_ok_at` datetime(6) DEFAULT NULL,
  `last_error` text DEFAULT NULL,
  `processed_count` int(11) NOT NULL DEFAULT 0,
  `duration_ms` int(11) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_worker_heartbeats_worker_name` (`worker_name`),
  KEY `idx_worker_heartbeats_last_ok` (`last_ok_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `host_monitor_checks` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `monitor_id` int(11) NOT NULL,
  `host_id` int(11) NOT NULL,
  `checked_at` datetime NOT NULL DEFAULT current_timestamp(),
  `ok` tinyint(1) NOT NULL,
  `latency_ms` int(11) DEFAULT NULL,
  `detail` varchar(500) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_monitor_checks_monitor_time` (`monitor_id`,`checked_at`),
  KEY `idx_monitor_checks_host_time` (`host_id`,`checked_at`),
  KEY `idx_monitor_checks_checked_at` (`checked_at`),
  CONSTRAINT `host_monitor_checks_ibfk_1` FOREIGN KEY (`monitor_id`) REFERENCES `host_monitors` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_monitor_checks_ibfk_2` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `notification_history` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `channel_id` int(11) DEFAULT NULL,
  `channel_name` varchar(150) DEFAULT NULL,
  `channel_type` varchar(32) DEFAULT NULL,
  `monitor_id` int(11) DEFAULT NULL,
  `host_id` int(11) DEFAULT NULL,
  `subject` varchar(255) NOT NULL,
  `message` text DEFAULT NULL,
  `payload_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`payload_json`)),
  `success` tinyint(1) NOT NULL,
  `error` text DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `channel_id` (`channel_id`),
  KEY `monitor_id` (`monitor_id`),
  KEY `host_id` (`host_id`),
  KEY `idx_notification_history_created_at` (`created_at`),
  CONSTRAINT `notification_history_ibfk_1` FOREIGN KEY (`channel_id`) REFERENCES `notification_channels` (`id`) ON DELETE SET NULL,
  CONSTRAINT `notification_history_ibfk_2` FOREIGN KEY (`monitor_id`) REFERENCES `host_monitors` (`id`) ON DELETE SET NULL,
  CONSTRAINT `notification_history_ibfk_3` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `host_nuclei_scans` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `scan_job_id` int(11) DEFAULT NULL,
  `risk_level` enum('critical','danger','warning','normal') NOT NULL,
  `findings_count` int(11) NOT NULL,
  `critical_count` int(11) NOT NULL,
  `high_count` int(11) NOT NULL,
  `medium_count` int(11) NOT NULL,
  `low_count` int(11) NOT NULL,
  `info_count` int(11) NOT NULL,
  `findings_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`findings_json`)),
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `scan_job_id` (`scan_job_id`),
  KEY `idx_host_nuclei_scans_host_time` (`host_id`,`created_at`),
  CONSTRAINT `host_nuclei_scans_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `host_nuclei_scans_ibfk_2` FOREIGN KEY (`scan_job_id`) REFERENCES `scan_jobs` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `report_schedules` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `scope_type` enum('global','site','network') NOT NULL DEFAULT 'global',
  `scope_id` int(11) DEFAULT NULL,
  `time_range` varchar(16) NOT NULL DEFAULT '24h',
  `format` enum('html','pdf','json','csv') NOT NULL DEFAULT 'pdf',
  `language` varchar(8) NOT NULL DEFAULT 'en',
  `cadence` enum('manual','weekly','monthly','cron') NOT NULL DEFAULT 'manual',
  `cron_expr` varchar(100) DEFAULT NULL,
  `channel_id` int(11) DEFAULT NULL,
  `is_enabled` tinyint(1) NOT NULL DEFAULT 1,
  `last_run_at` datetime(6) DEFAULT NULL,
  `next_run_at` datetime(6) DEFAULT NULL,
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  KEY `idx_report_schedules_due` (`is_enabled`,`next_run_at`),
  KEY `idx_report_schedules_channel` (`channel_id`),
  CONSTRAINT `report_schedules_ibfk_channel` FOREIGN KEY (`channel_id`) REFERENCES `notification_channels` (`id`) ON DELETE SET NULL,
  CONSTRAINT `report_schedules_ibfk_user` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `executive_reports` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `scope_type` enum('global','site','network') NOT NULL DEFAULT 'global',
  `scope_id` int(11) DEFAULT NULL,
  `time_range` varchar(16) NOT NULL DEFAULT '24h',
  `format` enum('html','pdf','json','csv') NOT NULL DEFAULT 'html',
  `language` varchar(8) NOT NULL DEFAULT 'en',
  `status` enum('queued','running','completed','failed') NOT NULL DEFAULT 'queued',
  `summary_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`summary_json`)),
  `file_path` varchar(512) DEFAULT NULL,
  `error_message` text DEFAULT NULL,
  `requested_by` int(11) DEFAULT NULL,
  `schedule_id` int(11) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `started_at` datetime(6) DEFAULT NULL,
  `finished_at` datetime(6) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_executive_reports_status` (`status`,`created_at`),
  KEY `idx_executive_reports_scope` (`scope_type`,`scope_id`),
  KEY `idx_executive_reports_requested_by` (`requested_by`),
  KEY `idx_executive_reports_schedule` (`schedule_id`),
  CONSTRAINT `executive_reports_ibfk_user` FOREIGN KEY (`requested_by`) REFERENCES `users` (`id`) ON DELETE SET NULL,
  CONSTRAINT `executive_reports_ibfk_schedule` FOREIGN KEY (`schedule_id`) REFERENCES `report_schedules` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;


CREATE TABLE IF NOT EXISTS `retention_policies` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `dataset_key` varchar(64) NOT NULL,
  `raw_retention_days` int(11) NOT NULL,
  `rollup_retention_days` int(11) DEFAULT NULL,
  `mode` enum('delete','rollup_then_delete') NOT NULL DEFAULT 'delete',
  `batch_size` int(11) NOT NULL DEFAULT 5000,
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `last_run_at` datetime(6) DEFAULT NULL,
  `last_status` varchar(32) DEFAULT NULL,
  `last_deleted_rows` bigint(20) NOT NULL DEFAULT 0,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_retention_policies_dataset_key` (`dataset_key`),
  KEY `idx_retention_policies_enabled` (`enabled`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `retention_runs` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `started_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `finished_at` datetime(6) DEFAULT NULL,
  `status` enum('running','ok','partial','failed') NOT NULL DEFAULT 'running',
  `dry_run` tinyint(1) NOT NULL DEFAULT 0,
  `summary_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`summary_json`)),
  `error_message` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_retention_runs_started_at` (`started_at`),
  KEY `idx_retention_runs_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `monitor_checks_rollups` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `monitor_id` int(11) NOT NULL,
  `bucket_date` date NOT NULL,
  `checks_total` int(11) NOT NULL DEFAULT 0,
  `checks_ok` int(11) NOT NULL DEFAULT 0,
  `checks_failed` int(11) NOT NULL DEFAULT 0,
  `latency_samples` int(11) NOT NULL DEFAULT 0,
  `latency_sum_ms` bigint(20) NOT NULL DEFAULT 0,
  `latency_min_ms` int(11) DEFAULT NULL,
  `latency_max_ms` int(11) DEFAULT NULL,
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_monitor_checks_rollups_bucket` (`host_id`,`monitor_id`,`bucket_date`),
  KEY `idx_monitor_checks_rollups_bucket_date` (`bucket_date`),
  CONSTRAINT `monitor_checks_rollups_ibfk_host` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `monitor_checks_rollups_ibfk_monitor` FOREIGN KEY (`monitor_id`) REFERENCES `host_monitors` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `host_ai_assessments` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `provider` varchar(32) NOT NULL,
  `model` varchar(120) NOT NULL,
  `prompt_hash` varchar(64) NOT NULL,
  `result_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`result_json`)),
  `context_chars` int(11) NOT NULL DEFAULT 0,
  `estimated_tokens` int(11) NOT NULL DEFAULT 0,
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`id`),
  KEY `idx_host_ai_assessments_host_time` (`host_id`,`created_at`),
  KEY `idx_host_ai_assessments_prompt` (`host_id`,`provider`,`model`,`prompt_hash`,`created_at`),
  CONSTRAINT `fk_host_ai_assessments_host` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_host_ai_assessments_user` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `user_digest_preferences` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `enabled` tinyint(1) NOT NULL DEFAULT 0,
  `delivery_time` varchar(5) NOT NULL DEFAULT '08:00',
  `timezone` varchar(64) NOT NULL DEFAULT 'UTC',
  `channel` varchar(32) NOT NULL DEFAULT 'email',
  `min_severity` enum('info','low','medium','high','critical') NOT NULL DEFAULT 'medium',
  `only_actionable_unacked` tinyint(1) NOT NULL DEFAULT 0,
  `include_kev` tinyint(1) NOT NULL DEFAULT 1,
  `include_maintenance` tinyint(1) NOT NULL DEFAULT 1,
  `scope_mode` enum('all','critical','assigned') NOT NULL DEFAULT 'all',
  `skip_if_empty` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_user_digest_preferences_user` (`user_id`),
  CONSTRAINT `fk_user_digest_preferences_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `user_digest_deliveries` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `digest_date` date NOT NULL,
  `status` enum('sent','skipped','failed') NOT NULL DEFAULT 'skipped',
  `summary_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`summary_json`)),
  `error_message` text DEFAULT NULL,
  `sent_at` datetime(6) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_user_digest_deliveries_user_date` (`user_id`,`digest_date`),
  KEY `idx_user_digest_deliveries_user_created` (`user_id`,`created_at`),
  CONSTRAINT `fk_user_digest_deliveries_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `host_tls_certificates` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `port` int(11) NOT NULL,
  `sni_host` varchar(255) NOT NULL DEFAULT '',
  `subject_cn` varchar(255) DEFAULT NULL,
  `issuer_cn` varchar(255) DEFAULT NULL,
  `serial_sha256` varchar(64) DEFAULT NULL,
  `tls_version` varchar(32) DEFAULT NULL,
  `cipher_suite` varchar(128) DEFAULT NULL,
  `not_before` datetime(6) DEFAULT NULL,
  `not_after` datetime(6) DEFAULT NULL,
  `days_remaining` int(11) DEFAULT NULL,
  `is_self_signed` tinyint(1) NOT NULL DEFAULT 0,
  `is_chain_valid` tinyint(1) NOT NULL DEFAULT 0,
  `is_hostname_match` tinyint(1) NOT NULL DEFAULT 0,
  `status` enum('ok','warning','critical','expired','error') NOT NULL DEFAULT 'error',
  `last_error` text DEFAULT NULL,
  `checked_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_host_tls_certificates_endpoint` (`host_id`,`port`,`sni_host`),
  KEY `idx_host_tls_certificates_expiry` (`not_after`,`status`),
  KEY `idx_host_tls_certificates_status` (`status`),
  CONSTRAINT `fk_host_tls_certificates_host` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `host_scan_observations` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `scan_job_id` int(11) DEFAULT NULL,
  `observed_at` datetime(6) NOT NULL,
  `is_up` tinyint(1) NOT NULL DEFAULT 0,
  `open_ports_count` int(11) NOT NULL DEFAULT 0,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_host_scan_observations_job_host` (`scan_job_id`,`host_id`),
  KEY `idx_host_scan_observations_host_time` (`host_id`,`observed_at`),
  KEY `idx_host_scan_observations_time` (`observed_at`),
  CONSTRAINT `fk_host_scan_observations_host` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_host_scan_observations_job` FOREIGN KEY (`scan_job_id`) REFERENCES `scan_jobs` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `host_fingerprints` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `mac` varchar(17) DEFAULT NULL,
  `mac_norm` varchar(12) DEFAULT NULL,
  `is_mac_randomized` tinyint(1) NOT NULL DEFAULT 0,
  `fqdn_norm` varchar(255) DEFAULT NULL,
  `tls_sha256` varchar(64) DEFAULT NULL,
  `ssh_sha256` varchar(64) DEFAULT NULL,
  `snmp_id` varchar(255) DEFAULT NULL,
  `port_sig_hash` varchar(64) DEFAULT NULL,
  `fp_hash` varchar(64) DEFAULT NULL,
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_host_fingerprints_host` (`host_id`),
  KEY `idx_host_fingerprints_mac` (`mac`,`is_mac_randomized`),
  KEY `idx_host_fingerprints_mac_norm` (`mac_norm`),
  KEY `idx_host_fingerprints_fqdn` (`fqdn_norm`),
  KEY `idx_host_fingerprints_tls` (`tls_sha256`),
  KEY `idx_host_fingerprints_ssh` (`ssh_sha256`),
  KEY `idx_host_fingerprints_snmp` (`snmp_id`),
  KEY `idx_host_fingerprints_ports` (`port_sig_hash`),
  KEY `idx_host_fingerprints_fp_hash` (`fp_hash`),
  CONSTRAINT `fk_host_fingerprints_host` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `host_mac_history` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `mac` varchar(17) DEFAULT NULL,
  `mac_norm` varchar(12) NOT NULL,
  `is_randomized` tinyint(1) NOT NULL DEFAULT 0,
  `is_current` tinyint(1) NOT NULL DEFAULT 1,
  `first_seen` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `last_seen` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_host_mac_history_host_mac` (`host_id`,`mac_norm`),
  KEY `idx_host_mac_history_mac_norm` (`mac_norm`),
  KEY `idx_host_mac_history_host_current` (`host_id`,`is_current`),
  CONSTRAINT `fk_host_mac_history_host` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `host_ip_history` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `host_id` int(11) NOT NULL,
  `ip` varchar(45) NOT NULL,
  `first_seen` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `last_seen` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `is_current` tinyint(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_host_ip_history_host_ip` (`host_id`,`ip`),
  KEY `idx_host_ip_history_host_current` (`host_id`,`is_current`),
  KEY `idx_host_ip_history_ip_current` (`ip`,`is_current`),
  KEY `idx_host_ip_history_last_seen` (`last_seen`),
  CONSTRAINT `fk_host_ip_history_host` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `host_identity_candidates` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `source_host_id` int(11) DEFAULT NULL,
  `target_host_id` int(11) DEFAULT NULL,
  `score` int(11) NOT NULL DEFAULT 0,
  `reasons_json` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`reasons_json`)),
  `status` varchar(16) NOT NULL DEFAULT 'pending',
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `resolved_at` datetime(6) DEFAULT NULL,
  `resolved_by` int(11) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_host_identity_candidates_status` (`status`,`created_at`),
  KEY `idx_host_identity_candidates_source` (`source_host_id`,`status`),
  KEY `idx_host_identity_candidates_target` (`target_host_id`,`status`),
  CONSTRAINT `fk_host_identity_candidates_source` FOREIGN KEY (`source_host_id`) REFERENCES `hosts` (`id`) ON DELETE SET NULL,
  CONSTRAINT `fk_host_identity_candidates_target` FOREIGN KEY (`target_host_id`) REFERENCES `hosts` (`id`) ON DELETE SET NULL,
  CONSTRAINT `fk_host_identity_candidates_user` FOREIGN KEY (`resolved_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `system_update_checks` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `repo` varchar(120) NOT NULL,
  `channel` varchar(32) NOT NULL DEFAULT 'stable',
  `current_version` varchar(32) NOT NULL,
  `latest_version` varchar(32) DEFAULT NULL,
  `release_url` varchar(512) DEFAULT NULL,
  `etag` varchar(255) DEFAULT NULL,
  `status` varchar(32) NOT NULL DEFAULT 'unknown',
  `last_error` text DEFAULT NULL,
  `notified_version` varchar(32) DEFAULT NULL,
  `checked_at` datetime(6) DEFAULT NULL,
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_system_update_checks_repo_channel` (`repo`,`channel`),
  KEY `idx_system_update_checks_checked_at` (`checked_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `user_update_dismissals` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `dismissed_version` varchar(32) NOT NULL,
  `dismissed_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_user_update_dismissals_user_version` (`user_id`,`dismissed_version`),
  KEY `idx_user_update_dismissals_user` (`user_id`,`dismissed_at`),
  CONSTRAINT `fk_user_update_dismissals_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `schema_migrations` (
  `version` varchar(128) NOT NULL,
  `applied_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  PRIMARY KEY (`version`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


-- Policy ACK di default (mantiene compatibilità con l'installazione pulita)
INSERT INTO ack_policies (name, ack_criticalities_json, override_high_severity, bulk_spike_threshold, is_default)
SELECT 'Default', JSON_ARRAY('critical', 'important'), 1, 5, 1
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM ack_policies WHERE is_default = 1);

-- ----------------------------------------------------------------------------
-- 7. Seed Iniziale: Gruppo Admins, Regole ACL Complete e Tecnologie Base
-- ----------------------------------------------------------------------------

INSERT IGNORE INTO user_groups (name, description)
VALUES ('Admins', 'Amministratori con accesso completo in lettura e scrittura su tutte le funzionalità e configurazioni ACL');

INSERT IGNORE INTO user_group_members (group_id, member_type, user_id, role_in_group)
SELECT g.id, 'user', u.id, 'admin'
FROM user_groups g
CROSS JOIN users u
WHERE g.name = 'Admins' AND u.role = 'admin';

INSERT INTO group_acl_rules (group_id, feature, can_read, can_write)
SELECT g.id, f.feature, 1, 1
FROM user_groups g
CROSS JOIN (
    SELECT 'dashboard' AS feature UNION ALL
    SELECT 'network_map' UNION ALL
    SELECT 'reports' UNION ALL
    SELECT 'networks' UNION ALL
    SELECT 'schedules' UNION ALL
    SELECT 'agents' UNION ALL
    SELECT 'hosts' UNION ALL
    SELECT 'contacts_groups' UNION ALL
    SELECT 'vulnerabilities' UNION ALL
    SELECT 'changes' UNION ALL
    SELECT 'maintenance' UNION ALL
    SELECT 'intel' UNION ALL
    SELECT 'logs' UNION ALL
    SELECT 'webhooks' UNION ALL
    SELECT 'monitoring' UNION ALL
    SELECT 'notifications' UNION ALL
    SELECT 'users' UNION ALL
    SELECT 'retention' UNION ALL
    SELECT 'llm' UNION ALL
    SELECT 'updates'
) f
WHERE g.name = 'Admins'
ON DUPLICATE KEY UPDATE can_read = 1, can_write = 1;

-- Policy di retention dati predefinite
INSERT IGNORE INTO retention_policies
    (dataset_key, raw_retention_days, rollup_retention_days, mode, batch_size, enabled)
VALUES
    ('monitor_checks', 30, 180, 'rollup_then_delete', 5000, 1),
    ('port_history', 90, NULL, 'delete', 5000, 1),
    ('action_logs', 365, NULL, 'delete', 5000, 1),
    ('notification_history', 90, NULL, 'delete', 5000, 1);

INSERT IGNORE INTO technologies (name, vendor, category, is_tracked)
VALUES
    ('openssh', 'openbsd', 'network_service', 1),
    ('nginx', 'nginx', 'web_server', 1),
    ('apache', 'apache', 'web_server', 1),
    ('mysql', 'oracle', 'database', 1),
    ('mariadb', 'mariadb', 'database', 1),
    ('postgresql', 'postgresql', 'database', 1),
    ('redis', 'redis', 'database', 1),
    ('php', 'php', 'runtime', 1);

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
