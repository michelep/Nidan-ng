# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Application settings loaded from environment/.env: database, JWT, LDAP, app metadata and
# external feed options.

from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    APP_NAME: str = "Nidan-ng"
    APP_VERSION: str = "0.0.6"
    APP_AUTHOR: str = 'Michele "o-zone@zerozone.it" Pinassi'
    APP_WEBSITE: str = "https://www.zerozone.it"
    APP_LICENSE: str = "GNU General Public License v3.0 (GPL-3.0)"
    DATABASE_URL: str = "mysql+pymysql://nidan:nidan_pass@127.0.0.1:3306/nidan?charset=utf8mb4"

    # Autenticazione e JWT
    AUTH_PROVIDER: str = "local"  # local | ldap
    JWT_SECRET_KEY: str = "change-me-in-production-use-a-long-random-secret"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    # Timeout massimo per un job di scansione in stato running
    SCAN_JOB_TIMEOUT_MINUTES: int = 60

    # Chiave Fernet opzionale per credenziali SNMP; fallback derivato da JWT_SECRET_KEY
    SNMP_ENCRYPTION_KEY: str = ""

    # Directory output artefatti Report Esecutivi (vuoto = backend/reports_output)
    REPORT_OUTPUT_DIR: str = ""




    # Logging applicativo (journald/stderr + file rotante opzionale in LOG_DIR)
    LOG_LEVEL: str = "INFO"
    LOG_ENABLE_FILE: bool = False
    LOG_FILE_NAME: str = "nidan-backend.log"
    LOG_ROTATE_MAX_BYTES: int = 20000000
    LOG_ROTATE_BACKUP_COUNT: int = 5

    # Database connection pool e timeout
    DB_POOL_SIZE: int = 5
    DB_MAX_OVERFLOW: int = 10
    DB_POOL_TIMEOUT: int = 30
    DB_POOL_RECYCLE_SECONDS: int = 1800
    DB_CONNECT_TIMEOUT_SECONDS: int = 10

    # Monitoring reliability: lease, concorrenza, failover agent
    MONITOR_POLL_SECONDS: int = 10
    MONITOR_BATCH_SIZE: int = 200
    MONITOR_MAX_CONCURRENCY: int = 16
    MONITOR_LEASE_SECONDS: int = 120
    MONITOR_RETRY_SECONDS: int = 15
    MONITOR_AGENT_POLL_LIMIT: int = 100
    MONITOR_AGENT_OFFLINE_SECONDS: int = 90
    MONITOR_AGENT_OVERDUE_SECONDS: int = 120
    MONITOR_AGENT_FAILOVER_ENABLED: bool = True
    MONITOR_AGENT_FAILOVER_ALERT_ENABLED: bool = True

    # Webhook e notifiche: code bounded, timeout e retry espliciti
    WEBHOOK_QUEUE_MAXSIZE: int = 500
    WEBHOOK_WORKERS: int = 4
    WEBHOOK_TIMEOUT_SECONDS: float = 5.0
    WEBHOOK_MAX_RETRIES: int = 1
    WEBHOOK_RETRY_BACKOFF_SECONDS: float = 1.0
    NOTIFICATION_QUEUE_MAXSIZE: int = 200
    NOTIFICATION_WORKERS: int = 2
    NOTIFICATION_HTTP_TIMEOUT_SECONDS: float = 10.0

    # Feed sync: batch commit enrichment host
    FEED_SYNC_HOST_BATCH_SIZE: int = 200

    # TLS/SSL certificate monitoring
    TLS_WARN_DAYS: int = 30
    TLS_CRIT_DAYS: int = 7
    TLS_TIMEOUT_SEC: float = 5.0
    TLS_CA_BUNDLE_PATH: str = ""
    TLS_HTTPS_PORTS: str = "443,8443,9443,4443,10443"
    TLS_EXCLUDED_HOST_IDS: str = ""
    TLS_EXCLUDED_PORTS: str = ""
    TLS_BATCH_SIZE: int = 100


    # GitHub update check (solo worker CLI; nessuna chiamata GitHub al login/web)
    UPDATE_CHECK_ENABLED: bool = True
    UPDATE_CHECK_REPO: str = "michelep/Nidan-ng"
    UPDATE_CHECK_CHANNEL: str = "stable"
    UPDATE_CHECK_TTL_HOURS: int = 24
    UPDATE_CHECK_TIMEOUT_SEC: float = 5.0
    GITHUB_TOKEN: str = ""

    # LLM Risk Analysis (configurazione infrastrutturale; nessun segreto in DB/UI/log)
    LLM_ENABLED: bool = False
    LLM_PROVIDER: str = "openwebui"
    LLM_ALLOW_EXTERNAL_ENDPOINTS: bool = False
    LLM_OPENWEBUI_BASE_URL: str = "http://127.0.0.1:3000/api"
    LLM_OPENWEBUI_MODEL: str = ""
    LLM_OPENWEBUI_API_KEY: str = ""
    LLM_GEMINI_ENDPOINT: str = "https://generativelanguage.googleapis.com/v1beta"
    LLM_GEMINI_MODEL: str = "gemini-2.0-flash"
    LLM_GEMINI_API_KEY: str = ""
    LLM_CLAUDE_ENDPOINT: str = "https://api.anthropic.com/v1/messages"
    LLM_CLAUDE_MODEL: str = "claude-3-5-sonnet-latest"
    LLM_CLAUDE_API_KEY: str = ""
    LLM_TIMEOUT_SECONDS: float = 20.0
    LLM_CONNECT_TIMEOUT_SECONDS: float = 5.0
    LLM_MAX_CONTEXT_CHARS: int = 12000
    LLM_MAX_PORTS: int = 25
    LLM_MAX_CVES: int = 15
    LLM_BANNER_SNIPPET_LEN: int = 120
    LLM_MAX_OUTPUT_TOKENS: int = 800
    LLM_CACHE_TTL_HOURS: int = 24

    # SMTP globale e digest giornaliero
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_ENCRYPTION: str = "tls"
    SMTP_AUTH: bool = True
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_ADDRESS: str = ""
    SMTP_FROM_NAME: str = "Nidan-ng"
    SMTP_TIMEOUT: float = 10.0
    SMTP_VERIFY_TLS: bool = True
    SMTP_LOGO_PATH: str = ""
    APP_PUBLIC_URL: str = ""
    DIGEST_TEST_RATE_LIMIT_SECONDS: int = 300

    # Data Retention: telemetria, cache, soglie e guardrail backup
    RETENTION_TELEMETRY_CACHE_TTL_SECONDS: int = 120
    RETENTION_TOP_TABLES_LIMIT: int = 10
    RETENTION_DB_WARNING_GB: float = 50.0
    RETENTION_DB_CRITICAL_GB: float = 100.0
    RETENTION_DISK_WARNING_FREE_PERCENT: float = 15.0
    RETENTION_DISK_CRITICAL_FREE_PERCENT: float = 5.0
    RETENTION_DISK_WARNING_FREE_GB: float = 20.0
    RETENTION_DISK_CRITICAL_FREE_GB: float = 5.0
    RETENTION_BACKUP_IMPORT_MAX_GB: float = 5.0
    BACKUP_EXPORT_DIR: str = ""
    LOG_DIR: str = ""

    # LDAP / Active Directory
    LDAP_SERVER_URI: str = ""
    LDAP_BASE_DN: str = ""
    LDAP_USER_DN_TEMPLATE: str = "uid={username},ou=users,{base_dn}"
    LDAP_SEARCH_FILTER: str = "(|(uid={username})(sAMAccountName={username})(mail={username}))"
    LDAP_DEFAULT_ROLE: str = "viewer"
    LDAP_ADMIN_GROUP: str = ""
    LDAP_OPERATOR_GROUP: str = ""

    # Threat Intel (CVE / CWE Feed Sync)
    INTEL_SYNC_INTERVAL_SECONDS: int = 21600  # Almeno ogni 6 ore (max 21600s)
    INTEL_SYNC_LOOKBACK_HOURS: int = 24
    INTEL_SYNC_OVERLAP_MINUTES: int = 5
    NVD_API_BASE_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_API_KEY: str | None = None

    # Threat Intel (CVE / CWE / KEV Feed Sync)
    INTEL_SYNC_INTERVAL_SECONDS: int = 21600  # Almeno ogni 6 ore (max 21600s)
    INTEL_SYNC_LOOKBACK_HOURS: int = 24
    INTEL_SYNC_OVERLAP_MINUTES: int = 5
    NVD_API_BASE_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_API_KEY: str | None = None
    CISA_KEV_FEED_URL: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )

settings = Settings()
