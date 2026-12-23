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
    APP_VERSION: str = "0.0.4"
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
