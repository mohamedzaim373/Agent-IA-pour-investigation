"""Configuration centrale, lue depuis l'environnement (et un fichier .env optionnel).

Les secrets (clés d'API, mots de passe) ne sont lus qu'ici et ne sont transmis
qu'aux connecteurs, via la passerelle. Ils ne sont jamais exposés au LLM (GP-06).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

try:  # python-dotenv est optionnel
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None

ROOT_DIR = Path(__file__).resolve().parent.parent

if load_dotenv is not None:
    load_dotenv(ROOT_DIR / ".env", override=False)


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "oui", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    try:
        return int(raw) if raw not in (None, "") else default
    except ValueError:
        return default


def _path(name: str, default: Path) -> Path:
    raw = _env(name)
    path = Path(raw) if raw else default
    return path if path.is_absolute() else ROOT_DIR / path


@dataclass(frozen=True)
class Settings:
    # --- LLM (ENF-07 : changement de modèle par configuration) ---
    llm_provider: str = "groq"  # groq | ollama | offline (sans clé GROQ_API_KEY : règles hors ligne)
    groq_api_key: str = field(default="", repr=False)
    groq_model: str = "llama-3.3-70b-versatile"
    groq_base_url: str = "https://api.groq.com/openai/v1"
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:7b-instruct"
    llm_temperature: float = 0.0
    llm_timeout_s: int = 120

    # --- Sources de données ---
    backend: str = "simulation"  # simulation | live
    wazuh_indexer_url: str = "https://192.168.56.30:9200"
    wazuh_user: str = "admin"
    wazuh_password: str = field(default="", repr=False)
    wazuh_verify_tls: bool = False
    misp_url: str = "https://localhost:8443"
    misp_key: str = field(default="", repr=False)
    misp_verify_tls: bool = False
    virustotal_api_key: str = field(default="", repr=False)
    abuseipdb_api_key: str = field(default="", repr=False)
    ti_cache_ttl_s: int = 86400

    # --- Stockage ---
    db_url: str = ""
    data_dir: Path = ROOT_DIR / "investigation_lab" / "data"
    runs_dir: Path = ROOT_DIR / "investigation_lab" / "runs"

    # --- Politique et identité ---
    policy_path: Path = ROOT_DIR / "config" / "policy.yaml"
    analysts_path: Path = ROOT_DIR / "config" / "analysts.yaml"
    pseudonym_secret: str = field(default="", repr=False)

    # --- RAG ATT&CK ---
    attack_kb_path: Path = ROOT_DIR / "rag" / "data" / "attack_kb.json.gz"
    embedder: str = "tfidf"  # tfidf | sbert
    sbert_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    vector_store: str = "memory"  # memory | chroma

    # --- Base de connaissances (RAG hybride Qdrant) et TI structurée ---
    kb_enabled: bool = True
    kb_auto_index: bool = True            # construit l'index Qdrant au démarrage du service s'il manque
    kb_qdrant_path: str = str(ROOT_DIR / "investigation_lab" / "data" / "qdrant")  # mode embarqué ; ":memory:" pour les tests
    kb_qdrant_url: str = ""               # mode serveur (ex. http://qdrant:6333)
    kb_qdrant_api_key: str = field(default="", repr=False)
    kb_embedding_model: str = "BAAI/bge-small-en-v1.5"   # ou « lsa » (sans téléchargement)
    kb_reranker_model: str = "Xenova/ms-marco-MiniLM-L-6-v2"  # ou « lexical »
    kb_models_dir: str = str(ROOT_DIR / ".cache" / "fastembed")
    kb_corpus_dir: str = str(ROOT_DIR / "knowledge" / "corpus")
    kb_nvd_online: bool = True            # API NVD pour les CVE absentes de l'instantané (identifiants publics)
    nvd_api_key: str = field(default="", repr=False)
    abusech_auth_key: str = field(default="", repr=False)  # URLhaus, ThreatFox, MalwareBazaar

    # --- Intégration Wazuh -> API ---
    webhook_token: str = field(default="", repr=False)
    webhook_analyst: str = "soc-duty"

    # --- Chaîne automatique : alertes -> incidents corrélés -> investigation -> ticket ---
    pipeline_enabled: bool = True
    pipeline_min_level: int = 5          # niveau Wazuh minimal pour ouvrir un incident
    pipeline_window_min: int = 30        # fenêtre de corrélation (minutes, horodatage des alertes)
    pipeline_quiet_s: int = 45           # investigation lancée après ce délai sans nouvelle alerte
    pipeline_max_hold_s: int = 300       # ... ou au plus tard ce délai après la première alerte
    pipeline_urgent_level: int = 12      # au-delà : délai de regroupement réduit à 10 s
    pipeline_poll_s: int = 30            # BACKEND=live : lecture périodique de wazuh-alerts-* (0 = désactivé)
    pipeline_max_parallel: int = 2       # investigations simultanées (quota du LLM)
    simulation_seed_queue: bool = False  # True : file pré-remplie avec les alertes du laboratoire (tests, démonstration manuelle)
    objective_duration_s: int = 600      # objectif de durée d'une investigation (ENF-02 : < 10 min)
    pipeline_autonomy: str = "N2"        # N2 : lectures internes + TI externe sous liste blanche, sans attente

    # --- Ticketing (un ticket par incident investigué) ---
    ticketing: str = "internal"          # internal | glpi
    glpi_url: str = ""                   # ex. http://192.168.56.50/glpi (API REST : <url>/apirest.php)
    glpi_app_token: str = field(default="", repr=False)
    glpi_user_token: str = field(default="", repr=False)
    glpi_verify_tls: bool = True
    glpi_entity_id: int = 0
    glpi_category_id: int = 0            # catégorie ITIL « Incident de sécurité » (0 = aucune)
    glpi_requester_group_id: int = 0     # groupe technicien assigné (0 = aucun)
    soc_app_url: str = "http://localhost:8000"  # liens vers le tableau de bord dans les tickets

    # --- Authentification de l'interface et de l'API ---
    # token : jetons délivrés par scripts.create_token ; keycloak : OpenID Connect (Keycloak) ;
    # mixed : les deux (jetons pour les scripts, Keycloak pour les analystes).
    auth_mode: str = "keycloak"
    keycloak_url: str = ""            # adresse publique (navigateur, émetteur des jetons)
    keycloak_internal_url: str = ""   # adresse vue par le service (JWKS) ; défaut : keycloak_url
    keycloak_realm: str = "soc"
    keycloak_client_id: str = "soc-investigator"
    keycloak_audience: str = ""       # défaut : keycloak_client_id
    keycloak_verify_tls: bool = True
    cookie_secure: bool = False       # cookies de session « Secure » (HTTPS)

    @property
    def keycloak_issuer(self) -> str:
        return f"{self.keycloak_url.rstrip('/')}/realms/{self.keycloak_realm}"

    @property
    def effective_llm(self) -> str:
        """Fournisseur réellement utilisé : sans clé Groq, l'agent bascule sur le modèle à règles."""
        if self.llm_provider == "groq" and not self.groq_api_key:
            return "offline"
        return self.llm_provider

    @property
    def keycloak_token_url(self) -> str:
        base = (self.keycloak_internal_url or self.keycloak_url).rstrip("/")
        return f"{base}/realms/{self.keycloak_realm}/protocol/openid-connect/token"

    @property
    def keycloak_logout_url(self) -> str:
        base = (self.keycloak_internal_url or self.keycloak_url).rstrip("/")
        return f"{base}/realms/{self.keycloak_realm}/protocol/openid-connect/logout"

    @property
    def keycloak_jwks_url(self) -> str:
        base = (self.keycloak_internal_url or self.keycloak_url).rstrip("/")
        return f"{base}/realms/{self.keycloak_realm}/protocol/openid-connect/certs"

    @property
    def database_url(self) -> str:
        return self.db_url or f"sqlite:///{self.data_dir / 'investigator.db'}"

    @property
    def llm_is_external(self) -> bool:
        return self.llm_provider == "groq"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.runs_dir.mkdir(parents=True, exist_ok=True)


def load_settings(**overrides) -> Settings:
    """Construit la configuration depuis l'environnement ; `overrides` sert aux tests."""
    values = dict(
        llm_provider=_env("LLM_PROVIDER", "groq").lower(),
        groq_api_key=_env("GROQ_API_KEY"),
        groq_model=_env("GROQ_MODEL", Settings.groq_model),
        groq_base_url=_env("GROQ_BASE_URL", Settings.groq_base_url),
        ollama_url=_env("OLLAMA_URL", Settings.ollama_url),
        ollama_model=_env("OLLAMA_MODEL", Settings.ollama_model),
        llm_temperature=float(_env("LLM_TEMPERATURE", "0") or 0),
        llm_timeout_s=_env_int("LLM_TIMEOUT_S", 120),
        backend=_env("BACKEND", "simulation").lower(),
        wazuh_indexer_url=_env("WAZUH_INDEXER_URL", Settings.wazuh_indexer_url),
        wazuh_user=_env("WAZUH_USER", "admin"),
        wazuh_password=_env("WAZUH_PASSWORD"),
        wazuh_verify_tls=_env_bool("WAZUH_VERIFY_TLS", False),
        misp_url=_env("MISP_URL", Settings.misp_url),
        misp_key=_env("MISP_KEY"),
        misp_verify_tls=_env_bool("MISP_VERIFY_TLS", False),
        virustotal_api_key=_env("VT_API_KEY"),
        abuseipdb_api_key=_env("ABUSEIPDB_API_KEY"),
        ti_cache_ttl_s=_env_int("TI_CACHE_TTL_S", 86400),
        db_url=_env("DB_URL"),
        data_dir=_path("DATA_DIR", Settings.data_dir),
        runs_dir=_path("RUNS_DIR", Settings.runs_dir),
        policy_path=_path("POLICY_PATH", Settings.policy_path),
        analysts_path=_path("ANALYSTS_PATH", Settings.analysts_path),
        pseudonym_secret=_env("PSEUDONYM_SECRET"),
        attack_kb_path=_path("ATTACK_KB_PATH", Settings.attack_kb_path),
        embedder=_env("EMBEDDER", "tfidf").lower(),
        sbert_model=_env("SBERT_MODEL", Settings.sbert_model),
        vector_store=_env("VECTOR_STORE", "memory").lower(),
        kb_enabled=_env_bool("KB_ENABLED", True),
        kb_auto_index=_env_bool("KB_AUTO_INDEX", True),
        kb_qdrant_path=_env("KB_QDRANT_PATH") or Settings.kb_qdrant_path,
        kb_qdrant_url=_env("KB_QDRANT_URL"),
        kb_qdrant_api_key=_env("KB_QDRANT_API_KEY"),
        kb_embedding_model=_env("KB_EMBEDDING_MODEL", Settings.kb_embedding_model),
        kb_reranker_model=_env("KB_RERANKER_MODEL", Settings.kb_reranker_model),
        kb_models_dir=_env("KB_MODELS_DIR") or Settings.kb_models_dir,
        kb_corpus_dir=_env("KB_CORPUS_DIR") or Settings.kb_corpus_dir,
        kb_nvd_online=_env_bool("KB_NVD_ONLINE", True),
        nvd_api_key=_env("NVD_API_KEY"),
        abusech_auth_key=_env("ABUSECH_AUTH_KEY"),
        webhook_token=_env("WEBHOOK_TOKEN"),
        webhook_analyst=_env("WEBHOOK_ANALYST", "soc-duty"),
        pipeline_enabled=_env_bool("PIPELINE_ENABLED", True),
        pipeline_min_level=_env_int("PIPELINE_MIN_LEVEL", 5),
        pipeline_window_min=_env_int("PIPELINE_WINDOW_MIN", 30),
        pipeline_quiet_s=_env_int("PIPELINE_QUIET_S", 45),
        pipeline_max_hold_s=_env_int("PIPELINE_MAX_HOLD_S", 300),
        pipeline_urgent_level=_env_int("PIPELINE_URGENT_LEVEL", 12),
        pipeline_poll_s=_env_int("PIPELINE_POLL_S", 30),
        pipeline_max_parallel=_env_int("PIPELINE_MAX_PARALLEL", 2),
        pipeline_autonomy=_env("PIPELINE_AUTONOMY", "N2").upper(),
        objective_duration_s=_env_int("OBJECTIVE_DURATION_S", 600),
        simulation_seed_queue=_env_bool("SIMULATION_SEED_QUEUE", False),
        ticketing=_env("TICKETING", "internal").lower(),
        glpi_url=_env("GLPI_URL"),
        glpi_app_token=_env("GLPI_APP_TOKEN"),
        glpi_user_token=_env("GLPI_USER_TOKEN"),
        glpi_verify_tls=_env_bool("GLPI_VERIFY_TLS", True),
        glpi_entity_id=_env_int("GLPI_ENTITY_ID", 0),
        glpi_category_id=_env_int("GLPI_CATEGORY_ID", 0),
        glpi_requester_group_id=_env_int("GLPI_GROUP_ID", 0),
        soc_app_url=_env("SOC_APP_URL", "http://localhost:8000"),
        cookie_secure=_env_bool("COOKIE_SECURE", False),
        auth_mode=_env("AUTH_MODE", "keycloak").lower(),
        keycloak_url=_env("KEYCLOAK_URL"),
        keycloak_internal_url=_env("KEYCLOAK_INTERNAL_URL"),
        keycloak_realm=_env("KEYCLOAK_REALM", "soc"),
        keycloak_client_id=_env("KEYCLOAK_CLIENT_ID", "soc-investigator"),
        keycloak_audience=_env("KEYCLOAK_AUDIENCE"),
        keycloak_verify_tls=_env_bool("KEYCLOAK_VERIFY_TLS", True),
    )
    values.update(overrides)
    return Settings(**values)


CONFIG = load_settings()
