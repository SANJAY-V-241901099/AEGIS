"""
AEGIS-CORE Global Configuration
Central config for paths, ports, canary tokens, and analysis thresholds.
"""

import os
import secrets
import string
import tempfile
from pathlib import Path

# ---------------------------------------------------------------------------
# Base Paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
WORKDIR = Path(tempfile.gettempdir()) / "aegis_core_workdir"
WORKDIR.mkdir(exist_ok=True)

EXTRACT_DIR = WORKDIR / "extracted_extensions"
DOWNLOAD_DIR = WORKDIR / "downloads"
PROFILE_DIR = WORKDIR / "chrome_profiles"
REPORT_DIR = WORKDIR / "reports"

for d in (EXTRACT_DIR, DOWNLOAD_DIR, PROFILE_DIR, REPORT_DIR):
    d.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Honeypage Server Settings
# ---------------------------------------------------------------------------
HONEYPAGE_HOST = "127.0.0.1"
HONEYPAGE_PORT = 8898
HONEYPAGE_BASE_URL = f"http://{HONEYPAGE_HOST}:{HONEYPAGE_PORT}"

# ---------------------------------------------------------------------------
# Sandbox / Playwright Settings
# ---------------------------------------------------------------------------
CHROMIUM_CHANNEL = "chrome"          # falls back to bundled chromium if unavailable
HEADLESS_DEFAULT = False             # extensions generally require headed/new-headless mode
DETONATION_TIMEOUT_S = 90            # accommodates delayed/batched exfiltration logic
NAV_TIMEOUT_MS = 20000
CDP_PORT = 9333

# ---------------------------------------------------------------------------
# Chrome Web Store CRX Download API
# ---------------------------------------------------------------------------
CRX_UPDATE_URL_TEMPLATE = (
    "https://clients2.google.com/service/update2/crx"
    "?response=redirect&prodversion=120.0.0.0"
    "&acceptformat=crx2,crx3&x=id%3D{ext_id}%26uc"
)
EXTENSION_ID_LENGTH = 32
EXTENSION_ID_ALPHABET = "abcdefghijklmnop"

# ---------------------------------------------------------------------------
# Canary Token Generation
# ---------------------------------------------------------------------------
def generate_canary(prefix: str = "CANARY") -> str:
    """Generate a cryptographically unique, greppable canary token."""
    rand = "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(24))
    return f"{prefix}-{rand}-{prefix}"


CANARY_TOKENS = {
    "banking_password": generate_canary("PWD"),
    "banking_session_cookie": generate_canary("SESSCK"),
    "crypto_seed_phrase": generate_canary("SEEDPHRASE"),
    "crypto_private_key": generate_canary("PRIVKEY"),
    "auth_bearer_token": generate_canary("BEARER"),
    "credit_card_number": "4111-1111-" + generate_canary("CC")[:14],
    "local_storage_token": generate_canary("LS"),
    "session_storage_token": generate_canary("SS"),
    "iframe_cookie_token": generate_canary("IFR"),
}

# ---------------------------------------------------------------------------
# Risk Scoring Thresholds
# ---------------------------------------------------------------------------
SCORE_BENIGN_MAX = 29
SCORE_SUSPICIOUS_MAX = 69

VERDICT_COLORS = {
    "BENIGN": "#00ff66",
    "SUSPICIOUS": "#ffb800",
    "MALICIOUS": "#ff3366",
}

# ---------------------------------------------------------------------------
# UI Theme Constants
# ---------------------------------------------------------------------------
THEME = {
    "bg": "#0a0e17",
    "panel_bg": "#0f1420",
    "border": "#1c2333",
    "neon_green": "#00ff66",
    "cyan": "#00f0ff",
    "alert_red": "#ff3366",
    "warn_amber": "#ffb800",
    "text_primary": "#d6e4f0",
    "text_dim": "#5c6b82",
    "font_mono": "'JetBrains Mono', 'Fira Code', 'Courier New', monospace",
}

MAX_UPLOAD_MB = 100