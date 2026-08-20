"""
AEGIS-CORE :: app.py

Cyber/SOC-themed Streamlit dashboard for the extension dynamic analysis
pipeline: ingestion (upload or Web Store ID) -> unpack -> sandbox
detonation -> risk scoring -> visual telemetry.
"""

from __future__ import annotations

import io
import json
import re
import shutil
import time
import uuid
import zipfile
from pathlib import Path
from typing import Optional, Tuple

import pandas as pd
import requests
import streamlit as st

from config import (
    CRX_UPDATE_URL_TEMPLATE,
    DOWNLOAD_DIR,
    EXTENSION_ID_LENGTH,
    EXTRACT_DIR,
    MAX_UPLOAD_MB,
    THEME,
    VERDICT_COLORS,
)
from core.ai_layer.agent_reasoning import compute_verdict
from core.dynamic.sandbox import run_full_detonation_sync

# ---------------------------------------------------------------------------
# Page config (must be first Streamlit call)
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="AEGIS-CORE // Extension Threat Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Cyber / SOC Theme CSS
# ---------------------------------------------------------------------------
def inject_theme_css():
    st.markdown(f"""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700;800&display=swap');

    html, body, [class*="css"] {{
        font-family: {THEME['font_mono']} !important;
    }}

    .stApp {{
        background: radial-gradient(circle at 20% 0%, #0d1220 0%, {THEME['bg']} 55%, #060810 100%);
        color: {THEME['text_primary']};
    }}

    #MainMenu, footer, header {{ visibility: hidden; }}

    section[data-testid="stSidebar"] {{
        background: linear-gradient(180deg, #0b0f19 0%, #070a12 100%);
        border-right: 1px solid {THEME['border']};
    }}

    h1, h2, h3, h4 {{
        font-family: {THEME['font_mono']} !important;
        letter-spacing: 0.5px;
    }}

    .aegis-title {{
        font-size: 2.1rem;
        font-weight: 800;
        color: {THEME['neon_green']};
        text-shadow: 0 0 8px rgba(0,255,102,0.55), 0 0 22px rgba(0,255,102,0.25);
        margin-bottom: 0;
        letter-spacing: 2px;
    }}
    .aegis-subtitle {{
        color: {THEME['text_dim']};
        font-size: 0.95rem;
        letter-spacing: 3px;
        text-transform: uppercase;
        margin-top: -6px;
    }}

    .scanline {{
        height: 2px;
        width: 100%;
        background: linear-gradient(90deg, transparent, {THEME['cyan']}, transparent);
        opacity: 0.6;
        margin: 6px 0 18px 0;
        animation: scan 3s linear infinite;
    }}
    @keyframes scan {{
        0% {{ opacity: 0.15; }}
        50% {{ opacity: 0.75; }}
        100% {{ opacity: 0.15; }}
    }}

    .aegis-card {{
        background: {THEME['panel_bg']};
        border: 1px solid {THEME['border']};
        border-radius: 10px;
        padding: 20px 22px;
        margin-bottom: 16px;
        box-shadow: 0 0 18px rgba(0,240,255,0.04), inset 0 0 40px rgba(0,255,102,0.02);
    }}

    .aegis-card-title {{
        color: {THEME['cyan']};
        font-size: 0.8rem;
        text-transform: uppercase;
        letter-spacing: 2px;
        margin-bottom: 10px;
        border-bottom: 1px solid {THEME['border']};
        padding-bottom: 8px;
    }}

    .verdict-banner {{
        border-radius: 14px;
        padding: 26px 30px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        border: 1px solid var(--vcolor);
        background: linear-gradient(135deg, rgba(0,0,0,0.55), rgba(0,0,0,0.15));
        box-shadow: 0 0 40px color-mix(in srgb, var(--vcolor) 35%, transparent);
        margin-bottom: 18px;
    }}

    .score-number {{
        font-size: 4.2rem;
        font-weight: 800;
        color: var(--vcolor);
        text-shadow: 0 0 18px var(--vcolor);
        line-height: 1;
    }}
    .verdict-label {{
        font-size: 1.6rem;
        font-weight: 800;
        letter-spacing: 4px;
        color: var(--vcolor);
        border: 2px solid var(--vcolor);
        border-radius: 8px;
        padding: 8px 22px;
        text-shadow: 0 0 10px var(--vcolor);
    }}

    .indicator-row {{
        border-left: 3px solid var(--sevcolor);
        background: rgba(255,255,255,0.02);
        padding: 12px 16px;
        margin-bottom: 10px;
        border-radius: 4px;
    }}
    .indicator-title {{
        color: var(--sevcolor);
        font-weight: 700;
        font-size: 0.95rem;
    }}
    .indicator-explain {{
        color: {THEME['text_primary']};
        font-size: 0.85rem;
        margin-top: 4px;
        line-height: 1.5;
    }}
    .indicator-evidence {{
        color: {THEME['text_dim']};
        font-size: 0.78rem;
        margin-top: 6px;
        font-family: {THEME['font_mono']};
    }}
    .sev-pill {{
        display:inline-block; font-size:0.65rem; font-weight:800; letter-spacing:1px;
        text-transform:uppercase; padding:2px 8px; border-radius:20px;
        border:1px solid var(--sevcolor); color:var(--sevcolor); margin-left:8px;
    }}

    .stButton>button {{
        background: linear-gradient(135deg, #001a10, #001f14);
        color: {THEME['neon_green']};
        border: 1px solid {THEME['neon_green']};
        font-family: {THEME['font_mono']};
        font-weight: 700;
        letter-spacing: 1px;
        border-radius: 6px;
        box-shadow: 0 0 10px rgba(0,255,102,0.15);
        transition: all 0.15s ease-in-out;
    }}
    .stButton>button:hover {{
        box-shadow: 0 0 18px rgba(0,255,102,0.55);
        border-color: {THEME['cyan']};
        color: {THEME['cyan']};
    }}

    .stTextInput input, .stTextArea textarea {{
        background: #060a12 !important;
        color: {THEME['neon_green']} !important;
        border: 1px solid {THEME['border']} !important;
        font-family: {THEME['font_mono']} !important;
    }}

    div[data-testid="stFileUploaderDropzone"] {{
        background: #060a12;
        border: 1px dashed {THEME['border']};
    }}

    .stTabs [data-baseweb="tab-list"] {{
        gap: 6px;
        border-bottom: 1px solid {THEME['border']};
    }}
    .stTabs [data-baseweb="tab"] {{
        background: #0b0f19;
        border-radius: 6px 6px 0 0;
        color: {THEME['text_dim']};
        font-family: {THEME['font_mono']};
        font-size: 0.85rem;
        letter-spacing: 1px;
    }}
    .stTabs [aria-selected="true"] {{
        color: {THEME['neon_green']} !important;
        border-bottom: 2px solid {THEME['neon_green']} !important;
    }}

    code, .stCode {{
        font-family: {THEME['font_mono']} !important;
    }}

    .terminal-log {{
        background: #04060b;
        border: 1px solid {THEME['border']};
        border-radius: 6px;
        padding: 14px;
        max-height: 420px;
        overflow-y: auto;
        font-size: 0.8rem;
        color: {THEME['neon_green']};
        white-space: pre-wrap;
    }}
    .log-error {{ color: {THEME['alert_red']}; }}
    .log-warn {{ color: {THEME['warn_amber']}; }}
    .log-info {{ color: {THEME['cyan']}; }}
    </style>
    """, unsafe_allow_html=True)


inject_theme_css()

SEV_COLORS = {
    "critical": THEME["alert_red"],
    "high": "#ff6b3d",
    "medium": THEME["warn_amber"],
    "low": THEME["cyan"],
    "info": THEME["text_dim"],
}


# ---------------------------------------------------------------------------
# Extension ID validation / CRX download / unpack logic
# ---------------------------------------------------------------------------

EXT_ID_RE = re.compile(r"^[a-p]{32}$")


def is_valid_extension_id(ext_id: str) -> bool:
    return bool(EXT_ID_RE.match(ext_id.strip()))


def download_crx(ext_id: str) -> Path:
    """Download a .crx from the Chrome Web Store update API."""
    url = CRX_UPDATE_URL_TEMPLATE.format(ext_id=ext_id)
    resp = requests.get(url, stream=True, timeout=30, allow_redirects=True,
                         headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0"})
    resp.raise_for_status()
    content = resp.content
    if len(content) < 100:
        raise ValueError(
            "Downloaded CRX is empty/too small. The extension ID may be invalid, "
            "unlisted, or removed from the Chrome Web Store."
        )
    dest = DOWNLOAD_DIR / f"{ext_id}_{uuid.uuid4().hex[:8]}.crx"
    dest.write_bytes(content)
    return dest


def _crx_to_zip_bytes(crx_bytes: bytes) -> bytes:
    """Strip the CRX2/CRX3 header to yield the underlying ZIP payload."""
    if crx_bytes[0:4] != b"Cr24":
        return crx_bytes

    version = int.from_bytes(crx_bytes[4:8], "little")

    if version == 3:
        header_length = int.from_bytes(crx_bytes[8:12], "little")
        zip_start = 12 + header_length
        return crx_bytes[zip_start:]

    if version == 2:
        pubkey_len = int.from_bytes(crx_bytes[8:12], "little")
        sig_len = int.from_bytes(crx_bytes[12:16], "little")
        zip_start = 16 + pubkey_len + sig_len
        return crx_bytes[zip_start:]

    raise ValueError(f"Unsupported CRX version: {version}")


def unpack_crx_or_zip(file_bytes: bytes, label: str) -> Path:
    """Unpack a .crx or .zip extension archive into EXTRACT_DIR and return
    the directory containing manifest.json."""
    target_dir = EXTRACT_DIR / f"{label}_{uuid.uuid4().hex[:8]}"
    target_dir.mkdir(parents=True, exist_ok=True)

    zip_bytes = _crx_to_zip_bytes(file_bytes)

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            zf.extractall(target_dir)
    except zipfile.BadZipFile as e:
        raise ValueError(
            f"Failed to unpack archive as ZIP after CRX header stripping: {e}. "
            f"The file may be corrupted or not a valid CRX/ZIP extension package."
        )

    manifest_candidates = list(target_dir.rglob("manifest.json"))
    if not manifest_candidates:
        raise ValueError("No manifest.json found in the unpacked extension archive.")

    manifest_candidates.sort(key=lambda p: len(p.relative_to(target_dir).parts))
    manifest_path = manifest_candidates[0]
    return manifest_path.parent


def read_manifest(unpacked_dir: Path) -> dict:
    manifest_path = unpacked_dir / "manifest.json"
    try:
        raw = manifest_path.read_text(encoding="utf-8", errors="replace")
        return json.loads(raw)
    except Exception:
        return {}


def compute_local_extension_id(unpacked_dir: Path) -> str:
    """Derives a stable extension ID string from the unpacked folder."""
    import hashlib

    manifest = read_manifest(unpacked_dir)
    key = manifest.get("key")
    if key:
        import base64
        try:
            pubkey_der = base64.b64decode(key)
            digest = hashlib.sha256(pubkey_der).digest()
        except Exception:
            digest = hashlib.sha256(str(unpacked_dir).encode()).digest()
    else:
        digest = hashlib.sha256(str(unpacked_dir).encode()).digest()

    mapping = str.maketrans("0123456789abcdef", "abcdefghijklmnop")
    hex_digest = digest.hex()[:32]
    return hex_digest.translate(mapping)


# ---------------------------------------------------------------------------
# Sidebar — Ingestion
# ---------------------------------------------------------------------------

def sidebar_ingestion() -> Optional[Tuple[Path, str, str]]:
    """Returns (unpacked_dir, extension_id, extension_name) once ready, else None."""
    st.sidebar.markdown(
        f"<div style='color:{THEME['neon_green']};font-weight:800;font-size:1.05rem;"
        f"letter-spacing:2px;'>▶ INGESTION MODULE</div>", unsafe_allow_html=True
    )
    st.sidebar.markdown(f"<div class='scanline'></div>", unsafe_allow_html=True)

    mode = st.sidebar.radio(
        "Ingestion Method",
        ["📦 Upload .zip / .crx", "🔗 Web Store Extension ID"],
        label_visibility="visible",
    )

    if mode == "📦 Upload .zip / .crx":
        uploaded = st.sidebar.file_uploader(
            "Drop extension package", type=["zip", "crx"],
            help=f"Max {MAX_UPLOAD_MB}MB",
        )
        if uploaded is not None:
            size_mb = len(uploaded.getvalue()) / (1024 * 1024)
            if size_mb > MAX_UPLOAD_MB:
                st.sidebar.error(f"File exceeds {MAX_UPLOAD_MB}MB limit.")
                return None
            if st.sidebar.button("⚡ UNPACK & STAGE", width="stretch"):
                with st.spinner("Unpacking archive..."):
                    try:
                        label = Path(uploaded.name).stem
                        result_dir = unpack_crx_or_zip(uploaded.getvalue(), label)
                        manifest = read_manifest(result_dir)
                        ext_name = manifest.get("name", label)
                        ext_id = compute_local_extension_id(result_dir)
                        st.session_state["staged_dir"] = str(result_dir)
                        st.session_state["staged_id"] = ext_id
                        st.session_state["staged_name"] = ext_name
                        st.sidebar.success(f"Staged: {ext_name}")
                    except Exception as e:
                        st.sidebar.error(f"Unpack failed: {e}")
                        return None

    else:
        ext_id_input = st.sidebar.text_input(
            "32-character Extension ID",
            placeholder="e.g. cfhdojbkjhnklbpkdaibdccddilifddb",
            max_chars=EXTENSION_ID_LENGTH,
        )
        if ext_id_input:
            if not is_valid_extension_id(ext_id_input.strip()):
                st.sidebar.warning("Extension ID must be exactly 32 lowercase letters (a-p).")
            elif st.sidebar.button("⬇ DOWNLOAD & UNPACK", width="stretch"):
                with st.spinner(f"Fetching CRX for {ext_id_input}..."):
                    try:
                        crx_path = download_crx(ext_id_input.strip())
                        crx_bytes = crx_path.read_bytes()
                        result_dir = unpack_crx_or_zip(crx_bytes, ext_id_input.strip())
                        manifest = read_manifest(result_dir)
                        ext_name = manifest.get("name", ext_id_input.strip())
                        ext_id = ext_id_input.strip()
                        st.session_state["staged_dir"] = str(result_dir)
                        st.session_state["staged_id"] = ext_id
                        st.session_state["staged_name"] = ext_name
                        st.sidebar.success(f"Downloaded & staged: {ext_name}")
                    except requests.exceptions.RequestException as e:
                        st.sidebar.error(f"Download failed: {e}")
                        return None
                    except Exception as e:
                        st.sidebar.error(f"Processing failed: {e}")
                        return None

    if "staged_dir" in st.session_state:
        st.sidebar.markdown("---")
        st.sidebar.markdown(
            f"<div class='aegis-card' style='padding:12px 14px;'>"
            f"<div style='color:{THEME['cyan']};font-size:0.75rem;'>STAGED TARGET</div>"
            f"<div style='color:{THEME['neon_green']};font-weight:700;'>{st.session_state.get('staged_name')}</div>"
            f"<div style='color:{THEME['text_dim']};font-size:0.75rem;'>ID: {st.session_state.get('staged_id')}</div>"
            f"</div>", unsafe_allow_html=True
        )

        headless = st.sidebar.checkbox("Headless mode", value=False,
                                        help="Some MV3 extensions behave differently headless. Headed recommended.")

        if st.sidebar.button("🚀 DETONATE IN SANDBOX", width="stretch", type="primary"):
            st.session_state["run_analysis"] = True
            st.session_state["run_headless"] = headless

    if st.session_state.get("run_analysis") and "staged_dir" in st.session_state:
        return (
            Path(st.session_state["staged_dir"]),
            st.session_state["staged_id"],
            st.session_state["staged_name"],
        )
    return None


# ---------------------------------------------------------------------------
# Render helpers
# ---------------------------------------------------------------------------

def render_header():
    st.markdown(f"""
        <div class="aegis-title">🛡 AEGIS-CORE</div>
        <div class="aegis-subtitle">Chrome Extension Dynamic Detonation &amp; Threat Analysis Platform</div>
        <div class="scanline"></div>
    """, unsafe_allow_html=True)


def render_verdict_banner(verdict_dict: dict):
    score = verdict_dict["score"]
    label = verdict_dict["label"]
    color = VERDICT_COLORS.get(label, THEME["cyan"])

    st.markdown(f"""
    <div class="verdict-banner" style="--vcolor:{color};">
        <div>
            <div style="color:{THEME['text_dim']};font-size:0.8rem;letter-spacing:2px;">THREAT SCORE</div>
            <div class="score-number">{score}<span style="font-size:1.6rem;">/100</span></div>
        </div>
        <div style="flex:1;padding:0 30px;">
            <div style="color:{THEME['text_primary']};font-size:0.92rem;line-height:1.6;">
                {verdict_dict['summary']}
            </div>
        </div>
        <div class="verdict-label">{label}</div>
    </div>
    """, unsafe_allow_html=True)


def render_indicators(verdict_dict: dict):
    st.markdown(f"<div class='aegis-card-title'>⚠ KEY THREAT INDICATORS</div>", unsafe_allow_html=True)
    for ind in verdict_dict["indicators"]:
        color = SEV_COLORS.get(ind["severity"], THEME["text_dim"])
        evidence_html = ""
        if ind["evidence"]:
            ev_lines = "<br>".join(f"• {e}" for e in ind["evidence"][:8])
            evidence_html = f"<div class='indicator-evidence'>{ev_lines}</div>"
        st.markdown(f"""
        <div class="indicator-row" style="--sevcolor:{color};">
            <span class="indicator-title">{ind['title']}</span>
            <span class="sev-pill" style="--sevcolor:{color};">{ind['severity']}</span>
            <div class="indicator-explain">{ind['explanation']}</div>
            {evidence_html}
        </div>
        """, unsafe_allow_html=True)


def render_canary_tab(report_dict: dict):
    leaks = report_dict.get("canary_leaks", [])
    if not leaks:
        st.info("✅ No canary token leaks detected across any monitored egress channel.")
        return

    df = pd.DataFrame(leaks)
    df_display = df[["token_name", "destination_host", "destination_url", "location", "method", "source_target"]]
    df_display.columns = ["Token Type", "Destination Host", "Full Destination URL", "Leak Location", "HTTP Method", "Context"]
    st.dataframe(df_display, width="stretch", hide_index=True)

    st.markdown(f"<div class='aegis-card-title' style='margin-top:20px;'>RAW LEAK EVIDENCE</div>", unsafe_allow_html=True)
    for leak in leaks:
        st.markdown(f"""
        <div class="indicator-row" style="--sevcolor:{THEME['alert_red']};">
            <span class="indicator-title">{leak['token_name']} → {leak['destination_host']}</span>
            <div class="indicator-explain">
                Leaked via <b>{leak['location']}</b> using <b>{leak['method']}</b> in the <b>{leak['source_target']}</b> execution context.
            </div>
            <div class="indicator-evidence">URL: {leak['destination_url']}<br>Snippet: {leak['raw_snippet']}</div>
        </div>
        """, unsafe_allow_html=True)


def render_network_tab(report_dict: dict):
    events = report_dict.get("network_events", [])
    if not events:
        st.info("No network requests were captured during the detonation window.")
        return

    df = pd.DataFrame(events)
    cols = ["timestamp", "method", "host", "url", "resource_type", "response_status", "source_target", "post_data"]
    cols = [c for c in cols if c in df.columns]
    df = df[cols].copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], unit="s").dt.strftime("%H:%M:%S.%f").str[:-3]
    df.columns = ["Time", "Method", "Host", "URL", "Type", "Status", "Context", "POST Data"][:len(df.columns)]

    c1, c2 = st.columns([1, 1])
    with c1:
        st.metric("Total Requests", report_dict.get("total_egress_requests", 0))
    with c2:
        st.metric("External Requests", report_dict.get("external_egress_requests", 0))

    st.dataframe(df, width="stretch", hide_index=True, height=420)

    host_counts = pd.DataFrame(events)["host"].value_counts().reset_index()
    host_counts.columns = ["Host", "Requests"]
    if not host_counts.empty:
        st.markdown(f"<div class='aegis-card-title' style='margin-top:16px;'>TRAFFIC BY DESTINATION HOST</div>", unsafe_allow_html=True)
        st.bar_chart(host_counts.set_index("Host"))


def render_console_tab(report_dict: dict):
    logs = report_dict.get("console_logs", [])
    fuzz_actions = report_dict.get("fuzz_actions_run", [])
    errors = report_dict.get("errors", [])

    st.markdown(f"<div class='aegis-card-title'>FUZZ ACTIONS EXECUTED ({len(fuzz_actions)})</div>", unsafe_allow_html=True)
    if fuzz_actions:
        st.markdown(
            "<div class='terminal-log'>" +
            "<br>".join(f"<span class='log-info'>[FUZZ]</span> {a}" for a in fuzz_actions) +
            "</div>", unsafe_allow_html=True
        )
    else:
        st.info("No fuzz actions were recorded.")

    st.markdown(f"<div class='aegis-card-title' style='margin-top:18px;'>RUNTIME CONSOLE / SERVICE WORKER LOGS ({len(logs)})</div>", unsafe_allow_html=True)
    if logs:
        lines = []
        for l in logs[-300:]:
            lvl = l.get("level", "log")
            cls = "log-error" if lvl in ("error", "exception") else ("log-warn" if lvl == "warning" else "log-info")
            lines.append(f"<span class='{cls}'>[{lvl.upper()}][{l.get('source_target','?')}]</span> {l.get('text','')}")
        st.markdown("<div class='terminal-log'>" + "<br>".join(lines) + "</div>", unsafe_allow_html=True)
    else:
        st.info("No console output captured.")

    if errors:
        st.markdown(f"<div class='aegis-card-title' style='margin-top:18px;'>ANALYSIS ENGINE NOTES ({len(errors)})</div>", unsafe_allow_html=True)
        st.markdown(
            "<div class='terminal-log'>" +
            "<br>".join(f"<span class='log-warn'>[NOTE]</span> {e}" for e in errors) +
            "</div>", unsafe_allow_html=True
        )


def render_permissions_card(report_dict: dict):
    perms = report_dict.get("permissions_requested", [])
    st.markdown(f"<div class='aegis-card'><div class='aegis-card-title'>MANIFEST PERMISSIONS</div>", unsafe_allow_html=True)
    if perms:
        st.write(", ".join(f"`{p}`" for p in perms))
    else:
        st.write("_No permissions declared or manifest unreadable._")
    st.markdown("</div>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    render_header()

    staged = sidebar_ingestion()

    if not staged:
        st.markdown(f"""
        <div class="aegis-card">
            <div class="aegis-card-title">SYSTEM STATUS</div>
            <p style="color:{THEME['text_dim']};">
            Awaiting target extension. Use the sidebar to upload a <code>.zip</code>/<code>.crx</code> package,
            or supply a Chrome Web Store Extension ID for automated retrieval. Once staged, click
            <b style="color:{THEME['neon_green']};">DETONATE IN SANDBOX</b> to begin dynamic analysis.
            </p>
            <p style="color:{THEME['text_dim']};font-size:0.85rem;">
            AEGIS-CORE will launch an instrumented Chromium instance with the extension loaded, navigate it
            to bait banking/crypto pages seeded with unique canary tokens, fuzz DOM &amp; extension API
            event listeners, and monitor 100% of outbound network traffic for token leakage in real time.
            </p>
        </div>
        """, unsafe_allow_html=True)
        return

    unpacked_dir, ext_id, ext_name = staged

    if "last_report" not in st.session_state or st.session_state.get("last_analyzed_id") != f"{ext_id}-{unpacked_dir}":
        progress = st.progress(0, text="Initializing sandbox environment...")
        try:
            progress.progress(15, text="Starting honeypage server & launching instrumented Chromium...")
            report = run_full_detonation_sync(
                unpacked_extension_dir=unpacked_dir,
                extension_id=ext_id,
                extension_name=ext_name,
                headless=st.session_state.get("run_headless", False),
            )
            progress.progress(75, text="Synthesizing threat verdict...")
            report_dict = report.to_dict()
            verdict = compute_verdict(report_dict)
            progress.progress(100, text="Analysis complete.")
            time.sleep(0.3)
            progress.empty()

            st.session_state["last_report"] = report_dict
            st.session_state["last_verdict"] = verdict.to_dict()
            st.session_state["last_analyzed_id"] = f"{ext_id}-{unpacked_dir}"
        except Exception as e:
            progress.empty()
            st.error(f"Sandbox detonation failed: {e}")
            st.exception(e)
            return
        finally:
            st.session_state["run_analysis"] = False

    report_dict = st.session_state["last_report"]
    verdict_dict = st.session_state["last_verdict"]

    render_verdict_banner(verdict_dict)

    col1, col2 = st.columns([2, 1])
    with col1:
        st.markdown("<div class='aegis-card'>", unsafe_allow_html=True)
        render_indicators(verdict_dict)
        st.markdown("</div>", unsafe_allow_html=True)
    with col2:
        render_permissions_card(report_dict)
        st.markdown(f"""
        <div class="aegis-card">
            <div class="aegis-card-title">RUN METADATA</div>
            <div style="font-size:0.85rem;color:{THEME['text_primary']};line-height:1.8;">
                <b>Extension:</b> {report_dict['extension_name']}<br>
                <b>ID:</b> {report_dict['extension_id']}<br>
                <b>Duration:</b> {report_dict.get('duration_s', '—')}s<br>
                <b>Fuzz Actions:</b> {len(report_dict.get('fuzz_actions_run', []))}<br>
            </div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("---")
    tab1, tab2, tab3 = st.tabs(["🐤 Canary Leak Evidence", "🌐 Intercepted Network Traffic", "🖥 Console & Service Worker Logs"])
    with tab1:
        render_canary_tab(report_dict)
    with tab2:
        render_network_tab(report_dict)
    with tab3:
        render_console_tab(report_dict)

    st.sidebar.markdown("---")
    if st.sidebar.button("🗑 Clear Session / Reset", width="stretch"):
        for key in ("staged_dir", "staged_id", "staged_name", "run_analysis",
                    "last_report", "last_verdict", "last_analyzed_id"):
            st.session_state.pop(key, None)
        shutil.rmtree(unpacked_dir, ignore_errors=True)
        st.rerun()


if __name__ == "__main__":
    main()