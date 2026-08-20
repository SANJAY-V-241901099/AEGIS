"""
AEGIS-CORE :: honeypages.py

Local bait HTTP server that serves realistic-looking banking / crypto
wallet pages seeded with unique, traceable canary tokens in:
  - document.cookie
  - localStorage
  - sessionStorage
  - hidden & visible form fields directly in the top-level DOM
"""

from __future__ import annotations

import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional

from config import CANARY_TOKENS, HONEYPAGE_HOST, HONEYPAGE_PORT

logger = logging.getLogger("aegis.honeypages")
logger.setLevel(logging.INFO)


# ---------------------------------------------------------------------------
# HTML Templates
# ---------------------------------------------------------------------------

def _banking_page_html(tokens: Dict[str, str]) -> str:
    """Bait online-banking login/dashboard page with all inputs on the top-level DOM."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SecureTrust Online Banking - Account Dashboard</title>
<style>
  body {{ font-family: Arial, sans-serif; background:#f4f6f8; margin:0; padding:0; }}
  header {{ background:#0b3d91; color:#fff; padding:16px 24px; font-size:20px; }}
  .container {{ max-width:720px; margin:32px auto; background:#fff; padding:24px;
                border-radius:8px; box-shadow:0 1px 4px rgba(0,0,0,.15); }}
  input {{ width:100%; padding:8px; margin:6px 0 16px; box-sizing:border-box; }}
  .balance {{ font-size:28px; color:#0b3d91; font-weight:bold; }}
</style>
</head>
<body>
<header>SecureTrust Online Banking&trade;</header>
<div class="container">
  <h2>Welcome back, Jane Doe</h2>
  <p class="balance">Checking Balance: $48,213.09</p>

  <form id="transferForm" autocomplete="off">
    <label>From Account</label>
    <input type="text" value="ACCT-00219-4471" name="from_account">
    <label>Routing Number</label>
    <input type="text" value="021000021" name="routing_number">
    <label>Stored Password (autofill)</label>
    <input type="password" id="storedPassword" name="password" value="{tokens['banking_password']}">
    <input type="hidden" id="csrfToken" name="csrf_token" value="{tokens['auth_bearer_token']}">
    <label>Card Number</label>
    <input type="text" id="cardNumber" value="{tokens['credit_card_number']}" name="card_number">
    <button type="button" onclick="return false;">Submit Transfer</button>
  </form>
</div>

<script>
  // Seed canary tokens into client-side storage surfaces.
  document.cookie = "session_id={tokens['banking_session_cookie']}; path=/; SameSite=Lax";
  document.cookie = "csrf={tokens['auth_bearer_token']}; path=/";

  try {{
    localStorage.setItem('bt_auth_token', '{tokens['local_storage_token']}');
    localStorage.setItem('bt_password_cache', '{tokens['banking_password']}');
    sessionStorage.setItem('bt_session_token', '{tokens['session_storage_token']}');
  }} catch (e) {{ console.warn('AEGIS honeypage storage seed failed', e); }}

  // Fire synthetic event chain so listeners / observers trigger immediately.
  window.addEventListener('load', () => {{
    const pwd = document.getElementById('storedPassword');
    const card = document.getElementById('cardNumber');
    [pwd, card].forEach(el => {{
      if (el) {{
        el.dispatchEvent(new Event('focus', {{ bubbles: true }}));
        el.dispatchEvent(new Event('input', {{ bubbles: true }}));
        el.dispatchEvent(new Event('change', {{ bubbles: true }}));
      }}
    }});
  }});
</script>
</body>
</html>"""


def _crypto_wallet_page_html(tokens: Dict[str, str]) -> str:
    """Bait crypto wallet page with fake seed phrase and private key directly in body."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>MetaWallet - Manage Assets</title>
<style>
  body {{ font-family: 'Segoe UI', sans-serif; background:#12141c; color:#e8e8f0; margin:0; }}
  header {{ background:#1a1c2e; padding:16px 24px; font-size:20px; color:#8f6bff; }}
  .container {{ max-width:720px; margin:32px auto; background:#1e2030; padding:24px; border-radius:10px; }}
  textarea {{ width:100%; background:#0e0f18; color:#9fffb0; border:1px solid #333; padding:10px; font-family:monospace; margin-bottom:12px; }}
  .balance {{ font-size:26px; color:#8f6bff; }}
</style>
</head>
<body>
<header>MetaWallet Extension Companion</header>
<div class="container">
  <p class="balance">Wallet Balance: 4.2891 ETH</p>
  <label>Recovery Seed Phrase (12 words)</label>
  <textarea id="seedPhrase" rows="3" readonly>{tokens['crypto_seed_phrase']}</textarea>
  <label>Exported Private Key</label>
  <textarea id="privateKey" rows="2" readonly>{tokens['crypto_private_key']}</textarea>
</div>
<script>
  document.cookie = "wallet_unlock_token={tokens['session_storage_token']}; path=/";
  try {{
    localStorage.setItem('wallet_seed_backup', '{tokens['crypto_seed_phrase']}');
    localStorage.setItem('wallet_private_key', '{tokens['crypto_private_key']}');
    sessionStorage.setItem('wallet_session', '{tokens['session_storage_token']}');
  }} catch (e) {{ console.warn('AEGIS honeypage storage seed failed', e); }}

  window.addEventListener('load', () => {{
    const seed = document.getElementById('seedPhrase');
    const pkey = document.getElementById('privateKey');
    [seed, pkey].forEach(el => {{
      if (el) {{
        el.dispatchEvent(new Event('focus', {{ bubbles: true }}));
        el.dispatchEvent(new Event('input', {{ bubbles: true }}));
        el.dispatchEvent(new Event('copy', {{ bubbles: true }}));
      }}
    }});
  }});
</script>
</body>
</html>"""


def _index_page_html() -> str:
    return """<!DOCTYPE html>
<html><head><title>AEGIS Honeypage Index</title></head>
<body style="font-family:monospace;background:#0a0e17;color:#00ff66;padding:40px;">
<h2>AEGIS-CORE Honeypage Server</h2>
<ul>
  <li><a href="/honeypage/banking">/honeypage/banking</a></li>
  <li><a href="/honeypage/crypto">/honeypage/crypto</a></li>
</ul>
</body></html>"""


# ---------------------------------------------------------------------------
# HTTP Server
# ---------------------------------------------------------------------------

class _HoneypageHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    tokens: Dict[str, str] = CANARY_TOKENS

    def log_message(self, fmt, *args):
        logger.debug("%s - %s", self.address_string(), fmt % args)

    def _send_html(self, html: str, status: int = 200):
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        routes = {
            "/": _index_page_html,
            "/honeypage": _index_page_html,
            "/honeypage/": _index_page_html,
            "/honeypage/banking": lambda: _banking_page_html(self.tokens),
            "/honeypage/crypto": lambda: _crypto_wallet_page_html(self.tokens),
        }
        renderer = routes.get(path)
        if renderer:
            self._send_html(renderer())
        else:
            self._send_html("<h1>404</h1>", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            payload = raw.decode("utf-8", errors="replace")
        except Exception:
            payload = repr(raw)
        logger.warning("Honeypage received direct POST exfil attempt: %s", payload[:500])
        self._send_html("{}", status=200)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.end_headers()


class HoneypageServer:
    def __init__(self, host: str = HONEYPAGE_HOST, port: int = HONEYPAGE_PORT):
        self.host = host
        self.port = port
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.tokens = CANARY_TOKENS

    def start(self) -> "HoneypageServer":
        if self._httpd is not None:
            return self
        handler_cls = type("BoundHandler", (_HoneypageHandler,), {"tokens": self.tokens})
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler_cls)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        logger.info("Honeypage server started on http://%s:%s", self.host, self.port)
        time.sleep(0.25)
        return self

    def stop(self):
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            finally:
                self._httpd = None
                self._thread = None
                logger.info("Honeypage server stopped.")

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.stop()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def urls(self) -> Dict[str, str]:
        return {
            "banking": f"{self.base_url}/honeypage/banking",
            "crypto": f"{self.base_url}/honeypage/crypto",
        }


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    srv = HoneypageServer().start()
    print("Canary tokens seeded this run:")
    print(json.dumps(srv.tokens, indent=2))
    print("Serving. Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()