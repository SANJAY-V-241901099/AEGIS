"""
AEGIS-CORE :: sandbox.py

Playwright + CDP-driven dynamic detonation sandbox.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
import shutil
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from playwright.async_api import async_playwright, BrowserContext, Page, CDPSession, Worker

from config import (
    CANARY_TOKENS,
    DETONATION_TIMEOUT_S,
    HEADLESS_DEFAULT,
    NAV_TIMEOUT_MS,
    PROFILE_DIR,
)
from core.dynamic.fuzzer import (
    build_page_context_fuzz_plan,
    build_background_context_fuzz_plan,
)
from core.dynamic.honeypages import HoneypageServer

logger = logging.getLogger("aegis.sandbox")
logger.setLevel(logging.INFO)


# ---------------------------------------------------------------------------
# Result Data Structures
# ---------------------------------------------------------------------------

@dataclass
class NetworkEvent:
    request_id: str
    url: str
    method: str
    host: str
    post_data: Optional[str]
    request_headers: Dict[str, str]
    resource_type: str
    timestamp: float
    response_status: Optional[int] = None
    response_headers: Dict[str, str] = field(default_factory=dict)
    source_target: str = "page"


@dataclass
class CanaryLeak:
    token_name: str
    token_value: str
    destination_url: str
    destination_host: str
    location: str
    method: str
    source_target: str
    timestamp: float
    raw_snippet: str


@dataclass
class ConsoleLogEntry:
    level: str
    text: str
    source_target: str
    timestamp: float


@dataclass
class SandboxReport:
    extension_id: str
    extension_name: str
    started_at: float
    finished_at: float = 0.0
    network_events: List[NetworkEvent] = field(default_factory=list)
    canary_leaks: List[CanaryLeak] = field(default_factory=list)
    console_logs: List[ConsoleLogEntry] = field(default_factory=list)
    fuzz_actions_run: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    permissions_requested: List[str] = field(default_factory=list)
    total_egress_requests: int = 0
    external_egress_requests: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "extension_id": self.extension_id,
            "extension_name": self.extension_name,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": round(self.finished_at - self.started_at, 2) if self.finished_at else None,
            "network_events": [vars(e) for e in self.network_events],
            "canary_leaks": [vars(c) for c in self.canary_leaks],
            "console_logs": [vars(c) for c in self.console_logs],
            "fuzz_actions_run": self.fuzz_actions_run,
            "errors": self.errors,
            "permissions_requested": self.permissions_requested,
            "total_egress_requests": self.total_egress_requests,
            "external_egress_requests": self.external_egress_requests,
        }


# ---------------------------------------------------------------------------
# Canary Detection Helpers
# ---------------------------------------------------------------------------

def _find_canary_in_text(text: str) -> List[str]:
    if not text:
        return []
    hits = []
    candidates = [text]

    try:
        candidates.append(urllib.parse.unquote(text))
    except Exception:
        pass

    for match in re.findall(r'[A-Za-z0-9+/]{20,}={0,2}', text):
        try:
            padded = match + "=" * (-len(match) % 4)
            decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
            if decoded:
                candidates.append(decoded)
        except Exception:
            pass

    for name, value in CANARY_TOKENS.items():
        if not value:
            continue
        if any(value in c for c in candidates):
            hits.append(name)
    return hits


def _is_internal_target(url: str, ignored_hosts: Optional[Set[str]] = None) -> bool:
    if not url or url in ("(unknown)", "(local console)", "about:blank"):
        return True

    normalized_url = url if "://" in url else f"http://{url}"
    parsed = urlparse(normalized_url)
    hostname = (parsed.hostname or "").lower()
    port = str(parsed.port) if parsed.port else ""
    netloc = (parsed.netloc or "").lower()

    if hostname in ("localhost", "127.0.0.1", "0.0.0.0", "::1") or hostname.endswith(".local") or hostname.endswith(".internal"):
        return True

    if port == "8898" or "8898" in netloc:
        return True

    if ignored_hosts:
        for ignored in ignored_hosts:
            clean_ignored = ignored.split(":")[0].lower()
            if hostname == clean_ignored or ignored.lower() in netloc or clean_ignored in netloc:
                return True

    return False


def _scan_and_record_leak(
    report: SandboxReport,
    haystack: str,
    location: str,
    url: str,
    method: str,
    source_target: str,
    ignored_hosts: Optional[Set[str]] = None,
):
    if not haystack:
        return

    if _is_internal_target(url, ignored_hosts):
        return

    parsed = urlparse(url if "://" in url else f"http://{url}")
    dest_host = parsed.netloc or parsed.hostname or "unknown"

    for token_name in _find_canary_in_text(haystack):
        token_value = CANARY_TOKENS[token_name]
        leak = CanaryLeak(
            token_name=token_name,
            token_value=token_value,
            destination_url=url,
            destination_host=dest_host,
            location=location,
            method=method,
            source_target=source_target,
            timestamp=time.time(),
            raw_snippet=(haystack[:300] + "...") if len(haystack) > 300 else haystack,
        )
        report.canary_leaks.append(leak)
        logger.warning(
            "CANARY LEAK DETECTED: token=%s -> %s (%s) via %s",
            token_name, leak.destination_host, location, source_target,
        )


# ---------------------------------------------------------------------------
# Sandbox Runner
# ---------------------------------------------------------------------------

class ExtensionSandbox:
    def __init__(
        self,
        unpacked_extension_dir: Path,
        extension_id: str,
        extension_name: str = "unknown",
        headless: bool = HEADLESS_DEFAULT,
        detonation_timeout_s: int = DETONATION_TIMEOUT_S,
    ):
        self.unpacked_extension_dir = Path(unpacked_extension_dir)
        self.extension_id = extension_id
        self.extension_name = extension_name
        self.headless = headless
        self.detonation_timeout_s = detonation_timeout_s

        self._profile_dir: Optional[Path] = None
        self._playwright = None
        self._context: Optional[BrowserContext] = None
        self._manifest_data: Dict[str, Any] = {}
        self.report = SandboxReport(
            extension_id=extension_id,
            extension_name=extension_name,
            started_at=time.time(),
        )
        self._ignored_hosts: Set[str] = {"localhost", "127.0.0.1", "0.0.0.0", "127.0.0.1:8898", "localhost:8898"}

    async def run(self, honeypage_urls: Dict[str, str]) -> SandboxReport:
        if honeypage_urls:
            for url in honeypage_urls.values():
                netloc = urlparse(url).netloc.lower()
                if netloc:
                    self._ignored_hosts.add(netloc)
                    self._ignored_hosts.add(netloc.split(":")[0])

        self._profile_dir = PROFILE_DIR / f"profile_{uuid.uuid4().hex[:10]}"
        self._profile_dir.mkdir(parents=True, exist_ok=True)

        try:
            self._playwright = await async_playwright().start()

            launch_args = [
                f"--disable-extensions-except={self.unpacked_extension_dir}",
                f"--load-extension={self.unpacked_extension_dir}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-features=ExtensionsToolbarMenu",
                "--disable-popup-blocking",
            ]
            if self.headless:
                launch_args.append("--headless=new")

            self._context = await self._playwright.chromium.launch_persistent_context(
                user_data_dir=str(self._profile_dir),
                headless=False if not self.headless else True,
                args=launch_args,
                viewport={"width": 1280, "height": 900},
                ignore_https_errors=True,
            )

            await self._detect_permissions()
            await self._attach_context_console_listener()

            await asyncio.sleep(2.0)

            # Phase 1: Detonate honeypages
            for label, url in honeypage_urls.items():
                await self._detonate_page(url, label)

            # Phase 2: Fuzz background context only if declared in manifest
            if self._has_background_script():
                bg_target = await self._get_background_worker_cdp()
                if bg_target is not None:
                    await self._fuzz_background_context(bg_target)
                else:
                    self.report.errors.append(
                        "Could not attach to extension background service worker/page."
                    )

            # Phase 3: Observation window
            await asyncio.sleep(min(20, self.detonation_timeout_s))

            self.report.total_egress_requests = len(self.report.network_events)
            self.report.external_egress_requests = sum(
                1 for e in self.report.network_events
                if not _is_internal_target(e.url, self._ignored_hosts)
            )

        except Exception as e:
            logger.exception("Sandbox run failed")
            self.report.errors.append(f"Sandbox exception: {type(e).__name__}: {e}")
        finally:
            await self._cleanup()
            self.report.finished_at = time.time()

        return self.report

    def _has_background_script(self) -> bool:
        """Determines if the manifest declared a background service worker or page."""
        bg = self._manifest_data.get("background", {})
        if isinstance(bg, dict):
            return bool(bg.get("service_worker") or bg.get("scripts") or bg.get("page"))
        return False

    async def _detect_permissions(self):
        try:
            manifest_path = self.unpacked_extension_dir / "manifest.json"
            if manifest_path.exists():
                manifest = json.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
                self._manifest_data = manifest
                perms = list(manifest.get("permissions", [])) + list(manifest.get("host_permissions", []))
                self.report.permissions_requested = perms
        except Exception as e:
            self.report.errors.append(f"Failed to parse manifest.json: {e}")

    async def _attach_context_console_listener(self):
        if not self._context:
            return

        def _on_page(page: Page):
            page.on("console", lambda msg: self._record_console(msg.type, msg.text, f"page:{page.url}"))
            page.on("pageerror", lambda exc: self._record_console("error", str(exc), f"page:{page.url}"))
            asyncio.create_task(self._safe_attach_cdp_network(page, source_target=f"aux_page:{page.url}"))

        self._context.on("page", _on_page)
        for existing_page in self._context.pages:
            _on_page(existing_page)

    async def _safe_attach_cdp_network(self, page: Page, source_target: str):
        try:
            await page.wait_for_load_state("domcontentloaded", timeout=5000)
        except Exception:
            pass
        try:
            await self._attach_cdp_network(page, source_target=source_target)
        except Exception as e:
            self.report.errors.append(f"Failed to attach CDP network to {source_target}: {e}")

    def _record_console(self, level: str, text: str, source_target: str):
        self.report.console_logs.append(
            ConsoleLogEntry(level=level, text=text, source_target=source_target, timestamp=time.time())
        )

    async def _get_background_worker_cdp(self) -> Optional[Any]:
        if not self._context:
            return None

        deadline = time.time() + 8.0
        target_prefix = f"chrome-extension://{self.extension_id}"

        while time.time() < deadline:
            for sw in self._context.service_workers:
                if sw.url.startswith(target_prefix) or self.extension_id in sw.url:
                    return sw

            for p in self._context.pages:
                if p.url.startswith(target_prefix) or "background" in p.url or self.extension_id in p.url:
                    return p

            await asyncio.sleep(0.4)

        return None

    async def _attach_cdp_network(self, page: Page, source_target: str) -> Optional[CDPSession]:
        if not self._context:
            return None
        try:
            session = await self._context.new_cdp_session(page)
            await session.send("Network.enable")
        except Exception as e:
            logger.debug("Could not establish CDP session on %s: %s", source_target, e)
            return None

        pending_requests: Dict[str, NetworkEvent] = {}
        pending_extra_headers: Dict[str, Dict[str, str]] = {}

        def on_request_will_be_sent(params):
            req = params.get("request", {})
            url = req.get("url", "")
            method = req.get("method", "GET")
            headers = req.get("headers", {}) or {}
            post_data = req.get("postData")
            request_id = params.get("requestId", str(uuid.uuid4()))
            host = urlparse(url).netloc

            if request_id in pending_extra_headers:
                headers.update(pending_extra_headers.pop(request_id))

            evt = NetworkEvent(
                request_id=request_id,
                url=url,
                method=method,
                host=host,
                post_data=post_data,
                request_headers=headers,
                resource_type=params.get("type", "Other"),
                timestamp=time.time(),
                source_target=source_target,
            )
            pending_requests[request_id] = evt
            self.report.network_events.append(evt)

            _scan_and_record_leak(self.report, url, "URL", url, method, source_target, self._ignored_hosts)
            for hname, hval in headers.items():
                _scan_and_record_leak(self.report, f"{hname}: {hval}", f"request header ({hname})", url, method, source_target, self._ignored_hosts)
            if post_data:
                _scan_and_record_leak(self.report, post_data, "POST body", url, method, source_target, self._ignored_hosts)

        def on_response_received(params):
            request_id = params.get("requestId")
            resp = params.get("response", {})
            evt = pending_requests.get(request_id)
            if evt:
                evt.response_status = resp.get("status")
                evt.response_headers = resp.get("headers", {}) or {}

        def on_extra_info(params):
            request_id = params.get("requestId")
            headers = params.get("headers", {}) or {}
            evt = pending_requests.get(request_id)

            if evt:
                evt.request_headers.update(headers)
                for hname, hval in headers.items():
                    _scan_and_record_leak(
                        self.report,
                        f"{hname}: {hval}",
                        f"extra request header ({hname})",
                        evt.url,
                        evt.method,
                        source_target,
                        self._ignored_hosts,
                    )
            else:
                pending_extra_headers.setdefault(request_id, {}).update(headers)

        session.on("Network.requestWillBeSent", on_request_will_be_sent)
        session.on("Network.responseReceived", on_response_received)
        session.on("Network.requestWillBeSentExtraInfo", on_extra_info)

        try:
            await session.send("Runtime.enable")

            def on_console_api(params):
                args = params.get("args", [])
                text = " ".join(str(a.get("value", a.get("description", ""))) for a in args)
                self._record_console(params.get("type", "log"), text, source_target)

            def on_exception(params):
                details = params.get("exceptionDetails", {})
                text = details.get("exception", {}).get("description", str(details))
                self._record_console("error", text, source_target)

            session.on("Runtime.consoleAPICalled", on_console_api)
            session.on("Runtime.exceptionThrown", on_exception)
        except Exception as e:
            logger.debug("Runtime domain not attachable for %s: %s", source_target, e)

        return session

    async def _detonate_page(self, url: str, label: str):
        if not self._context:
            return

        try:
            await self._context.clear_cookies()
        except Exception:
            pass

        try:
            page = await self._context.new_page()
        except Exception as e:
            self.report.errors.append(f"Failed to open new page for {label}: {e}")
            return

        try:
            await self._attach_cdp_network(page, source_target=f"page:{label}")
            page.set_default_timeout(NAV_TIMEOUT_MS)
            await page.goto(url, wait_until="load")
            await asyncio.sleep(1.0)

            plan = build_page_context_fuzz_plan(self.extension_id)
            for step in plan:
                try:
                    await page.evaluate(step["script"])
                    self.report.fuzz_actions_run.append(f"{label}:{step['name']}")
                except Exception as e:
                    self.report.errors.append(f"Fuzz step '{step['name']}' on {label} failed: {e}")
                await asyncio.sleep(0.4)

            await asyncio.sleep(6.0)
        except Exception as e:
            self.report.errors.append(f"Detonation on honeypage '{label}' failed: {e}")
        finally:
            try:
                await page.close()
            except Exception:
                pass

    async def _fuzz_background_context(self, bg_target: Any):
        if not self._context or not bg_target:
            return

        plan = build_background_context_fuzz_plan()

        if hasattr(bg_target, "evaluate") and not isinstance(bg_target, Page):
            for step in plan:
                try:
                    await bg_target.evaluate(step["script"])
                    self.report.fuzz_actions_run.append(f"background:{step['name']}")
                except Exception as e:
                    self.report.errors.append(f"Background worker fuzz step '{step['name']}' failed: {e}")
                await asyncio.sleep(0.6)
            await asyncio.sleep(2.0)
            return

        try:
            session = await self._context.new_cdp_session(bg_target)
            await session.send("Network.enable")
            await session.send("Runtime.enable")

            def on_console_api(params):
                args = params.get("args", [])
                text = " ".join(str(a.get("value", a.get("description", ""))) for a in args)
                self._record_console(params.get("type", "log"), text, "background")

            def on_request_will_be_sent(params):
                req = params.get("request", {})
                url = req.get("url", "")
                evt = NetworkEvent(
                    request_id=params.get("requestId", str(uuid.uuid4())),
                    url=url,
                    method=req.get("method", "GET"),
                    host=urlparse(url).netloc,
                    post_data=req.get("postData"),
                    request_headers=req.get("headers", {}) or {},
                    resource_type=params.get("type", "Other"),
                    timestamp=time.time(),
                    source_target="background",
                )
                self.report.network_events.append(evt)
                _scan_and_record_leak(self.report, url, "URL", url, evt.method, "background", self._ignored_hosts)
                if evt.post_data:
                    _scan_and_record_leak(self.report, evt.post_data, "POST body", url, evt.method, "background", self._ignored_hosts)

            session.on("Runtime.consoleAPICalled", on_console_api)
            session.on("Network.requestWillBeSent", on_request_will_be_sent)

            for step in plan:
                try:
                    await session.send("Runtime.evaluate", {
                        "expression": step["script"],
                        "awaitPromise": False,
                    })
                    self.report.fuzz_actions_run.append(f"background:{step['name']}")
                except Exception as e:
                    self.report.errors.append(f"Background fuzz step '{step['name']}' failed: {e}")
                await asyncio.sleep(0.6)

            await asyncio.sleep(2.0)
        except Exception as e:
            self.report.errors.append(f"Background context fuzzing failed: {e}")

    async def _cleanup(self):
        if self._context is not None:
            try:
                await self._context.close()
            except Exception as e:
                logger.warning("Error closing browser context: %s", e)
            finally:
                self._context = None

        if self._playwright is not None:
            try:
                await self._playwright.stop()
            except Exception as e:
                logger.warning("Error stopping playwright: %s", e)
            finally:
                self._playwright = None

        if self._profile_dir and self._profile_dir.exists():
            try:
                shutil.rmtree(self._profile_dir, ignore_errors=True)
            except Exception as e:
                logger.warning("Error removing temp profile dir: %s", e)


# ---------------------------------------------------------------------------
# High-level orchestration entry point
# ---------------------------------------------------------------------------

async def run_full_detonation(
    unpacked_extension_dir: Path,
    extension_id: str,
    extension_name: str = "unknown",
    headless: bool = HEADLESS_DEFAULT,
) -> SandboxReport:
    honeypage_server = HoneypageServer()
    try:
        honeypage_server.start()
        urls = honeypage_server.urls()

        sandbox = ExtensionSandbox(
            unpacked_extension_dir=unpacked_extension_dir,
            extension_id=extension_id,
            extension_name=extension_name,
            headless=headless,
        )
        report = await sandbox.run(urls)
        return report
    finally:
        honeypage_server.stop()


def run_full_detonation_sync(
    unpacked_extension_dir: Path,
    extension_id: str,
    extension_name: str = "unknown",
    headless: bool = HEADLESS_DEFAULT,
) -> SandboxReport:
    return asyncio.run(
        run_full_detonation(unpacked_extension_dir, extension_id, extension_name, headless)
    )