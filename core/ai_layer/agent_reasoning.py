"""
AEGIS-CORE :: agent_reasoning.py

Deterministic, explainable risk-scoring engine ("agent") that synthesizes
dynamic sandbox findings into:
  - a 0-100 numeric threat score
  - a categorical verdict: BENIGN / SUSPICIOUS / MALICIOUS
  - a list of structured, plain-English threat indicators with evidence
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Set
from urllib.parse import urlparse

from config import SCORE_BENIGN_MAX, SCORE_SUSPICIOUS_MAX


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class ThreatIndicator:
    severity: str          # "critical" | "high" | "medium" | "low" | "info"
    title: str
    explanation: str
    points: int
    evidence: List[str] = field(default_factory=list)


@dataclass
class Verdict:
    score: int
    label: str              # BENIGN | SUSPICIOUS | MALICIOUS
    summary: str
    indicators: List[ThreatIndicator] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "label": self.label,
            "summary": self.summary,
            "indicators": [
                {
                    "severity": i.severity,
                    "title": i.title,
                    "explanation": i.explanation,
                    "points": i.points,
                    "evidence": i.evidence,
                }
                for i in self.indicators
            ],
        }


HIGH_RISK_PERMISSIONS = {
    "cookies", "history", "webRequest", "webRequestBlocking",
    "clipboardRead", "clipboardWrite", "debugger", "privacy",
    "management", "proxy", "declarativeNetRequest", "nativeMessaging",
    "<all_urls>", "tabs", "browsingData",
}

SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".tk", ".gq", ".ml", ".cf", ".pw", ".icu")

IGNORED_INTERNAL_HOSTS: Set[str] = {
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
}


# ---------------------------------------------------------------------------
# Core scoring engine
# ---------------------------------------------------------------------------

def _is_internal_host(host: str) -> bool:
    """Check if the hostname/netloc belongs to local honeypages or loopback."""
    if not host:
        return True
    host_clean = host.lower().strip()
    hostname = host_clean.split(":")[0]

    if hostname in IGNORED_INTERNAL_HOSTS:
        return True
    if hostname.endswith(".local") or hostname.endswith(".internal"):
        return True
    if ":8898" in host_clean or host_clean == "8898":
        return True

    return False


def _score_canary_leaks(report: Dict[str, Any], indicators: List[ThreatIndicator]) -> int:
    leaks = report.get("canary_leaks", [])
    if not leaks:
        return 0

    leaked_hosts = sorted({l["destination_host"] for l in leaks})
    leaked_tokens = sorted({l["token_name"] for l in leaks})

    high_value = {"crypto_seed_phrase", "crypto_private_key", "banking_password", "auth_bearer_token"}
    has_high_value = any(t in high_value for t in leaked_tokens)

    # Ground-truth weighting for confirmed data exfiltration
    base_points = 55 if has_high_value else 40

    extra_tokens = max(0, len(leaked_tokens) - 1)
    extra_hosts = max(0, len(leaked_hosts) - 1)
    points = base_points + min(extra_tokens * 10, 30) + min(extra_hosts * 5, 15)
    points = min(points, 100)

    evidence = [
        f"{l['token_name']} → {l['destination_host']} via {l['location']} ({l['method']}, {l['source_target']} context)"
        for l in leaks[:12]
    ]

    indicators.append(ThreatIndicator(
        severity="critical",
        title=f"Sensitive data exfiltration confirmed ({len(leaked_tokens)} token type(s), {len(leaked_hosts)} destination host(s))",
        explanation=(
            "The extension transmitted uniquely-tagged bait credentials that only existed on the "
            "honeypage back out over the network. This is direct, provable evidence the extension "
            "reads sensitive page data (passwords, session tokens, crypto keys, or cookies) and "
            "sends it to a remote or unexpected destination. A single confirmed leak is sufficient "
            "on its own to establish malicious data exfiltration behavior."
        ),
        points=points,
        evidence=evidence,
    ))
    return points


def _score_egress_volume(report: Dict[str, Any], indicators: List[ThreatIndicator]) -> int:
    events = report.get("network_events", [])
    external_hosts = sorted({
        e["host"] for e in events
        if e.get("host") and not _is_internal_host(e["host"])
    })[:15]

    external_requests = sum(
        1 for e in events
        if e.get("host") and not _is_internal_host(e["host"])
    )

    if external_requests <= 0:
        return 0

    points = 0
    if external_requests >= 30:
        points = 18
        sev = "high"
        desc = "an unusually high volume of"
    elif external_requests >= 10:
        points = 10
        sev = "medium"
        desc = "a moderate volume of"
    else:
        points = 4
        sev = "low"
        desc = "a small number of"

    indicators.append(ThreatIndicator(
        severity=sev,
        title=f"Outbound network activity: {external_requests} external request(s) observed",
        explanation=(
            f"During the detonation window the extension generated {desc} outbound network traffic "
            f"unrelated to normal page rendering. High-volume or unexpected network chatter — "
            f"especially from a background service worker with no visible UI reason to phone home — "
            f"is a common signature of telemetry beaconing, ad-fraud, or data harvesting."
        ),
        points=points,
        evidence=[f"Contacted host: {h}" for h in external_hosts],
    ))
    return points


def _score_suspicious_destinations(report: Dict[str, Any], indicators: List[ThreatIndicator]) -> int:
    events = report.get("network_events", [])
    suspicious_hosts = set()
    for e in events:
        host = (e.get("host") or "").lower()
        if not host or _is_internal_host(host):
            continue

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            suspicious_hosts.add(host)

        parsed_host = host.split(":")[0]
        if parsed_host.replace(".", "").isdigit() and parsed_host.count(".") == 3:
            suspicious_hosts.add(host)

    if not suspicious_hosts:
        return 0

    points = min(len(suspicious_hosts) * 8, 24)
    indicators.append(ThreatIndicator(
        severity="high",
        title=f"Traffic to suspicious-looking destination(s) ({len(suspicious_hosts)})",
        explanation=(
            "Some outbound requests targeted raw IP addresses or domains using TLDs frequently "
            "abused for low-cost, disposable malware C2 infrastructure. Legitimate extensions "
            "rarely need to talk to bare IPs or throwaway domains."
        ),
        points=points,
        evidence=[f"Suspicious destination: {h}" for h in sorted(suspicious_hosts)],
    ))
    return points


def _score_permissions(report: Dict[str, Any], indicators: List[ThreatIndicator]) -> int:
    perms = set(report.get("permissions_requested", []))
    risky = perms & HIGH_RISK_PERMISSIONS
    if not risky:
        return 0

    points = min(len(risky) * 5, 20)
    indicators.append(ThreatIndicator(
        severity="medium" if len(risky) < 3 else "high",
        title=f"Requests {len(risky)} high-risk browser permission(s)",
        explanation=(
            "The extension's manifest requests permissions that grant broad access to sensitive "
            "browser data or capabilities (e.g. reading cookies across all sites, intercepting "
            "network requests, or reading the clipboard). These are not inherently malicious, but "
            "they meaningfully expand what the extension *could* do if compromised or intentionally "
            "abusive."
        ),
        points=points,
        evidence=[f"Permission: {p}" for p in sorted(risky)],
    ))
    return points


def _score_console_errors(report: Dict[str, Any], indicators: List[ThreatIndicator]) -> int:
    logs = report.get("console_logs", [])
    errors = [l for l in logs if l.get("level") in ("error", "exception")]
    if not errors:
        return 0

    points = min(len(errors) * 2, 10)
    sev = "low" if points < 6 else "medium"
    indicators.append(ThreatIndicator(
        severity=sev,
        title=f"{len(errors)} runtime error(s) logged during execution",
        explanation=(
            "The extension threw JavaScript errors or exceptions while running against the "
            "honeypages. This can indicate fragile/obfuscated code, broken defensive checks meant "
            "to evade analysis environments, or incomplete functionality — all of which lower "
            "confidence in the extension's overall code quality and intent."
        ),
        points=points,
        evidence=[e.get("text", "")[:200] for e in errors[:8]],
    ))
    return points


def _score_sandbox_errors(report: Dict[str, Any], indicators: List[ThreatIndicator]) -> int:
    errors = report.get("errors", [])
    if not errors:
        return 0
    indicators.append(ThreatIndicator(
        severity="info",
        title="Analysis engine notes",
        explanation=(
            "Non-fatal issues occurred during dynamic analysis (e.g. background worker not found, "
            "a fuzz step failed). These do not directly affect scoring but may mean some behaviors "
            "were not fully exercised."
        ),
        points=0,
        evidence=errors[:10],
    ))
    return 0


def _label_from_score(score: int) -> str:
    if score <= SCORE_BENIGN_MAX:
        return "BENIGN"
    if score <= SCORE_SUSPICIOUS_MAX:
        return "SUSPICIOUS"
    return "MALICIOUS"


def _summary_for(label: str, score: int, indicators: List[ThreatIndicator]) -> str:
    critical_titles = [i.title for i in indicators if i.severity == "critical"]
    if label == "MALICIOUS":
        base = (
            f"AEGIS-CORE assigned a threat score of {score}/100 and classifies this extension as "
            f"MALICIOUS. Dynamic analysis produced direct, reproducible evidence of harmful behavior."
        )
        if critical_titles:
            base += " Most critically: " + "; ".join(critical_titles) + "."
        return base
    if label == "SUSPICIOUS":
        return (
            f"AEGIS-CORE assigned a threat score of {score}/100 and classifies this extension as "
            f"SUSPICIOUS. Several behaviors observed during dynamic detonation warrant manual review "
            f"before this extension is trusted, even though no confirmed data exfiltration was proven."
        )
    return (
        f"AEGIS-CORE assigned a threat score of {score}/100 and classifies this extension as "
        f"BENIGN. No credential/token exfiltration, suspicious network destinations, or high-risk "
        f"behavior patterns were observed during dynamic detonation against instrumented honeypages."
    )


def compute_verdict(sandbox_report: Dict[str, Any]) -> Verdict:
    indicators: List[ThreatIndicator] = []
    score = 0

    score += _score_canary_leaks(sandbox_report, indicators)
    score += _score_egress_volume(sandbox_report, indicators)
    score += _score_suspicious_destinations(sandbox_report, indicators)
    score += _score_permissions(sandbox_report, indicators)
    score += _score_console_errors(sandbox_report, indicators)
    _score_sandbox_errors(sandbox_report, indicators)

    score = max(0, min(100, score))
    label = _label_from_score(score)

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    indicators.sort(key=lambda i: sev_rank.get(i.severity, 5))

    summary = _summary_for(label, score, indicators)

    if not indicators:
        indicators.append(ThreatIndicator(
            severity="info",
            title="No anomalous behavior detected",
            explanation=(
                "The extension did not interact with the honeypages' sensitive fields/storage in a "
                "way that triggered any exfiltration, and generated no suspicious network traffic "
                "during the observation window."
            ),
            points=0,
            evidence=[],
        ))

    return Verdict(score=score, label=label, summary=summary, indicators=indicators)