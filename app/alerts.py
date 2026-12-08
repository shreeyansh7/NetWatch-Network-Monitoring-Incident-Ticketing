"""Rate-limited alert dispatcher (webhook + SMTP email) for NetWatch incidents."""
from collections import deque
from email.message import EmailMessage
import json
import logging
import os
import smtplib
import ssl
import threading
import time
import urllib.request

import certifi

from . import db

logger = logging.getLogger("netwatch.alerts")
_SSL_CTX = ssl.create_default_context(cafile=certifi.where())


def _parse_bool(val: str | None, default: bool = False) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class AlertDispatcher:
    """Dispatches incident alerts over webhook/SMTP with per-key and global rate limits."""

    def __init__(
        self,
        cooldown_seconds: float | None = None,
        max_per_hour: int | None = None,
        webhook_url: str | None = None,
        smtp_host: str | None = None,
        smtp_port: int | None = None,
        smtp_user: str | None = None,
        smtp_pass: str | None = None,
        alert_from: str | None = None,
        alert_to: str | None = None,
        smtp_tls: bool | None = None,
        alert_on_resolve: bool | None = None,
        timeout: float = 5.0,
    ):
        self.cooldown_seconds = (
            float(os.environ.get("NETWATCH_ALERT_COOLDOWN", "300"))
            if cooldown_seconds is None
            else float(cooldown_seconds)
        )
        self.max_per_hour = (
            int(os.environ.get("NETWATCH_ALERT_MAX_PER_HOUR", "20"))
            if max_per_hour is None
            else int(max_per_hour)
        )
        self.webhook_url = (
            os.environ.get("NETWATCH_WEBHOOK_URL", "").strip()
            if webhook_url is None
            else webhook_url.strip()
        )
        self.smtp_host = (
            os.environ.get("NETWATCH_SMTP_HOST", "").strip()
            if smtp_host is None
            else smtp_host.strip()
        )
        self.smtp_port = (
            int(os.environ.get("NETWATCH_SMTP_PORT", "587"))
            if smtp_port is None
            else int(smtp_port)
        )
        self.smtp_user = (
            os.environ.get("NETWATCH_SMTP_USER", "").strip()
            if smtp_user is None
            else smtp_user.strip()
        )
        self.smtp_pass = (
            os.environ.get("NETWATCH_SMTP_PASS", "")
            if smtp_pass is None
            else smtp_pass
        )
        self.alert_from = (
            os.environ.get("NETWATCH_ALERT_FROM", self.smtp_user or "netwatch@localhost").strip()
            if alert_from is None
            else alert_from.strip()
        )
        raw_to = os.environ.get("NETWATCH_ALERT_TO", "") if alert_to is None else alert_to
        self.alert_to = [addr.strip() for addr in raw_to.split(",") if addr.strip()]
        self.smtp_tls = (
            _parse_bool(os.environ.get("NETWATCH_SMTP_TLS"), default=True)
            if smtp_tls is None
            else bool(smtp_tls)
        )
        self.alert_on_resolve = (
            _parse_bool(os.environ.get("NETWATCH_ALERT_ON_RESOLVE"), default=False)
            if alert_on_resolve is None
            else bool(alert_on_resolve)
        )
        self.timeout = float(timeout)
        self._lock = threading.Lock()
        self._last_sent: dict[tuple[str, str], float] = {}
        self._sent_window: deque[float] = deque()

    def _allow(self, key: tuple[str, str], now: float) -> tuple[bool, str | None]:
        with self._lock:
            last = self._last_sent.get(key)
            if last is not None and (now - last) < self.cooldown_seconds:
                remaining = int(round(self.cooldown_seconds - (now - last)))
                return False, f"cooldown active ({remaining}s remaining)"

            cutoff = now - 3600.0
            while self._sent_window and self._sent_window[0] < cutoff:
                self._sent_window.popleft()
            if self.max_per_hour > 0 and len(self._sent_window) >= self.max_per_hour:
                return False, f"global rate limit ({self.max_per_hour}/hr reached)"

            self._last_sent[key] = now
            self._sent_window.append(now)
            return True, None

    def _send_webhook(self, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.webhook_url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "NetWatch/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout, context=_SSL_CTX) as resp:
            if resp.status >= 400:
                raise RuntimeError(f"Webhook returned HTTP {resp.status}")

    def _send_email(self, subject: str, body_text: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = self.alert_from
        msg["To"] = ", ".join(self.alert_to)
        msg.set_content(body_text)
        with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=self.timeout) as server:
            if self.smtp_tls:
                server.starttls(context=_SSL_CTX)
            if self.smtp_user:
                server.login(self.smtp_user, self.smtp_pass)
            server.send_message(msg)

    def notify(
        self,
        event: str,
        target: str,
        itype: str,
        severity: str,
        detail: str = "",
        now: float | None = None,
    ) -> list[dict]:
        """Send alerts for an incident event if allowed by rate limits."""
        if event == "incident_resolved" and not self.alert_on_resolve:
            return []

        ts = time.time() if now is None else now
        allowed, reason = self._allow((target, itype), ts)
        if not allowed:
            logger.info("Alert suppressed for %s (%s): %s", target, itype, reason)
            db.add_alert(target, itype, severity, "rate_limiter", "rate_limited", reason or "")
            return [{"channel": "rate_limiter", "status": "rate_limited", "detail": reason}]

        label = "RESOLVED" if event == "incident_resolved" else "OPENED"
        summary = f"[NetWatch] {severity.upper()} {label}: {target} ({itype})"
        text = f"{summary}\nDetail: {detail or '-'}"
        payload = {
            "source": "netwatch",
            "event": event,
            "target": target,
            "type": itype,
            "severity": severity,
            "detail": detail,
            "timestamp": ts,
            "text": text,
        }

        results = []
        if self.webhook_url:
            try:
                self._send_webhook(payload)
                db.add_alert(target, itype, severity, "webhook", "sent", detail)
                results.append({"channel": "webhook", "status": "sent", "detail": detail})
            except Exception as e:
                logger.warning("Webhook alert failed for %s: %s", target, e)
                db.add_alert(target, itype, severity, "webhook", "failed", str(e))
                results.append({"channel": "webhook", "status": "failed", "detail": str(e)})

        if self.smtp_host and self.alert_to:
            try:
                self._send_email(summary, text)
                db.add_alert(target, itype, severity, "email", "sent", detail)
                results.append({"channel": "email", "status": "sent", "detail": detail})
            except Exception as e:
                logger.warning("Email alert failed for %s: %s", target, e)
                db.add_alert(target, itype, severity, "email", "failed", str(e))
                results.append({"channel": "email", "status": "failed", "detail": str(e)})

        if not results:
            logger.warning("ALERT %s | %s", summary, detail or "-")
            db.add_alert(target, itype, severity, "log", "logged", detail)
            results.append({"channel": "log", "status": "logged", "detail": detail})

        return results
