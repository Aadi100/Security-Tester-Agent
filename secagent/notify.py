"""Alerts for scheduled rescans: a chat webhook (Slack, Discord, Microsoft Teams, Google Chat or any JSON endpoint) and email.

Secrets never live in the database: a schedule stores the *name* of the environment variable that holds the webhook
URL, and email uses SECAGENT_SMTP_* variables. Alerts carry only severity, title and location of each finding,
never evidence, code or patches, because chat rooms and mailboxes are read by more people than the scan report.
"""
from __future__ import annotations

import json
import os
import re
import smtplib
import ssl
import urllib.parse
import urllib.request
from email.message import EmailMessage

ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
EMAIL_RE = re.compile(r"^[^@\s,;<>]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


class NotifyError(Exception):
    pass


def compose(title: str, d: dict | None, link: str | None, extra: str = "", limit: int = 15,
            show: list[dict] | None = None, min_severity: str | None = None) -> tuple[str, str]:
    """Return (subject, plain-text body). `show` is the subset of new findings to list (default: all new)."""
    lines = []
    if extra:
        lines.append(extra)
    if d:
        show = d["new"] if show is None else show
        if d.get("baseline"):
            lines.append(f"First run of this schedule: {len(d['new'])} issue(s) found. Later runs alert only on new ones.")
        else:
            lines.append(f"{len(d['new'])} new, {len(d['fixed'])} fixed, {d['still_open']} still open.")
        if show:
            lines.append("")
            lines.append(f"New issues ({min_severity} or worse):" if min_severity else "New issues:")
            lines += [f"{ICON.get(x['severity'], '')} {x['severity']}: {x['title']} ({x['location']})" for x in show[:limit]]
            if len(show) > limit:
                lines.append(f"… and {len(show) - limit} more")
        if d["fixed"]:
            lines.append("")
            lines.append(f"Fixed since last run: {len(d['fixed'])}")
    if link:
        lines.append("")
        lines.append(f"Open in secagent: {link}")
    return title, "\n".join(lines)


def _payload(url: str, subject: str, body: str, data: dict) -> dict:
    host = urllib.parse.urlparse(url).hostname or ""
    text = f"*{subject}*\n{body}"
    if host == "hooks.slack.com":
        return {"text": text}
    if host.endswith("discord.com") or host.endswith("discordapp.com"):
        return {"content": f"**{subject}**\n{body}"[:1990]}
    if host == "chat.googleapis.com":
        return {"text": text}
    if host.endswith("webhook.office.com") or host.endswith("logic.azure.com") or host.endswith("powerplatform.com"):
        return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
            "type": "AdaptiveCard", "version": "1.4", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "body": [{"type": "TextBlock", "text": subject, "weight": "Bolder", "wrap": True},
                     {"type": "TextBlock", "text": body, "wrap": True}]}}]}
    return {"subject": subject, "text": body, **data}


def send_webhook(env_name: str, subject: str, body: str, data: dict | None = None, opener=None, timeout: int = 15) -> str:
    if not ENV_NAME_RE.match(env_name or ""):
        raise NotifyError("webhook setting must be an environment variable name")
    url = os.environ.get(env_name, "").strip()
    if not url:
        raise NotifyError(f"environment variable {env_name} is not set on the server")
    p = urllib.parse.urlparse(url)
    local = p.hostname in ("localhost", "127.0.0.1", "::1")
    if p.scheme != "https" and not (p.scheme == "http" and local):
        raise NotifyError("webhook URL must use https://")
    req = urllib.request.Request(url, data=json.dumps(_payload(url, subject, body, data or {})).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "secagent-alerts"})
    try:
        with (opener or urllib.request.urlopen)(req, timeout=timeout) as r:
            return f"webhook answered {getattr(r, 'status', 200)}"
    except Exception as e:  # noqa: BLE001
        raise NotifyError(f"webhook failed: {str(e)[:200]}") from None


def smtp_configured() -> bool:
    return bool(os.environ.get("SECAGENT_SMTP_HOST") and os.environ.get("SECAGENT_SMTP_FROM"))


def send_email(to: str, subject: str, body: str, smtp_factory=None) -> str:
    rcpts = [x.strip() for x in re.split(r"[,;]", to or "") if x.strip()]
    if not rcpts or len(rcpts) > 10 or not all(EMAIL_RE.match(x) for x in rcpts):
        raise NotifyError("enter up to 10 email addresses separated by commas")
    if not smtp_configured():
        raise NotifyError("email is not set up: set SECAGENT_SMTP_HOST and SECAGENT_SMTP_FROM on the server")
    host = os.environ["SECAGENT_SMTP_HOST"]
    port = int(os.environ.get("SECAGENT_SMTP_PORT", "587"))
    msg = EmailMessage()
    msg["From"] = os.environ["SECAGENT_SMTP_FROM"]
    msg["To"] = ", ".join(rcpts)
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        if smtp_factory:
            s = smtp_factory(host, port)
        elif port == 465:
            s = smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=20)
        else:
            s = smtplib.SMTP(host, port, timeout=20)
        with s:
            if port != 465 and not smtp_factory:
                s.starttls(context=ssl.create_default_context())
            user = os.environ.get("SECAGENT_SMTP_USER")
            if user:
                s.login(user, os.environ.get("SECAGENT_SMTP_PASSWORD", ""))
            s.send_message(msg)
    except NotifyError:
        raise
    except Exception as e:  # noqa: BLE001
        raise NotifyError(f"email failed: {str(e)[:200]}") from None
    return f"emailed {len(rcpts)} recipient(s)"


def deliver(channels: dict, subject: str, body: str, data: dict | None = None) -> list[str]:
    """Send to every configured channel; returns one result line per channel (errors included, never raised)."""
    out = []
    if channels.get("webhook_env"):
        try:
            out.append(send_webhook(channels["webhook_env"], subject, body, data))
        except NotifyError as e:
            out.append(str(e))
    if channels.get("email_to"):
        try:
            out.append(send_email(channels["email_to"], subject, body))
        except NotifyError as e:
            out.append(str(e))
    return out
