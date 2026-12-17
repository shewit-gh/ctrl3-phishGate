"""URL rules: IP-literal hosts, punycode, look-alike domains, text/href mismatch.

Links are collected from the raw text of every part with a text type (plain,
HTML, calendar invitation, any other; message text or attached file; top level
or inside a forwarded message), so a link inside a hidden HTML element, a
comment or an event description still counts. For HTML parts the visible
anchor text is compared with the real target.
"""
from __future__ import annotations

import ipaddress
import re
from email.message import EmailMessage
from urllib.parse import urlparse

from .attachment_rules import all_text_parts, calendar_text
from .domains import is_lookalike, registrable
from .html_text import html_view

# The host may be an IPv6 address in square brackets: http://[2001:db8::10]/login
_URL_RE = re.compile(r"""https?://(?:\[[0-9a-f:.%]+\])?[^\s<>"')\]]*""", re.I)
# Other ways to write an IPv4 address that browsers accept: one number, hex or octal parts, fewer than four parts.
_NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$")


def _is_ip(host: str) -> bool:
    """True if the host is an address, not a name: IPv4 in any spelling, or IPv6."""
    host = host.rstrip(".")
    if not host:
        return False
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return True
    except ValueError:
        return bool(_NUMERIC_HOST_RE.match(host))
# Anchor text that is itself an address: "https://x.test/..", "www.x.test", or a bare "x.test".
_TEXT_URL_RE = re.compile(r"^(?:https?://|www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#].*)?$", re.I)


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _bodies(msg: EmailMessage):
    for part in all_text_parts(msg):
        ctype = part.get_content_type()
        try:
            text = part.get_content()
        except Exception:  # malformed part: skip, never crash the rule
            continue
        if not isinstance(text, str):
            continue
        yield ctype, calendar_text(text) if ctype == "text/calendar" else text


def check_urls(msg: EmailMessage) -> dict:
    urls: list[str] = []
    mismatched: list[str] = []
    hidden_text = comments = False
    for ctype, text in _bodies(msg):
        urls.extend(_URL_RE.findall(text))
        if ctype != "text/html":
            continue
        view = html_view(text)
        hidden_text, comments = hidden_text or view.hidden_text, comments or view.comments
        for href, anchor in view.links:
            shown = _TEXT_URL_RE.match(anchor.strip())
            target = _host(href)
            if shown and target and registrable(shown.group(1).lower().removeprefix("www.")) != registrable(target):
                mismatched.append(href)
    flagged = []
    for u in dict.fromkeys(urls):
        host = _host(u)
        reasons = []
        if _is_ip(host):
            reasons.append("ip_literal")
        if host.startswith("xn--") or ".xn--" in host:
            reasons.append("punycode")
        if is_lookalike(host):
            reasons.append("lookalike")
        if u in mismatched:
            reasons.append("text_href_mismatch")
        if reasons:
            flagged.append({"url": u[:200], "reasons": reasons})
    return {
        "link_count": len(urls),
        "suspicious_links": bool(flagged),
        "flagged": flagged,
        "hidden_html_text": hidden_text,      # text a reader cannot see: a signal, its content is not passed on
        "html_comments": comments,
    }
