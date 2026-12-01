"""Extract indicators of compromise (IoCs) from free text: reports, emails, tickets, logs.

Handles the defanged forms analysts use when sharing indicators (hxxp, [.], (.), [:], [@])
and returns each indicator once, refanged, with its type.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

# TLDs are restricted to letters (2-24 chars) so that file names like "report.pdf" or
# "invoice.docx" are filtered out below by the extension list instead of being reported.
_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "ps1", "vbs", "js", "jar", "zip", "rar", "7z", "doc", "docx",
    "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "txt", "log", "csv", "json", "xml",
    "html", "htm", "png", "jpg", "jpeg", "gif", "lnk", "iso", "img", "msi", "hta", "py", "sh",
}

_PATTERNS = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\])}]+", re.IGNORECASE),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b"),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "domain": re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"),
}

_REFANG = [
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[/\]"), "/"),
]


@dataclass(frozen=True)
class IOC:
    type: str
    value: str

    def defanged(self) -> str:
        return defang(self.value)


def refang(text: str) -> str:
    """Turn 'hxxp://evil[.]com' back into 'http://evil.com'."""
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def defang(value: str) -> str:
    """Make an indicator safe to paste in tickets and chats (no clickable links)."""
    value = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    value = value.replace("://", "[://]") if value.lower().startswith("ftp") else value
    return value.replace(".", "[.]").replace("@", "[@]")


# Two-letter country-code TLDs are always accepted; longer TLDs must be in this list, which
# keeps code tokens such as "Net.WebClient" or "System.IO" out of the results.
_GENERIC_TLDS = {
    "com", "net", "org", "info", "biz", "edu", "gov", "mil", "int", "eu", "asia", "name", "mobi",
    "pro", "app", "dev", "cloud", "online", "site", "club", "top", "xyz", "live", "tech", "shop",
    "store", "space", "fun", "icu", "win", "bid", "loan", "work", "click", "link", "website",
    "host", "today", "news", "email", "support", "services", "digital", "network", "zip", "mov",
}


def _plausible_domain(value: str) -> bool:
    tld = value.rsplit(".", 1)[-1].lower()
    if tld in _FILE_EXTENSIONS:
        return False
    return len(tld) == 2 or tld in _GENERIC_TLDS


# Internal and special-purpose ranges that are never useful as external indicators.
# Documentation ranges (TEST-NET) are kept on purpose: training material and samples use them.
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
)]


def _is_public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    return not any(ip in net for net in _INTERNAL_NETS)


def extract(text: str, include_private_ips: bool = False) -> list[IOC]:
    """Return unique IoCs found in ``text``, in order of first appearance."""
    clean = refang(text)
    found: list[IOC] = []
    seen: set[tuple[str, str]] = set()
    consumed: list[tuple[int, int]] = []  # spans already claimed by a more specific type

    def overlaps(span: tuple[int, int]) -> bool:
        return any(span[0] < end and start < span[1] for start, end in consumed)

    for ioc_type in ("url", "email", "sha256", "sha1", "md5", "cve", "ipv4", "domain"):
        for match in _PATTERNS[ioc_type].finditer(clean):
            span = match.span()
            if overlaps(span):
                continue
            value = match.group(0).rstrip(".,;:")
            if ioc_type == "ipv4" and not include_private_ips and not _is_public_ip(value):
                consumed.append(span)
                continue
            if ioc_type == "domain":
                if not _plausible_domain(value):
                    continue
                value = value.lower()
            if ioc_type in ("md5", "sha1", "sha256"):
                value = value.lower()
            if ioc_type == "cve":
                value = value.upper()
            consumed.append(span)
            key = (ioc_type, value)
            if key not in seen:
                seen.add(key)
                found.append(IOC(ioc_type, value))
    # URLs and e-mail addresses also yield their domain, which is what usually gets blocked
    for item in list(found):
        host = None
        if item.type == "url":
            host = re.sub(r"^[a-z]+://", "", item.value, flags=re.IGNORECASE).split("/")[0].split(":")[0]
        elif item.type == "email":
            host = item.value.split("@", 1)[1]
        if host and not _PATTERNS["ipv4"].fullmatch(host) and ("domain", host.lower()) not in seen:
            seen.add(("domain", host.lower()))
            found.append(IOC("domain", host.lower()))
    # keep the output in reading order
    order = {ioc.value: clean.lower().find(ioc.value.lower()) for ioc in found}
    return sorted(found, key=lambda i: (order[i.value], i.type != "domain"))
