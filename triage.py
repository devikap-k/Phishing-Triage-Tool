#!/usr/bin/env python3
"""Phishing triage tool.

  python3 triage.py EMAIL.eml             check one email (offline)
  python3 triage.py EMAIL.eml --lookup    also ask VirusTotal and AbuseIPDB
"""
import base64
import hashlib
import html
import ipaddress
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CACHE_FILE = ROOT / "cache.json"

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "rebrand.ly", "cutt.ly", "cutt.us"}
RISKY_TYPES = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".iso", ".img",
               ".lnk", ".hta", ".docm", ".xlsm", ".jar")
ARCHIVES_AND_PAGES = (".zip", ".rar", ".7z", ".htm", ".html", ".shtml")
URGENT = ("urgent", "immediately", "verify your", "suspended", "unusual activity",
          "confirm your", "password", "account will be", "click here", "limited time",
          "you have won", "gift card")
BRANDS = ("paypal", "microsoft", "apple", "amazon", "netflix", "google", "facebook",
          "dhl", "fedex", "linkedin")

VERDICT_SUSPICIOUS = 3
VERDICT_MALICIOUS = 6


# ---------- reading the email ----------

def load(path):
    with open(path, "rb") as f:
        return BytesParser(policy=policy.compat32).parse(f)


def address_domain(value):
    address = parseaddr(str(value or ""))[1]
    return address.rsplit("@", 1)[-1].lower().strip(">. ") if "@" in address else ""


def base_domain(host):
    """mail.example.co.in -> example.co.in (simple rule, not a full suffix list)."""
    parts = host.split(".")
    if len(parts) > 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def hostname(url):
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def decode(part):
    data = part.get_payload(decode=True) or b""
    try:
        return data.decode(part.get_content_charset() or "utf-8", errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def extract(msg):
    """Return (all text, list of URLs, list of (link text, URL), list of (name, sha256))."""
    text, urls, links, attachments = [], [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = str(part.get_filename() or "")
        if name or part.get_content_disposition() == "attachment":
            data = part.get_payload(decode=True) or b""
            attachments.append((name or "unnamed", hashlib.sha256(data).hexdigest()))
            continue
        if part.get_content_maintype() != "text":
            continue
        body = decode(part)
        if part.get_content_subtype() == "html":
            for href, label in re.findall(
                    r"<a\b[^>]*?href\s*=\s*[\"']?(https?://[^\"'\s>]+)[^>]*>(.*?)</a>",
                    body, re.I | re.S):
                url = html.unescape(href)
                urls.append(url)
                links.append((html.unescape(re.sub(r"<[^>]+>", "", label)).strip(), url))
            text.append(html.unescape(re.sub(r"<[^>]+>", " ", body)))
        else:
            urls += re.findall(r"https?://[^\s<>\"')\]]+", body)
            text.append(body)
    return " ".join(text), list(dict.fromkeys(urls)), links, attachments


def sender_ip(msg):
    headers = " ".join(str(v) for name in ("Authentication-Results", "Received-SPF")
                       for v in msg.get_all(name, []))
    candidates = re.findall(r"(?:sender IP is |client-ip=)([0-9a-fA-F.:]+)", headers)
    for received in msg.get_all("Received", []):
        candidates += re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", str(received))
    for ip in candidates:
        ip = ip.rstrip(".:")
        if is_ip(ip) and ipaddress.ip_address(ip).is_global:
            return ip
    return ""


# ---------- online lookups (cached) ----------

class Lookup:
    def __init__(self):
        self.keys = {}
        env = ROOT / ".env"
        if env.exists():
            for line in env.read_text().splitlines():
                if "=" in line and not line.startswith("#"):
                    name, value = line.split("=", 1)
                    self.keys[name.strip()] = value.strip()
        self.cache = json.loads(CACHE_FILE.read_text()) if CACHE_FILE.exists() else {}
        self.stopped = set()

    def _get(self, service, cache_key, url, headers, wait):
        if cache_key in self.cache:
            return self.cache[cache_key]
        if service in self.stopped:
            return None
        time.sleep(wait)
        try:
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=30) as response:
                result = json.load(response)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                print(f"{service} stopped: HTTP {error.code} (check the key or daily limit)")
                self.stopped.add(service)
                return None
            result = {}  # not known to the service
        except (urllib.error.URLError, TimeoutError) as error:
            print(f"{service} lookup failed: {error}")
            return None
        self.cache[cache_key] = result
        CACHE_FILE.write_text(json.dumps(self.cache))
        return result

    def virustotal(self, kind, value):
        """kind is 'files' or 'domains'. Returns the number of engines flagging it, or None."""
        key = self.keys.get("VT_API_KEY")
        if not key:
            return None
        result = self._get("VirusTotal", f"vt:{kind}:{value}",
                           f"https://www.virustotal.com/api/v3/{kind}/{urllib.parse.quote(value)}",
                           {"x-apikey": key}, wait=16)  # free limit: 4 per minute
        stats = ((result or {}).get("data", {}).get("attributes", {})
                 .get("last_analysis_stats"))
        return stats.get("malicious", 0) if stats else None

    def abuseipdb(self, ip):
        key = self.keys.get("ABUSEIPDB_API_KEY")
        if not key:
            return None
        query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        result = self._get("AbuseIPDB", f"ip:{ip}",
                           f"https://api.abuseipdb.com/api/v2/check?{query}",
                           {"Key": key, "Accept": "application/json"}, wait=1)
        return (result or {}).get("data", {}).get("abuseConfidenceScore")


# ---------- scoring ----------

def analyse(path, lookup=None, vt_limit=2):
    msg = load(path)
    text, urls, links, attachments = extract(msg)
    findings = []  # (points, reason)

    def add(points, reason):
        findings.append((points, reason))

    auth = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    results = {}
    for check in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{check}=(\w+)", auth, re.I)
        results[check] = match.group(1).lower() if match else "not found"
    if results["spf"] in ("fail", "softfail"):
        add(2, f"SPF {results['spf']}")
    if results["dkim"] == "fail":
        add(1, "DKIM fail")
    if results["dmarc"] == "fail":
        add(3, "DMARC fail")

    sender = str(msg.get("From", ""))
    from_domain = address_domain(sender)
    is_list = any(msg.get(h) for h in ("List-Id", "List-Post", "Mailing-List"))
    for header, points in (("Reply-To", 2), ("Return-Path", 1)):
        other = address_domain(msg.get(header))
        if not is_list and other and from_domain and base_domain(other) != base_domain(from_domain):
            add(points, f"{header} domain ({other}) differs from From ({from_domain})")

    display = parseaddr(sender)[0].lower()
    for brand in BRANDS:
        if re.search(rf"\b{brand}\b", display) and brand not in base_domain(from_domain):
            add(2, f"Sender name says {brand}, but the domain is {from_domain or 'unreadable'}")
            break

    hosts = [h for h in (hostname(u) for u in urls) if h]
    if any(is_ip(h) for h in hosts):
        add(3, "A link goes to a raw IP address")
    if any("xn--" in h for h in hosts):
        add(2, "A link uses a punycode (lookalike) domain")
    if any(h in SHORTENERS for h in hosts):
        add(2, "A link uses a URL shortener")
    for label, url in links:
        shown = re.match(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:/|$)", label.lower())
        if shown and hostname(url) and base_domain(shown.group(1)) != base_domain(hostname(url)):
            add(2, f"Link text shows {shown.group(1)} but goes to {hostname(url)}")
            break

    words = (str(msg.get("Subject", "")) + " " + text).lower()
    found = [w for w in URGENT if w in words]
    if found:
        add(min(len(found), 2), "Pressure or credential wording: " + ", ".join(found[:4]))

    # Lure wording, and links unrelated to the sender
    LURES = ("bonus", "spins", "casino", "singles", "jackpot", "winner", "reward", "chat with me")
    lures = [w for w in LURES if re.search(rf"\b{w}\b", words)]
    if lures:
        add(2, "Lure wording: " + ", ".join(lures[:4]))
    if not is_list and from_domain and hosts and all(
            base_domain(h) != base_domain(from_domain) for h in hosts):
        add(1, "No link goes to the sender's domain")

    for name, _ in attachments:
        lower = name.lower()
        if lower.endswith(RISKY_TYPES):
            add(4, f"Risky attachment type: {name}")
        elif lower.endswith(ARCHIVES_AND_PAGES):
            add(3, f"Archive or web page attachment: {name}")

    ip = sender_ip(msg)
    if lookup:
        targets = [("files", digest, name) for name, digest in attachments]
        targets += [("domains", h, h) for h in dict.fromkeys(hosts) if not is_ip(h)]
        for kind, value, label in targets[:vt_limit]:
            bad = lookup.virustotal(kind, value)
            if bad and bad >= 3:
                add(5, f"VirusTotal: {bad} engines flag {label}")
            elif bad:
                add(2, f"VirusTotal: {bad} engine(s) flag {label}")
        if ip:
            score = lookup.abuseipdb(ip)
            if score is not None and score >= 50:
                add(3, f"AbuseIPDB: sender IP {ip} has confidence score {score}")

    total = sum(points for points, _ in findings)
    verdict = ("MALICIOUS" if total >= VERDICT_MALICIOUS
               else "SUSPICIOUS" if total >= VERDICT_SUSPICIOUS else "SAFE")
    return {"file": Path(path).name, "from": sender, "subject": str(msg.get("Subject", "")),
            "auth": results, "ip": ip, "urls": urls, "attachments": attachments,
            "findings": findings, "score": total, "verdict": verdict}


def defang(text):
    """Make links and addresses unclickable in reports."""
    return text.replace("http", "hxxp").replace(".", "[.]")


def ticket(r):
    lines = ["=== PHISHING TRIAGE TICKET ===",
             f"File    : {r['file']}",
             f"From    : {defang(r['from'])}",
             f"Subject : {r['subject']}",
             f"Verdict : {r['verdict']} (score {r['score']})",
             "Auth    : " + ", ".join(f"{k.upper()}={v}" for k, v in r["auth"].items()),
             f"IP      : {defang(r['ip']) or 'not found'}",
             "", "Reasons:"]
    lines += [f"  +{p}  {reason}" for p, reason in r["findings"]] or ["  none"]
    lines += ["", "Links:"] + ([f"  {defang(u)}" for u in r["urls"][:10]] or ["  none"])
    lines += ["", "Attachments (name, SHA-256):"]
    lines += [f"  {n}  {d}" for n, d in r["attachments"]] or ["  none"]
    action = {"MALICIOUS": "Escalate to L2, block the sender and links, search for other recipients.",
              "SUSPICIOUS": "Review manually before closing.",
              "SAFE": "No indicators found by these rules. Close unless the user reports more."}
    return "\n".join(lines + ["", "Suggested action: " + action[r["verdict"]]])


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--lookup"]
    if len(args) != 1:
        sys.exit(__doc__)
    sys.stdout.reconfigure(errors="replace")
    report = ticket(analyse(args[0], Lookup() if "--lookup" in sys.argv else None))
    print(report)
    out = ROOT / "reports" / (Path(args[0]).stem + ".txt")
    out.write_text(report, encoding="utf-8", errors="replace")
    print(f"\nSaved to {out}")
