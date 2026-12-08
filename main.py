#!/usr/bin/env python3
"""HCO SECRET SENTINEL: passive secret-pattern scanner.

Use only on repositories, websites, and projects you own or are authorized to assess.
This tool does not exploit targets, log in, submit forms, validate credentials, or
execute downloaded code. Website scanning is limited to a small number of public,
same-host HTTP(S) pages.
"""
import argparse
import html
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import webbrowser
from collections import Counter
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse, urldefrag
from urllib.request import Request, build_opener, HTTPRedirectHandler

VERSION = "2.2.1"
YOUTUBE_URL = "https://youtube.com/@hackers_colony_tech?si=gR59rqMsvY_X0v3s"
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_SITE_PAGES = 15
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip", ".gz",
    ".mp4", ".mp3", ".exe", ".dll", ".so", ".pyc", ".sqlite", ".db",
    ".woff", ".woff2"
}
PLACEHOLDER_WORDS = (
    "example", "sample", "dummy", "placeholder", "your_", "xxxx",
    "changeme", "replace_me", "redacted", "fake_", "test_token"
)

RULES = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "HIGH"),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "HIGH"),
    ("GitHub Token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), "HIGH"),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "HIGH"),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "CRITICAL"),
    ("API Key Assignment", re.compile(r"""(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*['"]?([A-Za-z0-9_./+=-]{16,})"""), "HIGH"),
    ("Password Assignment", re.compile(r"""(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*['"]?([^\s,;'"<>]{6,})"""), "MEDIUM"),
    ("Bearer Token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"), "HIGH"),
    ("Database URL Credentials", re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^:\s/]+:[^@\s/]+@"), "HIGH"),
]
SCAN_LOG = []

ENTROPY_ASSIGNMENT = re.compile(
    r"""(?i)\b(?:secret|token|auth[_-]?key)\b\s*[:=]\s*['"]?([A-Za-z0-9_./+=-]{24,})"""
)



# ANSI colors (automatically disabled when output is redirected or NO_COLOR is set)
class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"


def enable_colors():
    global COLOR
    COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    if not COLOR:
        for name in ("RESET", "BOLD", "DIM", "RED", "GREEN", "YELLOW",
                     "BLUE", "MAGENTA", "CYAN", "WHITE"):
            setattr(C, name, "")


def paint(text, color):
    return f"{color}{text}{C.RESET}"


def report_destinations():
    """Always save inside Termux; also save to shared phone storage when available."""
    destinations = [Path.cwd() / "hco-reports"]
    shared = Path.home() / "storage" / "shared" / "Download" / "HCO-SECRET-SENTINEL"
    # Termux:API storage symlink is normally ~/storage/shared after termux-setup-storage.
    if shared.parent.parent.exists():
        destinations.append(shared / "hco-reports")
    return destinations


def save_reports_everywhere(target, findings, scanned_count):
    saved = []
    errors = []
    for folder in report_destinations():
        try:
            json_file, html_file = write_reports(
                target, findings, scanned_count, folder
            )
            saved.append((json_file, html_file))
        except OSError as exc:
            errors.append(f"{folder}: {exc}")
    if not saved:
        raise OSError("Could not save reports: " + "; ".join(errors))
    return saved, errors


def print_banner():
    print()
    print(paint("╔══════════════════════════════════════════════════════════════╗", C.CYAN))
    print(paint("║", C.CYAN) + paint("              HCO SECRET SENTINEL", C.BOLD + C.GREEN) +
          paint("                    ║", C.CYAN))
    print(paint("║", C.CYAN) + paint("             PASSIVE SECRET SCANNER", C.BOLD + C.WHITE) +
          paint("                  ║", C.CYAN))
    print(paint("╠══════════════════════════════════════════════════════════════╣", C.CYAN))
    print(paint("║", C.CYAN) + f"  Version : {paint(VERSION, C.YELLOW):<50}" + paint("║", C.CYAN))
    print(paint("║", C.CYAN) + f"  Author  : {paint('Azhar — HCO Team', C.MAGENTA):<50}" + paint("║", C.CYAN))
    print(paint("║", C.CYAN) + f"  Modes   : {paint('Website  •  Git  •  Local folder', C.GREEN):<50}" + paint("║", C.CYAN))
    print(paint("╚══════════════════════════════════════════════════════════════╝", C.CYAN))
    print(paint("  Use only on systems and websites you own or are authorized to scan.", C.YELLOW))
    print()


def open_youtube():
    """Ask Android/desktop to open the channel; fallback to browser."""
    commands = []
    if shutil.which("termux-open-url"):
        commands.append(["termux-open-url", YOUTUBE_URL])
    elif shutil.which("am") and os.environ.get("PREFIX", "").startswith("/data/data/com.termux"):
        commands.append(["am", "start", "-a", "android.intent.action.VIEW", "-d", YOUTUBE_URL])
    elif shutil.which("xdg-open"):
        commands.append(["xdg-open", YOUTUBE_URL])

    for command in commands:
        try:
            subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except OSError:
            continue
    try:
        return bool(webbrowser.open(YOUTUBE_URL))
    except Exception:
        return False


def youtube_countdown():
    print(paint("╭─ HCO COMMUNITY SUPPORT ─────────────────────────────────────╮", C.MAGENTA))
    print(paint("│", C.MAGENTA) + paint("  This tool is FREE right now.", C.BOLD + C.GREEN))
    print(paint("│", C.MAGENTA) + "  We will redirect you to our HCO YouTube channel.")
    print(paint("│", C.MAGENTA) + "  Please support us: SUBSCRIBE and press the BELL icon.")
    print(paint("│", C.MAGENTA) + "  After YouTube opens, come back here and press ENTER.")
    print(paint("╰──────────────────────────────────────────────────────────────╯", C.MAGENTA))
    print()
    for number in range(9, -1, -1):
        print("\r" + paint(f"  ▶ Opening HCO YouTube in  {number}  ", C.BOLD + C.YELLOW),
              end="", flush=True)
        time.sleep(1)
    print("\n" + paint("  ↗ Opening YouTube channel...", C.BOLD + C.GREEN))
    opened = open_youtube()
    if not opened:
        print(paint("  ! Could not launch the app automatically. Open this link:", C.YELLOW))
        print(paint("  " + YOUTUBE_URL, C.CYAN))
    input(paint("\n  ← Come back to Termux and press ENTER to start scanning: ", C.BOLD + C.GREEN))

def mask_secret(value):
    if len(value) <= 8:
        return "*" * len(value)
    return value[:3] + "*" * min(12, len(value) - 6) + value[-3:]


def shannon_entropy(value):
    counts = Counter(value)
    length = len(value)
    if not length:
        return 0.0
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def add_match(findings, seen, source, line_number, kind, severity, value, origin):
    if any(word in value.lower() for word in PLACEHOLDER_WORDS):
        return
    identity = (source, line_number, kind, value)
    if identity in seen:
        return
    seen.add(identity)
    findings.append({
        "source": source,
        "line": line_number,
        "type": kind,
        "severity": severity,
        "masked_value": mask_secret(value),
        "origin": origin,
    })


def scan_text(text, source, origin, findings, seen):
    matched_types = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        for kind, pattern, severity in RULES:
            for match in pattern.finditer(line):
                value = match.group(1) if match.lastindex else match.group(0)
                before = len(findings)
                add_match(findings, seen, source, line_number, kind, severity, value, origin)
                if len(findings) > before:
                    matched_types.add(kind)
        for match in ENTROPY_ASSIGNMENT.finditer(line):
            value = match.group(1)
            if shannon_entropy(value) >= 4.2:
                before = len(findings)
                add_match(findings, seen, source, line_number,
                          "High-entropy secret-like value", "MEDIUM", value, origin)
                if len(findings) > before:
                    matched_types.add("High-entropy secret-like value")
    return sorted(matched_types)


def scan_local_directory(root, findings, seen):
    scanned = 0
    for current, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for filename in files:
            path = Path(current) / filename
            try:
                if path.is_symlink() or path.suffix.lower() in SKIP_EXTENSIONS:
                    continue
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = path.read_bytes()
                if b"\0" in raw[:4096]:
                    continue
                relative_name = str(path.relative_to(root))
                matched = scan_text(raw.decode("utf-8", errors="replace"),
                                    relative_name, "local/repository file",
                                    findings, seen)
                SCAN_LOG.append({"source": relative_name, "matched_types": matched})
                scanned += 1
            except (OSError, ValueError):
                continue
    return scanned


def scan_git_history(root, findings, seen):
    git = shutil.which("git")
    if not git or not (root / ".git").exists():
        return "Git history not scanned: Git is unavailable or this is not a Git repository."
    try:
        result = subprocess.run(
            [git, "-C", str(root), "log", "--all", "--format=", "-p", "--no-ext-diff"],
            capture_output=True, timeout=90, check=False
        )
        if result.returncode != 0:
            return "Git history scan could not read commit history."
        patch = result.stdout[:30 * 1024 * 1024].decode("utf-8", errors="replace")
        current_file = "git-history"
        for line in patch.splitlines():
            if line.startswith("+++ b/"):
                current_file = line[6:]
            elif line.startswith("+") and not line.startswith("+++"):
                scan_text(line[1:], current_file, "Git commit history", findings, seen)
        return None
    except (OSError, subprocess.SubprocessError):
        return "Git history scan failed or timed out."


def validate_public_host(host):
    if not host:
        raise ValueError("URL has no hostname.")
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Could not resolve hostname: {exc}") from exc
    addresses = {record[4][0] for record in records}
    if not addresses:
        raise ValueError("Hostname did not resolve.")
    for address in addresses:
        if not ipaddress.ip_address(address).is_global:
            raise ValueError("Private, local, and reserved network destinations are blocked.")


class SafeRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("Only HTTP(S) redirects are supported.")
        validate_public_host(parsed.hostname)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_text_url(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS website URLs are supported.")
    validate_public_host(parsed.hostname)
    request = Request(url, headers={
        "User-Agent": f"HCO-Secret-Sentinel/{VERSION}",
        "Accept": "text/html,application/javascript,text/plain,application/json,*/*",
    })
    opener = build_opener(SafeRedirectHandler())
    with opener.open(request, timeout=12) as response:
        final_url = response.geturl()
        validate_public_host(urlparse(final_url).hostname)
        content_type = response.headers.get("Content-Type", "").lower()
        if not any(kind in content_type for kind in ("text/", "javascript", "json", "xml")):
            return None, content_type, final_url
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raw = raw[:MAX_RESPONSE_BYTES]
        charset = response.headers.get_content_charset() or "utf-8"
        return raw.decode(charset, errors="replace"), content_type, final_url


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        if tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])


def scan_public_website(start_url, findings, seen):
    start = urlparse(start_url)
    if start.scheme not in ("http", "https") or not start.hostname:
        raise ValueError("Enter a complete public website URL starting with http:// or https://")
    validate_public_host(start.hostname)
    allowed_host = start.hostname.lower()
    allowed_port = start.port
    queue = [start_url]
    visited = set()
    scanned = 0

    while queue and scanned < MAX_SITE_PAGES:
        url = urldefrag(queue.pop(0))[0]
        parsed_for_key = urlparse(url)
        # Ignore query strings for duplicate detection (e.g. repeated login?next=... pages).
        canonical = parsed_for_key._replace(query="", fragment="").geturl().rstrip("/") or url
        if canonical in visited:
            continue
        visited.add(canonical)
        parsed = urlparse(url)
        if (parsed.scheme != start.scheme or (parsed.hostname or "").lower() != allowed_host
                or parsed.port != allowed_port):
            continue
        try:
            content, content_type, final_url = fetch_text_url(url)
        except Exception as exc:
            print(paint(f"  [SKIP] {url}: {exc}", C.YELLOW))
            continue
        if content is None:
            continue
        scanned += 1
        print(paint(f"  [{scanned:02d}/{MAX_SITE_PAGES:02d}] SCANNING ", C.BOLD + C.CYAN)
              + paint(final_url, C.WHITE))
        matched = scan_text(content, final_url, "public website response", findings, seen)
        SCAN_LOG.append({"source": final_url, "matched_types": matched})

        if "html" in content_type or "<html" in content[:500].lower():
            parser = PageParser()
            try:
                parser.feed(content)
            except Exception:
                pass
            for link in parser.links + parser.scripts:
                absolute = urldefrag(urljoin(final_url, link))[0]
                target = urlparse(absolute)
                if (target.scheme == start.scheme and target.hostname
                        and target.hostname.lower() == allowed_host
                        and target.port == allowed_port
                        and absolute not in visited and len(queue) < MAX_SITE_PAGES * 3):
                    queue.append(absolute)
    return scanned


def looks_like_git_url(target):
    parsed = urlparse(target)
    host = (parsed.hostname or "").lower()
    path_parts = [part for part in parsed.path.split("/") if part]
    # GitHub/GitLab/Bitbucket project URLs work with or without a .git suffix.
    known_hosts = {"github.com", "www.github.com", "gitlab.com",
                   "www.gitlab.com", "bitbucket.org", "www.bitbucket.org"}
    if parsed.scheme in ("http", "https") and host in known_hosts and len(path_parts) >= 2:
        return True
    return target.startswith(("git@", "ssh://", "git://")) or parsed.path.lower().endswith(".git")


def clone_repository(url, destination):
    git = shutil.which("git")
    if not git:
        raise RuntimeError("Git is missing. Install it with: pkg install git")
    if url.startswith(("http://", "https://")):
        parsed = urlparse(url)
        if not parsed.hostname:
            raise ValueError("Invalid repository URL.")
        # Do not accept credentials embedded in repository URLs.
        if parsed.username or parsed.password:
            raise ValueError("Do not put usernames, passwords, or tokens in the URL.")
    print("[+] Cloning repository with Git...")
    result = subprocess.run(
        [git, "clone", "--depth", "1", "--", url, str(destination)],
        capture_output=True, text=True, timeout=180
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Git clone failed.")
    return destination


def write_reports(target, findings, scanned_count, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    report = {
        "tool": "HCO SECRET SENTINEL",
        "version": VERSION,
        "author": "Azhar - HCO Team",
        "target": str(target),
        "scanned_at_utc": datetime.now(timezone.utc).isoformat(),
        "items_scanned": scanned_count,
        "finding_count": len(findings),
        "page_file_results": SCAN_LOG,
        "detection_categories": [kind for kind, _, _ in RULES] + ["High-entropy secret-like value"],
        "findings": findings,
        "notice": "Pattern matches only. Values are masked. Credentials are not tested or verified.",
    }
    json_path = output_dir / "report.json"
    html_path = output_dir / "report.html"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    rows = []
    for item in findings:
        cells = [item["severity"], item["type"], item["source"],
                 item["line"], item["masked_value"], item["origin"]]
        rows.append("<tr>" + "".join(f"<td>{html.escape(str(cell))}</td>" for cell in cells) + "</tr>")
    if not rows:
        rows.append("<tr><td colspan='6'>No pattern matches found.</td></tr>")

    category_names = [kind for kind, _, _ in RULES] + ["High-entropy secret-like value"]
    audit_rows = []
    for entry in SCAN_LOG:
        matched = set(entry["matched_types"])
        source_findings = [item for item in findings if item["source"] == entry["source"]]
        statuses = []
        for category in category_names:
            category_hits = [item for item in source_findings if item["type"] == category]
            if category_hits:
                values = " | ".join(html.escape(item["masked_value"]) for item in category_hits)
                statuses.append(
                    f"<li><b>{html.escape(category)}:</b> "
                    f"<span class='found'>FOUND</span> — "
                    f"<span class='masked'>{values}</span></li>"
                )
            else:
                statuses.append(
                    f"<li><b>{html.escape(category)}:</b> "
                    f"<span class='not-found'>NOT FOUND</span></li>"
                )
        audit_rows.append("<section class='page'><h3>" + html.escape(entry["source"]) +
                          "</h3><ul>" + "".join(statuses) + "</ul></section>")
    if not audit_rows:
        audit_rows.append("<p>No readable files/pages were recorded.</p>")

    html_doc = """<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>HCO SECRET SENTINEL Report</title>
<style>
body{background:#101510;color:#eaf5ec;font:15px system-ui;margin:24px}
h1{color:#55ef91}table{border-collapse:collapse;width:100%}
td,th{border:1px solid #45634d;padding:9px;text-align:left;overflow-wrap:anywhere}
th{color:#55ef91}
.page{border:1px solid #45634d;border-radius:10px;padding:12px;margin:12px 0}
.page h3{overflow-wrap:anywhere;color:#7dd3fc}
.found{color:#ff7777;font-weight:bold}.not-found{color:#62e69b;font-weight:bold}.masked{color:#d6a8ff}
</style></head><body>
<h1>HCO SECRET SENTINEL</h1><p>By Azhar - HCO Team</p>
<p>Pattern matches only. Values are masked; active credentials are not verified.</p>
""" + f"<p>Target: {html.escape(str(target))} | Files/pages: {scanned_count} | Findings: {len(findings)}</p>" + """
<h2>Page / File Checks</h2><p>Each category is checked against scanned text only.</p>
""" + "".join(audit_rows) + """
<h2>Potential Matches</h2>
<table><tr><th>Severity</th><th>Type</th><th>Source</th><th>Line</th>
<th>Masked value</th><th>Origin</th></tr>""" + "".join(rows) + "</table></body></html>"
    html_path.write_text(html_doc, encoding="utf-8")
    return json_path, html_path



def normalize_target(raw_target):
    """Accept website domains with or without scheme; keep local paths intact."""
    target = raw_target.strip().strip('"').strip("'")
    if not target:
        raise ValueError("No target supplied.")
    if target.startswith(("git@", "ssh://", "git://", "http://", "https://")):
        return target
    # A hostname or hostname/path should be treated as a website URL, not a local path.
    first = target.split("/", 1)[0]
    if "." in first and " " not in target and not target.startswith(("./", "../", "~/")):
        return "https://" + target
    return target


def print_scan_summary(target, count, findings, report_pairs, save_errors=None):
    print()
    print(paint("╔" + "═" * 62 + "╗", C.CYAN))
    print(paint("║" + " " * 17 + "HCO SCAN SUMMARY" + " " * 29 + "║", C.BOLD + C.CYAN))
    print(paint("╠" + "═" * 62 + "╣", C.CYAN))
    print(paint("║", C.CYAN) + paint(f"  Target        : {target[:45]:<45}", C.WHITE) + paint("║", C.CYAN))
    print(paint("║", C.CYAN) + paint(f"  Pages/files   : {count:<45}", C.WHITE) + paint("║", C.CYAN))
    print(paint("║", C.CYAN) + paint(f"  Findings      : {len(findings):<45}", C.BOLD + (C.RED if findings else C.GREEN)) + paint("║", C.CYAN))
    print(paint("╚" + "═" * 62 + "╝", C.CYAN))

    print(paint("\n  ◆ PAGE / FILE CHECKLIST", C.BOLD + C.CYAN))
    categories = [kind for kind, _, _ in RULES] + ["High-entropy secret-like value"]
    for index, entry in enumerate(SCAN_LOG, 1):
        matched = set(entry["matched_types"])
        print(paint(f"\\n  [{index:02d}] ", C.BOLD + C.CYAN) + str(entry["source"]))
        source_findings = [item for item in findings if item["source"] == entry["source"]]
        for category in categories:
            category_hits = [item for item in source_findings if item["type"] == category]
            if category_hits:
                print(paint(f"       {category}: FOUND", C.BOLD + C.RED))
                for hit in category_hits:
                    print(paint("          Matched value: ", C.DIM) +
                          paint(hit["masked_value"], C.MAGENTA))
            else:
                print(paint(f"       {category}: NOT FOUND", C.GREEN))

    if findings:
        print(paint("\n  ◆ POTENTIAL FINDINGS (MATCH DETAILS)", C.BOLD + C.YELLOW))
        for index, item in enumerate(findings, 1):
            severity = item["severity"]
            severity_color = C.RED if severity == "CRITICAL" else (
                C.YELLOW if severity in ("HIGH", "MEDIUM") else C.GREEN)
            print(paint(f"\n  [{index:02d}] {severity}", C.BOLD + severity_color)
                  + paint(f"  |  {item['type']}", C.BOLD + C.WHITE))
            print(paint("       Source : ", C.DIM) + str(item["source"]))
            print(paint("       Line   : ", C.DIM) + str(item["line"]))
            print(paint("       Value  : ", C.DIM) + paint(item["masked_value"], C.MAGENTA))
    else:
        print(paint("\n  ✓ No matching secret patterns detected in scanned content.", C.BOLD + C.GREEN))

    print(paint("\n  ◆ REPORTS SAVED", C.BOLD + C.CYAN))
    for json_file, html_file in report_pairs:
        print(paint("  HTML  ", C.GREEN) + str(html_file))
        print(paint("  JSON  ", C.GREEN) + str(json_file))
    for error in (save_errors or []):
        print(paint("  ! Could not save to one location: " + error, C.YELLOW))
    print(paint("\n  Note: Pattern matches are not proof that a credential is valid or active.", C.YELLOW))


def run_scan(target, history=False):
    SCAN_LOG.clear()
    findings = []
    seen = set()
    temp_dir = None
    try:
        target = normalize_target(target)
        if looks_like_git_url(target):
            temp_dir = Path(tempfile.mkdtemp(prefix="hco-sentinel-")) / "repository"
            root = clone_repository(target, temp_dir)
            print(paint("\n  ✓ Repository cloned. Scanning tracked project content...", C.GREEN))
            count = scan_local_directory(root, findings, seen)
            if history:
                warning = scan_git_history(root, findings, seen)
                if warning:
                    print(paint("  ! " + warning, C.YELLOW))
        elif target.startswith(("http://", "https://")):
            print(paint("\n  ◎ Website mode selected", C.BOLD + C.CYAN))
            print(paint("  Starting passive scan of public same-host pages...", C.DIM))
            count = scan_public_website(target, findings, seen)
        else:
            root = Path(target).expanduser().resolve()
            if not root.is_dir():
                raise ValueError(
                    "This looks like a local path, but that folder does not exist. "
                    "For a website, enter a domain such as https://example.com "
                    "(or just example.com). For Git, paste its clone/repository URL."
                )
            print(paint("\n  ▣ Local folder mode selected", C.BOLD + C.CYAN))
            count = scan_local_directory(root, findings, seen)
            if history:
                warning = scan_git_history(root, findings, seen)
                if warning:
                    print(paint("  ! " + warning, C.YELLOW))

        report_pairs, save_errors = save_reports_everywhere(target, findings, count)
        print_scan_summary(target, count, findings, report_pairs, save_errors)
        if any("storage" in str(folder) for folder in report_destinations()):
            print(paint("\n  Tip: Phone copy is in Internal storage / Download / HCO-SECRET-SENTINEL / hco-reports",
                        C.GREEN))
    finally:
        if temp_dir:
            shutil.rmtree(temp_dir.parent, ignore_errors=True)


def main():
    enable_colors()
    parser = argparse.ArgumentParser(
        description="HCO SECRET SENTINEL: passive secret-pattern scanner for authorized targets."
    )
    parser.add_argument("target", nargs="?",
                        help="Website URL/domain, Git repository URL, or local folder")
    parser.add_argument("--history", action="store_true",
                        help="Also inspect added lines in Git history")
    parser.add_argument("--no-promo", action="store_true",
                        help="Skip the YouTube support countdown")
    args = parser.parse_args()

    print_banner()
    if not args.no_promo:
        youtube_countdown()

    if args.target:
        target = args.target
    else:
        print(paint("  Choose what you want to scan:", C.BOLD + C.WHITE))
        print(paint("   1", C.GREEN) + "  Website (example.com or https://example.com)")
        print(paint("   2", C.GREEN) + "  Git repository (GitHub / GitLab / Bitbucket)")
        print(paint("   3", C.GREEN) + "  Local project folder")
        target = input(paint("\n  HCO > ", C.BOLD + C.CYAN)).strip()

    if not target:
        print(paint("\n  ! No target supplied. Exiting.", C.RED))
        return

    try:
        run_scan(target, history=args.history)
    except KeyboardInterrupt:
        print(paint("\n\n  ! Scan cancelled by user.", C.YELLOW))
    except Exception as exc:
        print(paint(f"\n  ✗ Scan error: {exc}", C.BOLD + C.RED))


if __name__ == "__main__":
    main()
