
#!/usr/bin/env python3
"""HCO SECRET SENTINEL - Passive secret scanner.
Use only on systems and websites you own or are authorized to assess.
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
import tempfile
import time
import webbrowser

from collections import Counter
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse, urldefrag
from urllib.request import Request, build_opener, HTTPRedirectHandler

VERSION = "2.0.0"
YOUTUBE_URL = "https://youtube.com/@hackers_colony_tech?si=gR59rqMsvY_X0v3s"

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_SITE_PAGES = 15

SKIP_DIRS = {
    ".git", ".venv", "venv", "node_modules",
    "__pycache__", "dist", "build"
}

SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".pdf", ".zip", ".gz", ".mp4", ".mp3",
    ".exe", ".dll", ".so", ".pyc", ".sqlite", ".db"
}

PLACEHOLDER_WORDS = (
    "example", "sample", "dummy", "placeholder",
    "your_", "xxxx", "changeme", "replace_me",
    "redacted", "fake_", "test_token"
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

ENTROPY_ASSIGNMENT = re.compile(
    r"""(?i)\b(?:secret|token|auth[_-]?key)\b\s*[:=]\s*['"]?([A-Za-z0-9_./+=-]{24,})"""
)


def print_banner():
    print(r"""
██╗  ██╗ ██████╗ ██████╗
██║  ██║██╔════╝██╔═══██╗
███████║██║     ██║   ██║
██╔══██║██║     ██║   ██║
██║  ██║╚██████╗╚██████╔╝
╚═╝  ╚═╝ ╚═════╝ ╚═════╝

███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
███████╗█████╗  ██║██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
╚════██║██╔══╝  ██║║╚██╗██║   ██║   ██║║╚██╗██║██╔══╝  ██║
███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
""")
    print("=" * 64)
    print(f"             HCO SECRET SENTINEL v{VERSION}")
    print("                By Azhar - HCO Team")
    print("=" * 64)
    print(" Passive scanner | Termux | Linux")
    print(" Local projects | Git repositories | Public websites")
    print("=" * 64)
    print("Use only on targets you own or are authorized to assess.\n")


def youtube_countdown():
    print("[+] Initializing...")
    for number in range(9, 0, -1):
        print(f"\r[+] Opening YouTube in {number}...", end="", flush=True)
        time.sleep(1)

    print("\n[+] Opening HCO YouTube channel...")

    try:
        if shutil.which("termux-open-url"):
            subprocess.Popen(["termux-open-url", YOUTUBE_URL])
        elif shutil.which("xdg-open"):
            subprocess.Popen(["xdg-open", YOUTUBE_URL])
        else:
            webbrowser.open(YOUTUBE_URL)
    except Exception:
        print("[!] Open manually:", YOUTUBE_URL)

    input("\n[+] Return here and press ENTER to continue...")


def mask_secret(value):
    if len(value) <= 8:
        return "*" * len(value)
    return value[:3] + "*" * min(12, len(value) - 6) + value[-3:]


def shannon_entropy(value):
    counts = Counter(value)
    length = len(value)

    if not length:
        return 0.0

    return -sum(
        (n / length) * math.log2(n / length)
        for n in counts.values()
    )


def add_match(findings, seen, source, line, kind, severity, value, origin):
    if any(word in value.lower() for word in PLACEHOLDER_WORDS):
        return

    identity = (source, line, kind, value)

    if identity in seen:
        return

    seen.add(identity)

    findings.append({
        "source": source,
        "line": line,
        "type": kind,
        "severity": severity,
        "masked_value": mask_secret(value),
        "origin": origin
    })


def scan_text(text, source, origin, findings, seen):
    for line_number, line in enumerate(text.splitlines(), 1):

        for name, pattern, severity in RULES:
            for match in pattern.finditer(line):
                value = match.group(1) if match.lastindex else match.group(0)

                add_match(
                    findings, seen, source, line_number,
                    name, severity, value, origin
                )

        for match in ENTROPY_ASSIGNMENT.finditer(line):
            value = match.group(1)

            if shannon_entropy(value) >= 4.2:
                add_match(
                    findings, seen, source, line_number,
                    "High-entropy secret-like value",
                    "MEDIUM", value, origin
                )


def scan_local_directory(root, findings, seen):
    scanned = 0

    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for filename in files:
            path = Path(current) / filename

            try:
                if path.is_symlink():
                    continue

                if path.suffix.lower() in SKIP_EXTENSIONS:
                    continue

                if path.stat().st_size > MAX_FILE_BYTES:
                    continue

                raw = path.read_bytes()

                if b"\0" in raw[:4096]:
                    continue

                content = raw.decode("utf-8", errors="replace")

                scan_text(
                    content,
                    str(path.relative_to(root)),
                    "local/repository file",
                    findings,
                    seen
                )

                scanned += 1

            except OSError:
                continue

    return scanned


def validate_public_host(host):
    if not host:
        raise ValueError("URL hostname missing.")

    records = socket.getaddrinfo(
        host, None, type=socket.SOCK_STREAM
    )

    addresses = {record[4][0] for record in records}

    if not addresses:
        raise ValueError("Hostname did not resolve.")

    for address in addresses:
        if not ipaddress.ip_address(address).is_global:
            raise ValueError("Private/local network addresses are blocked.")


class SafeRedirectHandler(HTTPRedirectHandler):

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)

        if parsed.scheme not in ("http", "https"):
            raise ValueError("Only HTTP(S) redirects are supported.")

        validate_public_host(parsed.hostname)

        return super().redirect_request(
            req, fp, code, msg, headers, newurl
        )


def fetch_text_url(url):
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are supported.")

    validate_public_host(parsed.hostname)

    request = Request(
        url,
        headers={
            "User-Agent": f"HCO-Secret-Sentinel/{VERSION}",
            "Accept": "text/html,application/javascript,text/plain,*/*"
        }
    )

    opener = build_opener(SafeRedirectHandler())

    with opener.open(request, timeout=12) as response:
        final_url = response.geturl()

        validate_public_host(urlparse(final_url).hostname)

        content_type = response.headers.get("Content-Type", "").lower()

        if not any(kind in content_type for kind in (
            "text/", "javascript", "json", "xml"
        )):
            return None, content_type, final_url

        raw = response.read(MAX_RESPONSE_BYTES + 1)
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
        raise ValueError("Enter a complete HTTP/HTTPS website URL.")

    validate_public_host(start.hostname)

    allowed_host = start.hostname.lower()
    allowed_port = start.port

    queue = [start_url]
    visited = set()
    scanned = 0

    while queue and scanned < MAX_SITE_PAGES:
        url = urldefrag(queue.pop(0))[0]

        if url in visited:
            continue

        visited.add(url)
        parsed = urlparse(url)

        if (
            parsed.scheme != start.scheme
            or (parsed.hostname or "").lower() != allowed_host
            or parsed.port != allowed_port
        ):
            continue

        try:
            content, content_type, final_url = fetch_text_url(url)
        except Exception as error:
            print("[!] Skipped:", url, error)
            continue

        if content is None:
            continue

        scanned += 1
        print("[+] Scanning:", final_url)

        scan_text(
            content, final_url,
            "public website response", findings, seen
        )

        if "html" in content_type or "<html" in content[:500].lower():
            parser = PageParser()

            try:
                parser.feed(content)
            except Exception:
                pass

            for link in parser.links + parser.scripts:
                absolute = urldefrag(urljoin(final_url, link))[0]
                target = urlparse(absolute)

                if (
                    target.scheme == start.scheme
                    and target.hostname
                    and target.hostname.lower() == allowed_host
                    and target.port == allowed_port
                    and absolute not in visited
                ):
                    if len(queue) < MAX_SITE_PAGES * 3:
                        queue.append(absolute)

    return scanned


def looks_like_git_url(target):
    parsed = urlparse(target)
    host = (parsed.hostname or "").lower()

    known_hosts = {
        "github.com", "www.github.com",
        "gitlab.com", "www.gitlab.com",
        "bitbucket.org", "www.bitbucket.org"
    }

    path_parts = [part for part in parsed.path.split("/") if part]

    if (
        parsed.scheme in ("http", "https")
        and host in known_hosts
        and len(path_parts) >= 2
    ):
        return True

    return (
        target.startswith(("git@", "ssh://", "git://"))
        or parsed.path.lower().endswith(".git")
    )


def clone_repository(url, destination):
    git = shutil.which("git")

    if not git:
        raise RuntimeError("Install Git first: pkg install git")

    if url.startswith(("http://", "https://")):
        parsed = urlparse(url)

        if not parsed.hostname:
            raise ValueError("Invalid repository URL.")

        if parsed.username or parsed.password:
            raise ValueError("Do not put credentials in repository URLs.")

    print("[+] Cloning repository...")

    result = subprocess.run(
        [git, "clone", "--depth", "1", "--", url, str(destination)],
        capture_output=True,
        text=True,
        timeout=180
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Git clone failed.")

    return destination


def scan_git_history(root, findings, seen):
    git = shutil.which("git")

    if not git or not (root / ".git").exists():
        return

    try:
        result = subprocess.run(
            [
                git, "-C", str(root), "log",
                "--all", "--format=", "-p", "--no-ext-diff"
            ],
            capture_output=True,
            timeout=90,
            check=False
        )

        if result.returncode != 0:
            print("[!] Git history could not be read.")
            return

        patch = result.stdout[:30 * 1024 * 1024].decode(
            "utf-8", errors="replace"
        )

        current_file = "git-history"

        for line in patch.splitlines():
            if line.startswith("+++ b/"):
                current_file = line[6:]
            elif line.startswith("+") and not line.startswith("+++"):
                scan_text(
                    line[1:], current_file,
                    "Git commit history", findings, seen
                )

    except (OSError, subprocess.SubprocessError):
        print("[!] Git history scan failed or timed out.")


def write_reports(target, findings, scanned_count):
    output = Path("hco-reports")
    output.mkdir(parents=True, exist_ok=True)

    report = {
        "tool": "HCO SECRET SENTINEL",
        "version": VERSION,
        "author": "Azhar - HCO Team",
        "target": str(target),
        "scanned_at_utc": datetime.now(timezone.utc).isoformat(),
        "items_scanned": scanned_count,
        "finding_count": len(findings),
        "findings": findings,
        "notice": "Pattern matches only. Credentials are not verified."
    }

    json_file = output / "report.json"
    html_file = output / "report.html"

    json_file.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    rows = []

    for item in findings:
        cells = [
            item["severity"], item["type"], item["source"],
            item["line"], item["masked_value"], item["origin"]
        ]

        rows.append(
            "<tr>" + "".join(
                f"<td>{html.escape(str(cell))}</td>"
                for cell in cells
            ) + "</tr>"
        )

    if not rows:
        rows.append(
            "<tr><td colspan='6'>No pattern matches found.</td></tr>"
        )

    document = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>HCO SECRET SENTINEL Report</title>
<style>
body {background:#101510;color:#eaf5ec;font:15px system-ui;margin:24px}
h1 {color:#55ef91}
table {border-collapse:collapse;width:100%}
td,th {border:1px solid #45634d;padding:9px;text-align:left;overflow-wrap:anywhere}
th {color:#55ef91}
</style>
</head>
<body>
<h1>HCO SECRET SENTINEL</h1>
<p>By Azhar - HCO Team</p>
<p>Pattern matches only. Active credentials are not verified.</p>
<table>
<tr><th>Severity</th><th>Type</th><th>Source</th>
<th>Line</th><th>Masked value</th><th>Origin</th></tr>
""" + "".join(rows) + """
</table>
</body>
</html>
"""

    html_file.write_text(document, encoding="utf-8")

    print("\n[+] Reports saved:")
    print(json_file)
    print(html_file)


def run_scan(target, history=False):
    findings = []
    seen = set()
    temp_dir = None

    try:
        if looks_like_git_url(target):
            temp_dir = Path(tempfile.mkdtemp(prefix="hco-sentinel-")) / "repository"

            root = clone_repository(target, temp_dir)

            count = scan_local_directory(root, findings, seen)

            if history:
                scan_git_history(root, findings, seen)

        elif target.startswith(("http://", "https://")):
            count = scan_public_website(target, findings, seen)

        else:
            root = Path(target).expanduser().resolve()

            if not root.is_dir():
                raise ValueError("Local project folder does not exist.")

            count = scan_local_directory(root, findings, seen)

            if history:
                scan_git_history(root, findings, seen)

        print("\n" + "=" * 50)
        print("HCO SECRET SENTINEL - SCAN COMPLETE")
        print("=" * 50)
        print("[+] Files/pages scanned:", count)
        print("[+] Potential findings:", len(findings))

        for item in findings:
            print("\n[{}] {}".format(item["severity"], item["type"]))
            print("    Source:", item["source"])
            print("    Line:", item["line"])
            print("    Masked value:", item["masked_value"])

        write_reports(target, findings, count)

        print("\n[+] Scan completed.")
        print("[i] A match does not prove a credential is active.")

    finally:
        if temp_dir:
            shutil.rmtree(temp_dir.parent, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(
        description="HCO SECRET SENTINEL - passive authorized scanner"
    )

    parser.add_argument(
        "target",
        nargs="?",
        help="Local folder, Git repository URL, or public website URL"
    )

    parser.add_argument(
        "--history",
        action="store_true",
        help="Inspect added lines in Git commit history"
    )

    parser.add_argument(
        "--no-promo",
        action="store_true",
        help="Skip YouTube countdown"
    )

    args = parser.parse_args()

    print_banner()

    if not args.no_promo:
        youtube_countdown()

    target = args.target or input(
        "[?] Enter local folder, Git URL, or website URL: "
    ).strip()

    if not target:
        parser.error("No target supplied.")

    try:
        run_scan(target, history=args.history)

    except KeyboardInterrupt:
        print("\n[!] Scan cancelled.")

    except Exception as error:
        print("\n[!] Error:", error)


if __name__ == "__main__":
    main()
