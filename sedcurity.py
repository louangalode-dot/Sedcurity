#!/usr/bin/env python3
"""
Sedcurity — A full-stack web security auditor CLI.

Covers: HTTP headers, TLS, secrets, misconfigurations, CORS, cookies,
redirects, common exposed paths, and basic injection probing.
"""

import re
import sys
import ssl
import json
import socket
import urllib.parse
from datetime import datetime, timezone
from typing import Optional

import click
import requests
import requests.exceptions
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from rich.text import Text

# ── constants ─────────────────────────────────────────────────────────────────

SEVERITY_COLOR = {
    "CRITICAL": "bold red",
    "HIGH":     "red",
    "MEDIUM":   "yellow",
    "LOW":      "cyan",
    "INFO":     "dim",
}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

SECURITY_HEADERS = {
    "strict-transport-security": {
        "severity": "HIGH",
        "description": "Missing HSTS — susceptible to SSL-stripping / MitM attacks.",
        "remediation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    },
    "content-security-policy": {
        "severity": "HIGH",
        "description": "Missing CSP — no defence against XSS or data injection.",
        "remediation": "Define a strict CSP that whitelists only required sources.",
    },
    "x-frame-options": {
        "severity": "MEDIUM",
        "description": "Missing X-Frame-Options — clickjacking risk.",
        "remediation": "Add: X-Frame-Options: DENY  (or SAMEORIGIN if framing self is needed).",
    },
    "x-content-type-options": {
        "severity": "MEDIUM",
        "description": "Missing X-Content-Type-Options — MIME-sniffing attacks possible.",
        "remediation": "Add: X-Content-Type-Options: nosniff",
    },
    "referrer-policy": {
        "severity": "LOW",
        "description": "Missing Referrer-Policy — referrer header may leak sensitive URLs.",
        "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "permissions-policy": {
        "severity": "LOW",
        "description": "Missing Permissions-Policy — browser features unrestricted.",
        "remediation": "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    },
    "cross-origin-opener-policy": {
        "severity": "LOW",
        "description": "Missing COOP — XS-Leaks side-channel risk.",
        "remediation": "Add: Cross-Origin-Opener-Policy: same-origin",
    },
    "cross-origin-resource-policy": {
        "severity": "LOW",
        "description": "Missing CORP — resources may be embedded by cross-origin pages.",
        "remediation": "Add: Cross-Origin-Resource-Policy: same-origin",
    },
}

EXPOSED_PATHS = [
    ("/.git/HEAD",             "CRITICAL", "Git repository exposed — source code may be dumpable."),
    ("/.env",                  "CRITICAL", "Dotenv file exposed — secrets / credentials leaked."),
    ("/.env.local",            "CRITICAL", "Dotenv file exposed — secrets / credentials leaked."),
    ("/.env.production",       "CRITICAL", "Dotenv file exposed — secrets / credentials leaked."),
    ("/config.php",            "HIGH",     "PHP config file exposed — database credentials at risk."),
    ("/wp-config.php",         "HIGH",     "WordPress config exposed — DB credentials and secret keys."),
    ("/web.config",            "HIGH",     "ASP.NET web.config exposed — application secrets."),
    ("/database.yml",          "HIGH",     "Rails database config exposed — credentials visible."),
    ("/secrets.yml",           "HIGH",     "Rails secrets file exposed."),
    ("/phpinfo.php",           "HIGH",     "phpinfo() page exposed — full server environment disclosed."),
    ("/adminer.php",           "HIGH",     "Adminer database manager exposed."),
    ("/phpmyadmin/",           "HIGH",     "phpMyAdmin exposed — database admin panel."),
    ("/wp-admin/",             "MEDIUM",   "WordPress admin panel exposed."),
    ("/admin/",                "MEDIUM",   "Admin panel accessible."),
    ("/backup.sql",            "CRITICAL", "Database backup exposed."),
    ("/dump.sql",              "CRITICAL", "Database dump exposed."),
    ("/server-status",         "MEDIUM",   "Apache server-status exposed — internal request data."),
    ("/docker-compose.yml",    "MEDIUM",   "Docker Compose config exposed — infrastructure details."),
    ("/Dockerfile",            "MEDIUM",   "Dockerfile exposed — build details and env vars."),
    ("/package.json",          "LOW",      "package.json exposed — dependency list visible."),
    ("/composer.json",         "LOW",      "composer.json exposed — dependency list visible."),
    ("/.htpasswd",             "CRITICAL", "htpasswd file exposed — hashed credentials."),
    ("/crossdomain.xml",       "MEDIUM",   "crossdomain.xml — may allow unsafe Flash/Silverlight access."),
    ("/sitemap.xml",           "INFO",     "sitemap.xml accessible — useful for recon."),
    ("/robots.txt",            "INFO",     "robots.txt accessible — may reveal hidden paths."),
    ("/graphql",               "INFO",     "GraphQL endpoint found — check for introspection."),
    ("/api/",                  "INFO",     "API base path found."),
    ("/swagger-ui/",           "MEDIUM",   "Swagger UI exposed — full API documentation public."),
    ("/openapi.json",          "MEDIUM",   "OpenAPI spec exposed — full API schema public."),
    ("/api-docs",              "MEDIUM",   "API docs exposed."),
]

WEAK_CIPHERS = re.compile(
    r"(RC4|3DES|DES|NULL|EXPORT|anon|MD5|CBC)",
    re.IGNORECASE,
)

SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"),             "AWS Access Key"),
    (re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]"), "AWS Secret Key"),
    (re.compile(r"ghp_[a-zA-Z0-9]{36}"),          "GitHub Personal Access Token"),
    (re.compile(r"ghs_[a-zA-Z0-9]{36}"),          "GitHub App Secret"),
    (re.compile(r"sk-[a-zA-Z0-9]{48}"),           "OpenAI API Key"),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private Key"),
    (re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"][^'\"]{4,}['\"]"), "Hardcoded Password"),
    (re.compile(r"(?i)(api_key|apikey|api-key)\s*[=:]\s*['\"][^'\"]{8,}['\"]"), "Hardcoded API Key"),
    (re.compile(r"(?i)(secret|token)\s*[=:]\s*['\"][^'\"]{8,}['\"]"), "Hardcoded Secret/Token"),
    (re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}"), "JWT Token"),
]

DANGEROUS_REDIRECTS = re.compile(r"(?i)(javascript:|data:|vbscript:)")


# ── data model ────────────────────────────────────────────────────────────────

class Finding:
    __slots__ = ("severity", "category", "title", "affected", "description", "remediation", "evidence")

    def __init__(self, severity, category, title, affected, description, remediation="", evidence=""):
        self.severity = severity
        self.category = category
        self.title = title
        self.affected = affected
        self.description = description
        self.remediation = remediation
        self.evidence = evidence


# ── helpers ───────────────────────────────────────────────────────────────────

def _session(timeout: int, ua: str) -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = ua
    s.max_redirects = 5
    return s


def _get(session, url, *, allow_redirects=True, timeout=10, stream=False):
    try:
        return session.get(url, allow_redirects=allow_redirects,
                           timeout=timeout, stream=stream, verify=False)
    except requests.exceptions.SSLError:
        return None
    except requests.exceptions.ConnectionError:
        return None
    except requests.exceptions.Timeout:
        return None
    except Exception:
        return None


def _parse_url(url: str) -> tuple[str, str, int]:
    """Return (scheme, host, port)."""
    p = urllib.parse.urlparse(url)
    scheme = p.scheme or "https"
    host = p.hostname or url
    port = p.port or (443 if scheme == "https" else 80)
    return scheme, host, port


# ── audit phases ──────────────────────────────────────────────────────────────

def audit_headers(session, url, findings, console):
    console.log("[dim]Checking HTTP security headers…[/]")
    resp = _get(session, url)
    if resp is None:
        findings.append(Finding(
            "HIGH", "Connectivity", "Target unreachable",
            url, "Could not connect to the target.",
        ))
        return None

    headers_lower = {k.lower(): v for k, v in resp.headers.items()}

    for header, meta in SECURITY_HEADERS.items():
        if header not in headers_lower:
            findings.append(Finding(
                meta["severity"], "HTTP Headers",
                f"Missing {header.title()}",
                url,
                meta["description"],
                meta["remediation"],
            ))

    # X-Powered-By / Server disclosure
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if h in headers_lower:
            findings.append(Finding(
                "LOW", "Information Disclosure",
                f"Server version disclosure via {h.title()}",
                url,
                f"Header reveals: {headers_lower[h]}",
                f"Remove or genericise the {h.title()} header.",
                f"{h.title()}: {headers_lower[h]}",
            ))

    return resp


def audit_tls(url, findings, console):
    console.log("[dim]Checking TLS configuration…[/]")
    scheme, host, port = _parse_url(url)
    if scheme != "https":
        findings.append(Finding(
            "HIGH", "TLS",
            "Site not served over HTTPS",
            url,
            "All traffic is unencrypted.",
            "Enable HTTPS and redirect HTTP → HTTPS.",
        ))
        return

    # Protocol version check
    # Pass 1: strict verification — catches expired / invalid certs.
    strict_ctx = ssl.create_default_context()
    strict_ctx.check_hostname = True
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with strict_ctx.wrap_socket(sock, server_hostname=host):
                pass  # cert is valid; no finding needed
    except ssl.SSLCertVerificationError as exc:
        msg = str(exc).lower()
        if "certificate has expired" in msg or "certificate expired" in msg:
            findings.append(Finding(
                "CRITICAL", "TLS",
                "TLS certificate expired",
                f"{host}:{port}",
                "The server's TLS certificate has expired.",
                "Renew the TLS certificate immediately.",
                str(exc),
            ))
        elif "self-signed" in msg or "self signed" in msg:
            findings.append(Finding(
                "CRITICAL", "TLS",
                "Self-signed TLS certificate",
                f"{host}:{port}",
                "The certificate is self-signed — browsers will reject it.",
                "Replace with a certificate issued by a trusted CA (e.g. Let's Encrypt).",
                str(exc),
            ))
        elif "hostname mismatch" in msg or "does not match" in msg:
            findings.append(Finding(
                "HIGH", "TLS",
                "TLS certificate hostname mismatch",
                f"{host}:{port}",
                f"Certificate does not cover {host}.",
                "Obtain a certificate that includes the correct domain / SAN.",
                str(exc),
            ))
        else:
            findings.append(Finding(
                "HIGH", "TLS",
                "TLS certificate validation failed",
                f"{host}:{port}",
                str(exc),
                "Ensure the certificate is valid, not expired, and from a trusted CA.",
            ))
    except (socket.timeout, ConnectionRefusedError, OSError):
        findings.append(Finding(
            "HIGH", "TLS",
            "Could not establish TLS connection",
            f"{host}:{port}",
            "TLS handshake failed — port unreachable or TLS not configured.",
        ))
        return  # No point in pass 2
    except Exception:
        pass  # Non-cert errors handled in pass 2

    # Pass 2: no verification — collect protocol version, cipher, and cert dates.
    insecure_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    insecure_ctx.check_hostname = False
    insecure_ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with insecure_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                ver = ssock.version()
                cipher = ssock.cipher()
                cert = ssock.getpeercert()  # {} with CERT_NONE; use CERT_OPTIONAL pass below

        if ver in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            findings.append(Finding(
                "HIGH", "TLS",
                f"Deprecated protocol negotiated: {ver}",
                f"{host}:{port}",
                f"Server accepted {ver}, which is cryptographically broken.",
                "Disable TLS 1.0 and 1.1; enforce TLS 1.2+ only.",
            ))

        if cipher and WEAK_CIPHERS.search(cipher[0]):
            findings.append(Finding(
                "HIGH", "TLS",
                f"Weak cipher suite: {cipher[0]}",
                f"{host}:{port}",
                "Weak cipher in use — susceptible to decryption attacks.",
                "Restrict cipher suites to ECDHE+AESGCM and ChaCha20-Poly1305.",
                f"Negotiated: {cipher}",
            ))
    except (socket.timeout, ConnectionRefusedError, OSError):
        pass  # Already reported above
    except Exception:
        pass

    # Pass 3: CERT_OPTIONAL — retrieves the peer cert dict without aborting
    # on invalid/expired certs, so we can read the expiry date independently.
    opt_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    opt_ctx.check_hostname = False
    opt_ctx.verify_mode = ssl.CERT_OPTIONAL
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with opt_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        if cert:
            not_after = cert.get("notAfter", "")
            if not_after:
                exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                days_left = (exp - now).days
                if 0 <= days_left < 30:
                    findings.append(Finding(
                        "MEDIUM", "TLS",
                        f"TLS certificate expires in {days_left} days",
                        f"{host}:{port}",
                        "Certificate is close to expiry.",
                        "Renew the TLS certificate before it expires.",
                        f"Expiry: {not_after}",
                    ))
    except Exception:
        pass


def audit_cookies(resp, findings):
    if resp is None:
        return
    for header in resp.headers.get_all("Set-Cookie") if hasattr(resp.headers, "get_all") else []:
        pass

    raw_cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, "getlist") else []

    # Fallback: parse from requests cookies
    for cookie in resp.cookies:
        flags = []
        if not cookie.secure:
            flags.append("Secure flag missing")
        if not cookie.has_nonstandard_attr("HttpOnly"):
            flags.append("HttpOnly flag missing")
        if not cookie.has_nonstandard_attr("SameSite"):
            flags.append("SameSite flag missing")
        if flags:
            findings.append(Finding(
                "MEDIUM", "Cookie Security",
                f"Insecure cookie: {cookie.name}",
                resp.url,
                f"Cookie '{cookie.name}' is missing: {', '.join(flags)}.",
                "Set Secure, HttpOnly, and SameSite=Strict (or Lax) on all cookies.",
                f"Flags missing: {', '.join(flags)}",
            ))


def _check_cookie_header(set_cookie: str, url: str, findings):
    lower = set_cookie.lower()
    name = set_cookie.split("=")[0].strip()
    missing = []
    if "secure" not in lower:
        missing.append("Secure")
    if "httponly" not in lower:
        missing.append("HttpOnly")
    if "samesite" not in lower:
        missing.append("SameSite")
    if missing:
        findings.append(Finding(
            "MEDIUM", "Cookie Security",
            f"Insecure cookie: {name}",
            url,
            f"Cookie is missing: {', '.join(missing)}.",
            "Set Secure, HttpOnly, and SameSite=Strict on all session cookies.",
            f"Set-Cookie: {set_cookie[:120]}",
        ))


def audit_cors(session, url, findings, console):
    console.log("[dim]Checking CORS policy…[/]")
    try:
        resp = session.get(
            url, timeout=10, verify=False,
            headers={
                "Origin": "https://evil-attacker.com",
                "User-Agent": session.headers.get("User-Agent", "sedcurity"),
            },
        )
    except Exception:
        return

    acao = resp.headers.get("Access-Control-Allow-Origin", "")
    acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

    if acao == "*":
        findings.append(Finding(
            "MEDIUM", "CORS",
            "Wildcard CORS origin allowed",
            url,
            "Access-Control-Allow-Origin: * — any origin can read responses.",
            "Restrict CORS to a specific allowed-origins allowlist.",
            f"Access-Control-Allow-Origin: {acao}",
        ))
    elif acao and "evil-attacker.com" in acao:
        sev = "CRITICAL" if acac == "true" else "HIGH"
        findings.append(Finding(
            sev, "CORS",
            "Arbitrary origin reflected in CORS header",
            url,
            (
                "Server reflects the caller's Origin header verbatim"
                + (", AND allows credentials — authenticated CORS attack possible." if acac == "true" else ".")
            ),
            "Validate Origin against a static allowlist; never reflect arbitrary origins.",
            f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
        ))


def audit_exposed_paths(session, base_url, findings, console):
    console.log("[dim]Probing for exposed sensitive paths…[/]")
    base = base_url.rstrip("/")
    for path, severity, description in EXPOSED_PATHS:
        resp = _get(session, base + path, timeout=8)
        if resp is None:
            continue
        if resp.status_code in (200, 206):
            # Extra validation for .git/HEAD
            if path == "/.git/HEAD" and "ref:" not in resp.text[:20]:
                continue
            findings.append(Finding(
                severity, "Exposed Files / Paths",
                f"Sensitive path accessible: {path}",
                base + path,
                description,
                f"Block access to {path} at the web server / CDN level.",
                f"HTTP {resp.status_code} — {len(resp.content)} bytes",
            ))


def audit_redirect(session, url, findings, console):
    console.log("[dim]Checking redirect behaviour…[/]")
    scheme, host, _ = _parse_url(url)
    if scheme == "https":
        http_url = "http://" + host
        resp = _get(session, http_url, allow_redirects=False, timeout=8)
        if resp is not None and resp.status_code in (200,):
            findings.append(Finding(
                "HIGH", "Transport Security",
                "HTTP not redirected to HTTPS",
                http_url,
                "Plain-HTTP requests are served without upgrading to HTTPS.",
                "Add a permanent redirect (301) from HTTP to HTTPS.",
                f"HTTP {resp.status_code}",
            ))
        elif resp is not None and resp.status_code in (301, 302, 307, 308):
            loc = resp.headers.get("Location", "")
            if DANGEROUS_REDIRECTS.match(loc):
                findings.append(Finding(
                    "CRITICAL", "Open Redirect",
                    "Dangerous redirect target in HTTP→HTTPS redirect",
                    http_url,
                    f"Redirect points to: {loc}",
                    "Validate redirect targets against an allowlist.",
                    f"Location: {loc}",
                ))


def audit_content_scanning(session, url, findings, console):
    """Scan page source for secrets and dangerous patterns."""
    console.log("[dim]Scanning page content for secrets / dangerous patterns…[/]")
    resp = _get(session, url, timeout=12)
    if resp is None or not resp.text:
        return

    content = resp.text
    # Limit to first 500 KB to avoid memory issues
    content = content[:512_000]

    for pattern, label in SECRET_PATTERNS:
        matches = pattern.findall(content)
        if matches:
            sample = str(matches[0])[:80]
            findings.append(Finding(
                "CRITICAL" if "Key" in label or "Private" in label else "HIGH",
                "Secrets in Response",
                f"{label} found in page source",
                url,
                f"A {label} pattern was detected in the page HTML/JS response.",
                "Remove secrets from client-visible code; rotate any exposed credentials immediately.",
                f"Sample: {sample}…",
            ))

    # Check for inline scripts with dangerous sinks
    dangerous_sinks = [
        ("document.write(", "DOM XSS sink: document.write"),
        ("eval(",           "Dangerous eval() call"),
        ("innerHTML =",     "DOM XSS sink: innerHTML assignment"),
        ("dangerouslySetInnerHTML", "React dangerouslySetInnerHTML"),
    ]
    for sink, label in dangerous_sinks:
        if sink in content:
            findings.append(Finding(
                "MEDIUM", "JavaScript Security",
                label,
                url,
                f"Found '{sink}' in page source — potential XSS vector.",
                "Replace with safer alternatives (textContent, DOMParser, etc.).",
            ))


def audit_graphql(session, base_url, findings, console):
    """Check for GraphQL introspection enabled."""
    console.log("[dim]Checking GraphQL introspection…[/]")
    endpoints = ["/graphql", "/api/graphql", "/gql", "/query"]
    payload = json.dumps({"query": "{ __schema { types { name } } }"})
    for ep in endpoints:
        url = base_url.rstrip("/") + ep
        try:
            resp = session.post(
                url,
                data=payload,
                headers={"Content-Type": "application/json"},
                timeout=8,
                verify=False,
            )
            if resp.status_code == 200 and "__schema" in resp.text:
                findings.append(Finding(
                    "MEDIUM", "GraphQL",
                    "GraphQL introspection enabled",
                    url,
                    "Introspection exposes the full API schema to any requester.",
                    "Disable introspection in production GraphQL endpoints.",
                    f"HTTP {resp.status_code} — introspection data returned",
                ))
        except Exception:
            pass


def audit_http_methods(session, url, findings, console):
    """Check for dangerous HTTP methods enabled (TRACE, PUT, DELETE)."""
    console.log("[dim]Checking HTTP methods…[/]")
    dangerous = ["TRACE", "PUT", "DELETE"]
    for method in dangerous:
        try:
            resp = session.request(method, url, timeout=8, verify=False)
            if resp.status_code not in (405, 501, 403):
                findings.append(Finding(
                    "MEDIUM" if method in ("PUT", "DELETE") else "LOW",
                    "HTTP Methods",
                    f"HTTP {method} method allowed",
                    url,
                    f"Server responded {resp.status_code} to a {method} request — method may be enabled.",
                    f"Disable the {method} method unless explicitly required.",
                    f"HTTP {resp.status_code}",
                ))
        except Exception:
            pass


# ── Set-Cookie header re-parsing ──────────────────────────────────────────────

def _rescan_cookies_from_headers(resp, findings):
    """requests merges Set-Cookie; use raw response to get all headers."""
    if resp is None:
        return
    try:
        raw_headers = resp.raw.headers
        for key in raw_headers.keys():
            if key.lower() == "set-cookie":
                for val in raw_headers.getlist(key):
                    _check_cookie_header(val, resp.url, findings)
    except Exception:
        pass


# ── report rendering ──────────────────────────────────────────────────────────

def render_report(findings: list[Finding], url: str, console: Console, output_json: Optional[str]):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    console.print()
    console.rule("[bold]Sedcurity Audit Report[/bold]")
    console.print(f"[dim]Target:[/dim] [bold]{url}[/bold]")
    console.print(f"[dim]Date:[/dim]   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    console.print()

    # Summary table
    summary = Table(box=box.ROUNDED, show_header=True, header_style="bold")
    summary.add_column("Severity", style="bold", width=12)
    summary.add_column("Count", justify="right", width=8)
    for sev in SEVERITY_ORDER:
        count = counts[sev]
        style = SEVERITY_COLOR.get(sev, "")
        summary.add_row(
            Text(sev, style=style),
            Text(str(count), style=style if count > 0 else "dim"),
        )
    console.print(summary)
    console.print()

    if not findings:
        console.print("[bold green]No findings — target appears well-hardened.[/bold green]")
        return

    # Sort by severity
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.severity))

    for f in ordered:
        color = SEVERITY_COLOR.get(f.severity, "")
        title = f"[{color}][{f.severity}][/{color}]  {f.title}"
        body_lines = [
            f"[dim]Category:[/dim]    {f.category}",
            f"[dim]Affected:[/dim]    {f.affected}",
            f"[dim]Description:[/dim] {f.description}",
        ]
        if f.remediation:
            body_lines.append(f"[dim]Remediation:[/dim] {f.remediation}")
        if f.evidence:
            body_lines.append(f"[dim]Evidence:[/dim]    {f.evidence}")

        console.print(Panel(
            "\n".join(body_lines),
            title=title,
            border_style=color.replace("bold ", "") if color else "white",
            padding=(0, 1),
        ))

    console.print()
    console.print(f"[bold]Total findings: {len(findings)}[/bold]")

    if output_json:
        data = {
            "target": url,
            "date": datetime.now().isoformat(),
            "summary": counts,
            "findings": [
                {
                    "severity": f.severity,
                    "category": f.category,
                    "title": f.title,
                    "affected": f.affected,
                    "description": f.description,
                    "remediation": f.remediation,
                    "evidence": f.evidence,
                }
                for f in ordered
            ],
        }
        with open(output_json, "w") as fh:
            json.dump(data, fh, indent=2)
        console.print(f"[dim]JSON report saved → {output_json}[/dim]")


# ── CLI entry point ───────────────────────────────────────────────────────────

@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.argument("url")
@click.option("--timeout", "-t", default=10, show_default=True,
              help="Per-request timeout in seconds.")
@click.option("--user-agent", "-ua", default="Sedcurity/1.0 (security-auditor)",
              show_default=True, help="Custom User-Agent string.")
@click.option("--skip", "-s", multiple=True,
              type=click.Choice(["headers", "tls", "cors", "paths", "content",
                                 "redirect", "graphql", "methods", "cookies"],
                                case_sensitive=False),
              help="Skip one or more audit phases (repeatable).")
@click.option("--output-json", "-o", default=None, metavar="FILE",
              help="Write findings to a JSON file.")
@click.option("--quiet", "-q", is_flag=True, help="Suppress progress messages.")
def main(url, timeout, user_agent, skip, output_json, quiet):
    """Sedcurity — web security auditor.

    \b
    Audits a target URL for common web security issues:
      • HTTP security headers
      • TLS / certificate configuration
      • CORS policy
      • Cookie security flags
      • Exposed sensitive files and paths
      • Content / secret scanning
      • HTTP method enumeration
      • GraphQL introspection

    \b
    Examples:
      sedcurity https://example.com
      sedcurity https://example.com --skip tls --skip graphql -o report.json
    """
    # Suppress InsecureRequestWarning (we intentionally verify=False for scanning)
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    console = Console(quiet=quiet)
    console.print(f"\n[bold cyan]Sedcurity[/bold cyan] — auditing [bold]{url}[/bold]\n")

    session = _session(timeout, user_agent)
    findings: list[Finding] = []
    skip_set = {s.lower() for s in skip}

    phases = [
        ("headers",  lambda: audit_headers(session, url, findings, console)),
        ("tls",      lambda: audit_tls(url, findings, console)),
        ("cors",     lambda: audit_cors(session, url, findings, console)),
        ("paths",    lambda: audit_exposed_paths(session, url, findings, console)),
        ("content",  lambda: audit_content_scanning(session, url, findings, console)),
        ("redirect", lambda: audit_redirect(session, url, findings, console)),
        ("graphql",  lambda: audit_graphql(session, url, findings, console)),
        ("methods",  lambda: audit_http_methods(session, url, findings, console)),
    ]

    resp = None
    for name, fn in phases:
        if name in skip_set:
            continue
        result = fn()
        if name == "headers":
            resp = result

    if "cookies" not in skip_set:
        console.log("[dim]Checking cookie security flags…[/]")
        _rescan_cookies_from_headers(resp, findings)

    render_report(findings, url, console, output_json)


if __name__ == "__main__":
    main()
