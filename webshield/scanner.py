\
import socket
import ssl
import time
from urllib.parse import urlparse, urljoin
from typing import Optional

import requests
from bs4 import BeautifulSoup

TIMEOUT = 10  # seconds
UA = {"User-Agent": "WebShield/1.1"}


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        return "https://" + raw
    return raw


def fetch(url: str):
    """Fetch a URL and return (final_url, status_code, headers, text, elapsed_ms, error, response, chain)."""
    t0 = time.perf_counter()
    try:
        resp = requests.get(url, timeout=TIMEOUT, allow_redirects=True, headers=UA)
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        chain = [{"url": h.url, "status": h.status_code} for h in resp.history] + [{"url": resp.url, "status": resp.status_code}]
        return resp.url, resp.status_code, dict(resp.headers), resp.text, elapsed_ms, None, resp, chain
    except Exception as e:
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        return url, None, {}, "", elapsed_ms, str(e), None, []


def _hostname_from_url(url: str) -> str:
    parsed = urlparse(url)
    return parsed.hostname or ""


def check_tls(hostname: str):
    """Return TLS info if 443 is reachable: {'ok': bool, 'tls_version': str, 'cert_expiry': str, 'issuer': str, 'error': str}"""
    info = {"ok": False, "tls_version": None, "cert_expiry": None, "issuer": None, "error": None}
    if not hostname:
        info["error"] = "no hostname"
        return info
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                info["ok"] = True
                info["tls_version"] = ssock.version()
                cert = ssock.getpeercert()
                info["cert_expiry"] = cert.get("notAfter")
                issuer_parts = []
                for tup in cert.get("issuer", []):
                    for key, val in tup:
                        if key in ("organizationName", "commonName"):
                            issuer_parts.append(val)
                info["issuer"] = ", ".join(issuer_parts) if issuer_parts else None
    except Exception as e:
        info["error"] = str(e)
    return info


def check_security_headers(headers: dict):
    """Evaluate common security headers and suggest fixes."""
    h = {k.lower(): v for k, v in headers.items()}
    findings = []

    def present(key):
        return key in h and bool(h[key])

    checks = {
        "Strict-Transport-Security (HSTS)": "strict-transport-security",
        "Content-Security-Policy (CSP)": "content-security-policy",
        "X-Content-Type-Options": "x-content-type-options",
        "X-Frame-Options": "x-frame-options",
        "Referrer-Policy": "referrer-policy",
        "Permissions-Policy": "permissions-policy",
    }
    for label, key in checks.items():
        ok = present(key)
        suggestion = None
        if not ok:
            if key == "strict-transport-security":
                suggestion = "Add HSTS, e.g. Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
            elif key == "content-security-policy":
                suggestion = "Add CSP, e.g. default-src 'self'; object-src 'none'; frame-ancestors 'none'"
            elif key == "x-content-type-options":
                suggestion = "Add X-Content-Type-Options: nosniff"
            elif key == "x-frame-options":
                suggestion = "Add X-Frame-Options: DENY (or SAMEORIGIN)"
            elif key == "referrer-policy":
                suggestion = "Add Referrer-Policy: no-referrer or strict-origin-when-cross-origin"
            elif key == "permissions-policy":
                suggestion = "Add Permissions-Policy to restrict powerful features"
        findings.append({"name": label, "present": ok, "suggestion": suggestion})

    server = h.get("server")
    x_powered_by = h.get("x-powered-by")
    if server:
        findings.append({"name": "Leaky 'Server' header", "present": False, "suggestion": "Remove or genericize the Server header"})
    if x_powered_by:
        findings.append({"name": "Leaky 'X-Powered-By' header", "present": False, "suggestion": "Remove X-Powered-By to avoid tech disclosure"})
    return findings


def check_cookies(resp):
    """Check Set-Cookie flags for Secure, HttpOnly, SameSite."""
    results = []
    if resp is None:
        return results
    set_cookie_headers = resp.headers.get("Set-Cookie")
    if not set_cookie_headers:
        return results
    cookies_raw = []
    if isinstance(set_cookie_headers, str):
        parts = set_cookie_headers.split(", ")
        cur = ""
        for p in parts:
            if "=" in p and (";" in p or cur == ""):
                if cur:
                    cookies_raw.append(cur)
                cur = p
            else:
                cur += ", " + p
        if cur:
            cookies_raw.append(cur)
    else:
        cookies_raw = list(set_cookie_headers)

    for raw in cookies_raw:
        lower = raw.lower()
        name = raw.split(";", 1)[0]
        has_secure = "secure" in lower
        has_httponly = "httponly" in lower
        has_samesite = "samesite" in lower
        results.append({
            "cookie": name,
            "secure": has_secure,
            "httponly": has_httponly,
            "samesite": has_samesite,
        })
    return results


def detect_mixed_content(html_text: str, final_url: str):
    """If the final URL is https, check for http:// subresources."""
    out = {"checked": False, "insecure_resources": []}
    if not (final_url or "").startswith("https://"):
        return out
    out["checked"] = True
    try:
        soup = BeautifulSoup(html_text or "", "html.parser")
        attrs = ["src", "href"]
        for tag in soup.find_all(True):
            for a in attrs:
                val = tag.get(a)
                if not val:
                    continue
                abs_url = urljoin(final_url, val)
                if abs_url.startswith("http://"):
                    out["insecure_resources"].append(abs_url)
    except Exception:
        pass
    return out


def check_https_enforcement(hostname: str):
    """Check if http://host redirects to https, and capture the chain."""
    result = {"tested": False, "redirects_to_https": None, "final_scheme": None, "chain": [], "error": None}
    if not hostname:
        result["error"] = "no hostname"
        return result
    result["tested"] = True
    url = f"http://{hostname}"
    t0 = time.perf_counter()
    try:
        resp = requests.get(url, timeout=TIMEOUT, allow_redirects=True, headers=UA)
        chain = [{"url": h.url, "status": h.status_code} for h in resp.history] + [{"url": resp.url, "status": resp.status_code}]
        result["chain"] = chain
        result["final_scheme"] = urlparse(resp.url).scheme
        result["redirects_to_https"] = result["final_scheme"] == "https"
    except Exception as e:
        result["error"] = str(e)
    return result




def check_directory_listing(hostname: str, scheme_hint: str = "https"):
    """Probe a tiny set of common directories to detect open listings.
    Returns: {"tested": int, "open": [{"path": str, "url": str, "status": int, "indicator": str}], "errors": []}
    Safe & light: ~6 tiny GETs max with short timeout.
    """
    result = {"tested": 0, "open": [], "errors": []}
    if not hostname:
        return result

    # Use a conservative, short list of common directories.
    candidates = [
        "/", "/assets/", "/uploads/", "/static/", "/public/", "/backup/", "/backups/", "/logs/"
    ]
    base_schemes = [scheme_hint] if scheme_hint in ("http", "https") else ["https", "http"]

    def is_listing(html: str) -> Optional[str]:
        if not html:
            return None
        lower = html.lower()
        # Heuristics: Apache/Nginx autoindex patterns
        if "<title>index of " in lower:
            return "Title: Index of"
        if "parent directory" in lower and ("name" in lower and "last modified" in lower):
            return "Parent Directory table"
        if "list of files" in lower and "<li>" in lower:
            return "List of files"
        # Some servers use "Directory listing for"
        if "directory listing for" in lower:
            return "Directory listing for"
        return None

    import requests
    from urllib.parse import urljoin

    tested = 0
    for path in candidates:
        # Build URL using hint first, fall back to opposite scheme if needed
        for scheme in base_schemes:
            url = f"{scheme}://{hostname}"
            try:
                resp = requests.get(urljoin(url, path), timeout=5, allow_redirects=True, headers=UA)
                tested += 1
                ctype = (resp.headers.get("Content-Type") or "").lower()
                if resp.status_code == 200 and "text/html" in ctype:
                    indicator = is_listing(resp.text or "")
                    if indicator:
                        result["open"].append({
                            "path": path, "url": resp.url, "status": resp.status_code, "indicator": indicator
                        })
                        break  # don't probe same path on other scheme
            except Exception as e:
                result["errors"].append(str(e))
        # Cap probes to avoid being noisy
        if tested >= 6:
            break

    result["tested"] = tested
    return result

def score_report(parts: dict) -> int:
    """Very simple scoring: start at 100, subtract for missing headers / leaky info / mixed content."""
    score = 100
    for f in parts.get("security_headers", []):
        if f["name"].startswith("Leaky"):
            score -= 5
        elif f.get("present") is False:
            score -= 8
    for c in parts.get("cookies", []):
        if not c["secure"] or not c["httponly"]:
            score -= 3
        if not c["samesite"]:
            score -= 2
    mc = parts.get("mixed_content", {})
    if mc.get("checked") and mc.get("insecure_resources"):
        score -= min(20, len(mc["insecure_resources"]) * 2)
    tls = parts.get("tls", {})
    if tls and not tls.get("ok"):
        score -= 10
    https = parts.get("https_enforcement", {})
    if https.get("tested") and https.get("redirects_to_https") is False:
        score -= 6
    dl = parts.get("directory_listing", {})
    if dl.get("open"):
        # penalize significantly; additional hits add small penalties
        score -= 12 + max(0, (len(dl.get("open")) - 1) * 2)
    return max(0, score)


def run_scan(url: str) -> dict:
    # Fetch normalized URL (https by default). Retry http if https fails.
    final_url, status, headers, html, elapsed_ms, err, resp, chain = fetch(url)
    if err and url.startswith("https://"):
        final_url, status, headers, html, elapsed_ms, err, resp, chain = fetch("http://" + urlparse(url).netloc)

    hostname = (final_url or url)
    hostname = urlparse(hostname).hostname or ""
    tls_info = check_tls(hostname)
    sec_headers = check_security_headers(headers)
    cookie_info = check_cookies(resp)
    mixed = detect_mixed_content(html, final_url or url)
    https_info = check_https_enforcement(hostname)
    scheme_hint = (final_url or url)
    scheme_hint = scheme_hint.split(":",1)[0] if "://" in scheme_hint else "https"
    dirlist = check_directory_listing(hostname, scheme_hint)

    result = {
        "input": url,
        "final_url": final_url,
        "status": status,
        "response_time_ms": elapsed_ms,
        "error": err,
        "security_headers": sec_headers,
        "cookies": cookie_info,
        "tls": tls_info,
        "mixed_content": mixed,
        "directory_listing": dirlist,
        "redirect_chain": chain,
        "https_enforcement": https_info,
    }
    result["score"] = score_report(result)
    return result