#!/usr/bin/env python3
"""Fetch one JavaScript URL without following redirects outside scan scope."""

import http.client
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


# Bound both remote response size and the time spent on a single network fetch.
MAX_BYTES = 10 * 1024 * 1024
HTTP_TIMEOUT_SECONDS = 12
USER_AGENT = "Kartoos-Recon-Automation/1.0"


class UnsafeRedirect(Exception):
    """Raised when a redirect would leave the authorized target scope."""

    def __init__(self, host):
        self.host = host or "unknown"


def parse_host(url):
    """Return a normalized HTTP(S) hostname, rejecting malformed or credentialed URLs."""
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return None
        if parsed.username is not None or parsed.password is not None:
            return None
        return (parsed.hostname or "").rstrip(".").lower() or None
    except ValueError:
        return None


def load_scope(path):
    """Load known discovered hosts; a missing scope file leaves target checks active."""
    scope = set()
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                host = line.strip().rstrip(".").lower()
                if host:
                    scope.add(host)
    except OSError:
        pass
    return scope


def host_in_scope(host, scope, target):
    """Allow an explicitly discovered host or any proper subdomain of target."""
    if not host:
        return False
    host = host.rstrip(".").lower()
    target = target.rstrip(".").lower()
    return host in scope or host == target or host.endswith("." + target)


class ScopeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Check each redirect before urllib opens a destination connection."""

    max_redirections = 5
    max_repeats = 3

    def __init__(self, scope, target):
        """Keep the host allowlist available to every redirect decision."""
        super().__init__()
        self.scope = scope
        self.target = target

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Resolve relative locations and block off-scope destinations."""
        next_url = urllib.parse.urljoin(req.full_url, newurl)
        next_host = parse_host(next_url)
        if not host_in_scope(next_host, self.scope, self.target):
            raise UnsafeRedirect(next_host)
        return super().redirect_request(req, fp, code, msg, headers, next_url)


def looks_like_html(body):
    """Reject HTML error/login pages even when their server claims JavaScript."""
    prefix = body[:4096].decode("utf-8-sig", errors="ignore").lstrip()
    # Skip leading HTML comments before looking for a document marker.
    while prefix.startswith("<!--"):
        end = prefix.find("-->", 4)
        if end < 0:
            return False
        prefix = prefix[end + 3 :].lstrip()
    return re.match(
        r"(?is)^(?:<!doctype\s+html\b|<(?:html|head|body)\b)", prefix
    ) is not None


def fetch(url, scope_path, target, output_path):
    """Fetch an in-scope script, validate its response, then atomically publish it."""
    # A temporary sibling file prevents partial downloads from looking like
    # completed JavaScript artifacts when the process is interrupted.
    target = target.rstrip(".").lower()
    scope = load_scope(scope_path)
    initial_host = parse_host(url)
    if not host_in_scope(initial_host, scope, target):
        print("source URL is outside the scan scope", file=sys.stderr)
        return 10

    opener = urllib.request.build_opener(ScopeRedirectHandler(scope, target))
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/javascript, text/javascript, */*;q=0.1",
        },
    )
    temp_path = output_path + ".part"
    try:
        with opener.open(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            final_host = parse_host(response.geturl())
            if not host_in_scope(final_host, scope, target):
                print("final response URL is outside the scan scope", file=sys.stderr)
                return 10

            content_type = (response.headers.get("Content-Type") or "").lower()
            if "text/html" in content_type or "application/xhtml+xml" in content_type:
                print("HTML response skipped", file=sys.stderr)
                return 11

            length = response.headers.get("Content-Length")
            if length:
                try:
                    if int(length) > MAX_BYTES:
                        print("response exceeds the 10 MiB file limit", file=sys.stderr)
                        return 12
                except ValueError:
                    pass

            body = bytearray()
            while len(body) <= MAX_BYTES:
                chunk = response.read(min(64 * 1024, MAX_BYTES + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
            if len(body) > MAX_BYTES:
                print("response exceeds the 10 MiB file limit", file=sys.stderr)
                return 12
            if not body:
                print("empty response", file=sys.stderr)
                return 18
            if looks_like_html(body):
                print("HTML response skipped", file=sys.stderr)
                return 11

            with open(temp_path, "wb") as out:
                out.write(body)
            os.replace(temp_path, output_path)
            return 0
    except UnsafeRedirect as exc:
        print("redirect outside scan scope blocked: " + exc.host, file=sys.stderr)
        return 10
    except urllib.error.HTTPError as exc:
        print("HTTP response status " + str(exc.code), file=sys.stderr)
        return 17
    except (socket.timeout, TimeoutError):
        print("request timed out", file=sys.stderr)
        return 14
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (socket.timeout, TimeoutError)):
            print("request timed out", file=sys.stderr)
            return 14
        if isinstance(exc.reason, ssl.SSLError):
            print("TLS certificate validation failed", file=sys.stderr)
            return 16
        print("network error: " + type(exc.reason).__name__, file=sys.stderr)
        return 15
    except ssl.SSLError:
        print("TLS certificate validation failed", file=sys.stderr)
        return 16
    except http.client.HTTPException as exc:
        print("incomplete or malformed HTTP response: " + type(exc).__name__, file=sys.stderr)
        return 15
    except OSError as exc:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        print("network or file error: " + type(exc).__name__, file=sys.stderr)
        return 15


def main(argv):
    """Validate positional arguments and return the fetcher's status code."""
    if len(argv) != 5:
        print("usage: safe_js_fetch.py URL SCOPE_FILE TARGET OUTPUT_FILE", file=sys.stderr)
        return 2
    return fetch(argv[1], argv[2], argv[3], argv[4])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
