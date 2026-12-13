#!/usr/bin/env python3
"""Redact sensitive values from tool JSONL before it is persisted."""

import json
import os
import re
import sys
import urllib.parse


SENSITIVE_QUERY_KEYS = {
    "access_token", "auth", "authorization", "client_secret", "code", "cookie",
    "csrf", "id_token", "nonce", "password", "refresh_token", "samlrequest",
    "samlresponse", "secret", "session", "sessionid", "signature", "state",
    "token", "xsrf", "relaystate",
}
SENSITIVE_HEADER_NAMES = {
    "authorization", "cookie", "proxy-authorization", "set-cookie", "x-api-key",
}
NORMALIZED_SENSITIVE_QUERY_KEYS = {re.sub(r"[^a-z0-9]", "", key) for key in SENSITIVE_QUERY_KEYS}
NORMALIZED_SENSITIVE_HEADER_NAMES = {re.sub(r"[^a-z0-9]", "", key) for key in SENSITIVE_HEADER_NAMES}
URL_FIELDS = {"url", "input", "finalurl", "location", "redirect", "redirecturl", "redirectlocation"}


def redact_url(value):
    """Keep a URL's structure while masking known secret-bearing query values."""
    try:
        parts = urllib.parse.urlsplit(value)
    except (TypeError, ValueError):
        return value
    query = []
    for key, item in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
        normalized = re.sub(r"[^a-z0-9]", "", key.lower())
        if normalized in NORMALIZED_SENSITIVE_QUERY_KEYS:
            item = "[REDACTED]"
        query.append((key, item))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query, doseq=True), parts.fragment)
    )


def sanitize_cookies(cookies):
    """Remove cookie values from the list and mapping shapes used by scanners."""
    if isinstance(cookies, list):
        for cookie in cookies:
            if isinstance(cookie, dict):
                for key in list(cookie):
                    if str(key).lower() == "value":
                        cookie[key] = "[REDACTED]"
    elif isinstance(cookies, dict):
        for key in list(cookies):
            if str(key).lower() in {"value", "cookie", "set-cookie"}:
                cookies[key] = "[REDACTED]"


def sanitize_headers(headers):
    """Mask authorization and API key headers in either common JSON shape."""
    if isinstance(headers, list):
        for header in headers:
            if not isinstance(header, dict):
                continue
            name = header.get("key") or header.get("name") or ""
            normalized = re.sub(r"[^a-z0-9]", "", str(name).lower())
            if normalized in NORMALIZED_SENSITIVE_HEADER_NAMES and "value" in header:
                header["value"] = "[REDACTED]"
    elif isinstance(headers, dict):
        for name in list(headers):
            normalized = re.sub(r"[^a-z0-9]", "", str(name).lower())
            if normalized in NORMALIZED_SENSITIVE_HEADER_NAMES:
                headers[name] = "[REDACTED]"


def sanitize_nested(value):
    """Walk nested tool output and redact URLs, headers, cookies, and secret keys."""
    if isinstance(value, dict):
        for key, item in list(value.items()):
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if normalized in URL_FIELDS and isinstance(item, str):
                value[key] = redact_url(item)
            elif normalized in NORMALIZED_SENSITIVE_HEADER_NAMES:
                value[key] = "[REDACTED]"
            elif normalized == "headers":
                sanitize_headers(item)
                sanitize_nested(item)
            elif normalized == "cookies":
                sanitize_cookies(item)
            elif normalized in NORMALIZED_SENSITIVE_QUERY_KEYS and not isinstance(item, (dict, list)):
                value[key] = "[REDACTED]"
            else:
                sanitize_nested(item)
    elif isinstance(value, list):
        for item in value:
            sanitize_nested(item)


def sanitize_record(record):
    """Sanitize one parsed JSON object before it is written to disk."""
    sanitize_nested(record)
    sanitize_headers(record.get("headers"))


def main(argv):
    """Stream JSONL records through a temporary file, then atomically replace output."""
    # Rewriting through a sibling temp file avoids leaving a half-sanitized
    # destination if input parsing or disk I/O fails partway through.
    if len(argv) != 3:
        print("usage: sanitize_jsonl.py INPUT_JSONL OUTPUT_JSONL", file=sys.stderr)
        return 2

    source, destination = argv[1:]
    temporary = destination + ".tmp"
    try:
        with open(source, "r", encoding="utf-8", errors="replace") as in_fh, open(
            temporary, "w", encoding="utf-8"
        ) as out_fh:
            for line in in_fh:
                if not line.strip():
                    continue
                record = json.loads(line)
                if not isinstance(record, dict):
                    continue
                sanitize_record(record)
                out_fh.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        os.replace(temporary, destination)
    except (OSError, json.JSONDecodeError, UnicodeError):
        try:
            os.remove(temporary)
        except OSError:
            pass
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
