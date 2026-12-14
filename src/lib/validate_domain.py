#!/usr/bin/env python3
"""Validate one DNS hostname, including canonical Unicode and Punycode labels."""

import encodings.idna as idna
import re
import sys
import unicodedata


ASCII_LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
ASCII_TLD = re.compile(r"^[A-Za-z]{2,63}$")


def valid_idn_chars(label):
    """Allow letters, digits, marks after the first character, and hyphens."""
    if not label or label[0] == "-" or label[-1] == "-":
        return False

    for index, char in enumerate(label):
        if ord(char) < 0x80:
            if not (("a" <= char <= "z") or ("A" <= char <= "Z") or ("0" <= char <= "9") or char == "-"):
                return False
            continue

        category = unicodedata.category(char)
        if index == 0 and category[0] == "M":
            return False
        if category[0] != "L" and category not in ("Mn", "Mc", "Nd"):
            return False
    return True


def to_ascii_label(label):
    """Return a canonical DNS label and its decoded Unicode form, if any."""
    is_ascii = all(ord(char) < 0x80 for char in label)
    if is_ascii:
        if len(label) > 63 or not ASCII_LABEL.match(label):
            return None, ""

        ascii_label = label.lower()
        if not ascii_label.startswith("xn--"):
            return ascii_label, ""
        if len(ascii_label) <= 4:
            return None, ""

        try:
            unicode_label = idna.ToUnicode(ascii_label)
            canonical_label = idna.ToASCII(unicode_label).decode("ascii").lower()
        except Exception:
            return None, ""
        if (
            canonical_label != ascii_label
            or all(ord(char) < 0x80 for char in unicode_label)
            or not valid_idn_chars(unicode_label)
        ):
            return None, ""
        return ascii_label, unicode_label

    if label.lower().startswith("xn--") or not valid_idn_chars(label):
        return None, ""

    try:
        ascii_label = idna.ToASCII(label).decode("ascii").lower()
        unicode_label = idna.ToUnicode(ascii_label)
        canonical_label = idna.ToASCII(unicode_label).decode("ascii").lower()
    except Exception:
        return None, ""

    if (
        ascii_label != canonical_label
        or len(ascii_label) > 63
        or not ASCII_LABEL.match(ascii_label)
    ):
        return None, ""
    return ascii_label, unicode_label


def valid_domain(domain):
    """Apply DNS length, label syntax, IDNA round-trip, and TLD rules."""
    if not domain or any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in domain):
        return False
    if "." not in domain or domain.startswith(".") or domain.endswith(".") or ".." in domain:
        return False

    labels = domain.split(".")
    if len(labels) < 2:
        return False

    ascii_labels = []
    unicode_labels = []
    for label in labels:
        if not label:
            return False
        ascii_label, unicode_label = to_ascii_label(label)
        if ascii_label is None:
            return False
        ascii_labels.append(ascii_label)
        unicode_labels.append(unicode_label)

    if len(".".join(ascii_labels)) > 253:
        return False

    tld = ascii_labels[-1]
    if tld.startswith("xn--"):
        decoded_tld = unicode_labels[-1]
        return bool(decoded_tld) and any(
            unicodedata.category(char)[0] == "L" for char in decoded_tld
        )
    return bool(ASCII_TLD.match(tld))


def main():
    """Read the candidate from stdin and use the process status as the result."""
    try:
        domain = sys.stdin.buffer.read().decode("utf-8")
    except UnicodeDecodeError:
        return 1
    return 0 if valid_domain(domain) else 1


if __name__ == "__main__":
    raise SystemExit(main())
