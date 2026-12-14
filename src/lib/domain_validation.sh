#!/usr/bin/env bash

# Shared hostname validation for the CLI and host output setup. IDN conversion
# lives in Python so the same rule set is used by both Bash entry points.

_kartoos_domain_mode() {
  # Reject malformed dots early and distinguish plain ASCII from IDN input.
  local LC_ALL=C
  local domain="$1"
  local printable_ascii_re='^[!-~]+$'
  local domain_chars_re='^[A-Za-z0-9.-]+$'
  local xn_re='(^|\.)[Xx][Nn]--'

  if [[ -z "$domain" || "$domain" =~ [[:cntrl:][:space:]] ]]; then
    return 1
  fi
  if [[ "$domain" != *.* || "$domain" == .* || "$domain" == *. || "$domain" == *..* ]]; then
    return 1
  fi

  if [[ "$domain" =~ $printable_ascii_re ]]; then
    [[ "$domain" =~ $domain_chars_re ]] || return 1
    if [[ "$domain" =~ $xn_re ]]; then
      KARTOOS_DOMAIN_KIND="idn_ascii"
    else
      KARTOOS_DOMAIN_KIND="ascii"
    fi
  else
    KARTOOS_DOMAIN_KIND="idn"
  fi
}

_kartoos_is_valid_ascii_domain() {
  # Enforce DNS label/total lengths and the stricter ASCII TLD rule.
  local LC_ALL=C
  local domain="$1"

  if [[ -z "$domain" || ${#domain} -gt 253 || "$domain" =~ [[:cntrl:][:space:]] ]]; then
    return 1
  fi
  if [[ "$domain" != *.* || "$domain" == .* || "$domain" == *. || "$domain" == *..* ]]; then
    return 1
  fi

  local IFS='.'
  local -a labels=()
  read -r -a labels <<< "$domain"
  (( ${#labels[@]} >= 2 )) || return 1

  local label
  local label_re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$'
  local xn_label_re='^[Xx][Nn]--[A-Za-z0-9][A-Za-z0-9-]{1,57}[A-Za-z0-9]$'
  for label in "${labels[@]}"; do
    if [[ -z "$label" || ${#label} -gt 63 || ! "$label" =~ $label_re ]]; then
      return 1
    fi
    if [[ "$label" == [Xx][Nn]--* && ! "$label" =~ $xn_label_re ]]; then
      return 1
    fi
  done

  local tld="${labels[$((${#labels[@]} - 1))]}"
  local tld_alpha_re='^[A-Za-z]{2,63}$'
  [[ "$tld" =~ $tld_alpha_re || "$tld" =~ $xn_label_re ]]
}

_kartoos_find_python() {
  # Prefer python3 and accept `python` only when it actually runs Python 3.
  if command -v python3 >/dev/null 2>&1; then
    printf 'python3\n'
  elif command -v python >/dev/null 2>&1 && python -c 'import sys; raise SystemExit(0 if sys.version_info[0] >= 3 else 1)' >/dev/null 2>&1; then
    printf 'python\n'
  fi
}

is_valid_domain() {
  # Fast-path plain ASCII; delegate IDN round-trips to the shared validator.
  local domain="$1"
  local KARTOOS_DOMAIN_KIND=""

  _kartoos_domain_mode "$domain" || return 1
  if [[ "$KARTOOS_DOMAIN_KIND" == "ascii" ]]; then
    _kartoos_is_valid_ascii_domain "$domain"
    return $?
  fi

  local py_cmd
  py_cmd="$(_kartoos_find_python)"
  if [[ -n "$py_cmd" ]]; then
    # Keep the domain as UTF-8 input rather than embedding it in Python source;
    # the validator returns only a status code so it never rewrites user input.
    printf '%s' "$domain" | "$py_cmd" "${BASH_SOURCE[0]%/*}/validate_domain.py"
    return $?
  fi

  # Punycode can still be checked syntactically without Python, but Unicode
  # labels need the IDNA library for safe conversion and canonical validation.
  [[ "$KARTOOS_DOMAIN_KIND" == "idn_ascii" ]] && _kartoos_is_valid_ascii_domain "$domain"
}
