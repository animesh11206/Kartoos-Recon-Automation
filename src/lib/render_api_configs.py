#!/usr/bin/env python3
"""Render unified Kartoos API keys into temporary per-run tool configs."""

import argparse
import json
import os
import tempfile
from pathlib import Path


def clean_val(name: str) -> str:
    """Read one environment value and strip surrounding whitespace or quotes."""
    raw = os.environ.get(name, "").strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ('"', "'"):
        raw = raw[1:-1].strip()
    return raw


def split_csv(val: str) -> list[str]:
    """Turn comma-separated credential lists into trimmed nonempty entries."""
    if not val:
        return []
    return [part.strip() for part in val.split(",") if part.strip()]


def first_nonempty(*names: str) -> str:
    """Apply the documented environment-variable precedence for one setting."""
    for name in names:
        val = clean_val(name)
        if val:
            return val
    return ""


def split_pair(val: str) -> tuple[str, str]:
    """Split a username/key pair once, preserving colons in the second value."""
    if ":" not in val:
        return ("", "")
    left, right = val.split(":", 1)
    return (left.strip(), right.strip())


def write_secure(path: Path, content: str) -> None:
    """Write a generated config with owner-only permissions where supported."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def resolve_pair(override_env: str, left_envs: tuple[str, ...], right_envs: tuple[str, ...]) -> list[str]:
    """Prefer a complete provider override, otherwise combine separate fields."""
    override_vals = split_csv(clean_val(override_env)) if override_env else []
    if override_vals:
        return override_vals
    left = first_nonempty(*left_envs)
    right = first_nonempty(*right_envs)
    if left and right:
        return [f"{left}:{right}"]
    return []


def render_subfinder(out_path: Path) -> int:
    """Render Subfinder's provider map from canonical, legacy, and tool-specific keys."""
    providers: dict[str, list[str]] = {}

    single_map = {
        "bevigil": ("SUBFINDER_BEVIGIL", "AMASS_BEVIGIL_APIKEY", "BEVIGIL_API_KEY"),
        "binaryedge": ("SUBFINDER_BINARYEDGE", "AMASS_BINARYEDGE_APIKEY", "BINARYEDGE_API_KEY"),
        "bufferover": ("SUBFINDER_BUFFEROVER", "AMASS_BUFFEROVER_APIKEY", "BUFFEROVER_API_KEY"),
        "builtwith": ("SUBFINDER_BUILTWITH", "AMASS_BUILTWITH_APIKEY", "BUILTWITH_API_KEY"),
        "c99": ("SUBFINDER_C99", "C99_API_KEY"),
        "certspotter": ("SUBFINDER_CERTSPOTTER", "AMASS_CERTSPOTTER_APIKEY", "CERTSPOTTER_API_KEY"),
        "chaos": ("SUBFINDER_CHAOS", "AMASS_CHAOS_APIKEY", "CHAOS_KEY", "PDCP_API_KEY"),
        "chinaz": ("SUBFINDER_CHINAZ", "CHINAZ_API_KEY"),
        "dnsdb": ("SUBFINDER_DNSDB", "AMASS_DNSDB_APIKEY", "DNSDB_API_KEY"),
        "dnsrepo": ("SUBFINDER_DNSREPO", "DNSREPO_API_KEY"),
        "fullhunt": ("SUBFINDER_FULLHUNT", "AMASS_FULLHUNT_APIKEY", "FULLHUNT_API_KEY"),
        "github": ("SUBFINDER_GITHUB", "AMASS_GITHUB_APIKEY", "GITHUB_TOKEN"),
        "hunter": ("SUBFINDER_HUNTER", "AMASS_HUNTER_APIKEY", "HUNTER_API_KEY"),
        "intelx": ("SUBFINDER_INTELX", "AMASS_INTELX_APIKEY", "INTELX_API_KEY"),
        "leakix": ("SUBFINDER_LEAKIX", "AMASS_LEAKIX_APIKEY", "LEAKIX_API_KEY"),
        "netlas": ("SUBFINDER_NETLAS", "AMASS_NETLAS_APIKEY", "NETLAS_API_KEY"),
        "profundis": ("SUBFINDER_PROFUNDIS", "PROFUNDIS_API_KEY"),
        "quake": ("SUBFINDER_QUAKE", "AMASS_QUAKE_APIKEY", "QUAKE_API_KEY"),
        "redhuntlabs": ("SUBFINDER_REDHUNTLABS", "REDHUNTLABS_API_KEY"),
        "robtex": ("SUBFINDER_ROBTEX", "AMASS_ROBTEX_APIKEY", "ROBTEX_API_KEY"),
        "securitytrails": ("SUBFINDER_SECURITYTRAILS", "AMASS_SECURITYTRAILS_APIKEY", "SECURITYTRAILS_API_KEY"),
        "shodan": ("SUBFINDER_SHODAN", "AMASS_SHODAN_APIKEY", "SHODAN_API_KEY"),
        "threatbook": ("SUBFINDER_THREATBOOK", "AMASS_THREATBOOK_APIKEY", "THREATBOOK_API_KEY"),
        "virustotal": ("SUBFINDER_VIRUSTOTAL", "AMASS_VIRUSTOTAL_APIKEY", "VIRUSTOTAL_API_KEY", "VT_API_KEY"),
        "whoisxmlapi": ("SUBFINDER_WHOISXMLAPI", "AMASS_WHOISXML_APIKEY", "WHOISXML_API_KEY"),
    }

    for provider, env_names in single_map.items():
        items = split_csv(first_nonempty(*env_names))
        if items:
            providers[provider] = items

    pair_map = {
        "censys": ("SUBFINDER_CENSYS", ("AMASS_CENSYS_API_ID", "CENSYS_API_ID"), ("AMASS_CENSYS_SECRET", "CENSYS_API_SECRET")),
        "facebook": ("SUBFINDER_FACEBOOK", ("FB_APP_ID",), ("FB_APP_SECRET",)),
        "fofa": ("SUBFINDER_FOFA", ("AMASS_FOFA_USERNAME", "FOFA_EMAIL"), ("AMASS_FOFA_APIKEY", "FOFA_API_KEY", "FOFA_KEY")),
        "passivetotal": ("SUBFINDER_PASSIVETOTAL", ("AMASS_PASSIVETOTAL_USERNAME", "PASSIVETOTAL_USERNAME"), ("AMASS_PASSIVETOTAL_APIKEY", "PASSIVETOTAL_API_KEY")),
        "zoomeye": ("SUBFINDER_ZOOMEYE", ("AMASS_ZOOMEYE_USERNAME", "ZOOMEYE_USERNAME"), ("AMASS_ZOOMEYE_PASSWORD", "ZOOMEYE_PASSWORD")),
    }

    for provider, (override_env, left_envs, right_envs) in pair_map.items():
        vals = resolve_pair(override_env, left_envs, right_envs)
        if vals:
            providers[provider] = vals

    zoomeye_host = first_nonempty("ZOOMEYE_HOST") or "zoomeye.hk"
    zoomeye_api_vals = split_csv(first_nonempty("SUBFINDER_ZOOMEYEAPI", "ZOOMEYE_API_KEY"))
    if zoomeye_api_vals:
        providers["zoomeyeapi"] = [
            item if ":" in item else f"{zoomeye_host}:{item}"
            for item in zoomeye_api_vals
        ]

    lines = ["# Managed by Kartoos from api.env"]
    for provider in sorted(providers):
        lines.append(f"{provider}:")
        for item in providers[provider]:
            lines.append(f"  - {json.dumps(item)}")

    write_secure(out_path, "\n".join(lines) + "\n")
    return len(providers)


def render_amass(datasources_path: Path, config_path: Path) -> int:
    """Render Amass datasource credentials plus a config pointing to that file."""
    datasources: list[tuple[str, dict[str, dict[str, str]]]] = []

    single_key_sources = [
        ("BeVigil", ("AMASS_BEVIGIL_APIKEY", "BEVIGIL_API_KEY", "SUBFINDER_BEVIGIL")),
        ("BinaryEdge", ("AMASS_BINARYEDGE_APIKEY", "BINARYEDGE_API_KEY", "SUBFINDER_BINARYEDGE")),
        ("BufferOver", ("AMASS_BUFFEROVER_APIKEY", "BUFFEROVER_API_KEY", "SUBFINDER_BUFFEROVER")),
        ("BuiltWith", ("AMASS_BUILTWITH_APIKEY", "BUILTWITH_API_KEY", "SUBFINDER_BUILTWITH")),
        ("C99", ("AMASS_C99_APIKEY", "C99_API_KEY", "SUBFINDER_C99")),
        ("CertSpotter", ("AMASS_CERTSPOTTER_APIKEY", "CERTSPOTTER_API_KEY", "SUBFINDER_CERTSPOTTER")),
        ("Chaos", ("AMASS_CHAOS_APIKEY", "PDCP_API_KEY", "CHAOS_KEY", "SUBFINDER_CHAOS")),
        ("DNSDB", ("AMASS_DNSDB_APIKEY", "DNSDB_API_KEY", "SUBFINDER_DNSDB")),
        ("DNSRepo", ("AMASS_DNSREPO_APIKEY", "DNSREPO_API_KEY", "SUBFINDER_DNSREPO")),
        ("FullHunt", ("AMASS_FULLHUNT_APIKEY", "FULLHUNT_API_KEY", "SUBFINDER_FULLHUNT")),
        ("GitHub", ("AMASS_GITHUB_APIKEY", "GITHUB_TOKEN", "SUBFINDER_GITHUB")),
        ("Hunter", ("AMASS_HUNTER_APIKEY", "HUNTER_API_KEY", "SUBFINDER_HUNTER")),
        ("IntelX", ("AMASS_INTELX_APIKEY", "INTELX_API_KEY", "SUBFINDER_INTELX")),
        ("LeakIX", ("AMASS_LEAKIX_APIKEY", "LEAKIX_API_KEY", "SUBFINDER_LEAKIX")),
        ("Netlas", ("AMASS_NETLAS_APIKEY", "NETLAS_API_KEY", "SUBFINDER_NETLAS")),
        ("Quake", ("AMASS_QUAKE_APIKEY", "QUAKE_API_KEY", "SUBFINDER_QUAKE")),
        ("SecurityTrails", ("AMASS_SECURITYTRAILS_APIKEY", "SECURITYTRAILS_API_KEY", "SUBFINDER_SECURITYTRAILS")),
        ("Shodan", ("AMASS_SHODAN_APIKEY", "SHODAN_API_KEY", "SUBFINDER_SHODAN")),
        ("ThreatBook", ("AMASS_THREATBOOK_APIKEY", "THREATBOOK_API_KEY", "SUBFINDER_THREATBOOK")),
        ("URLScan", ("AMASS_URLSCAN_APIKEY", "URLSCAN_API_KEY", "GAU_URLSCAN_API_KEY")),
        ("VirusTotal", ("AMASS_VIRUSTOTAL_APIKEY", "VIRUSTOTAL_API_KEY", "VT_API_KEY", "SUBFINDER_VIRUSTOTAL")),
        ("WhoisXMLAPI", ("AMASS_WHOISXMLAPI_APIKEY", "AMASS_WHOISXML_APIKEY", "WHOISXML_API_KEY", "SUBFINDER_WHOISXMLAPI")),
    ]

    for ds_name, env_candidates in single_key_sources:
        items = split_csv(first_nonempty(*env_candidates))
        if items:
            creds: dict[str, dict[str, str]] = {}
            for idx, item in enumerate(items):
                acct_name = "account" if idx == 0 else f"account{idx + 1}"
                creds[acct_name] = {"apikey": item}
            datasources.append((ds_name, creds))

    # Censys uses apikey (API ID) + secret
    censys_id = first_nonempty("AMASS_CENSYS_API_ID", "CENSYS_API_ID")
    censys_secret = first_nonempty("AMASS_CENSYS_SECRET", "CENSYS_API_SECRET")
    if not (censys_id and censys_secret):
        sub_censys = split_csv(clean_val("SUBFINDER_CENSYS"))
        if sub_censys:
            p_id, p_sec = split_pair(sub_censys[0])
            censys_id = censys_id or p_id
            censys_secret = censys_secret or p_sec
    if censys_id and censys_secret:
        datasources.append(("Censys", {"account": {"apikey": censys_id, "secret": censys_secret}}))

    # FacebookCT uses app1.apikey + app1.secret
    fb_id = first_nonempty("FB_APP_ID")
    fb_secret = first_nonempty("FB_APP_SECRET")
    if not (fb_id and fb_secret):
        sub_fb = split_csv(clean_val("SUBFINDER_FACEBOOK"))
        if sub_fb:
            p_id, p_sec = split_pair(sub_fb[0])
            fb_id = fb_id or p_id
            fb_secret = fb_secret or p_sec
    if fb_id and fb_secret:
        datasources.append(("FacebookCT", {"app1": {"apikey": fb_id, "secret": fb_secret}}))

    # FOFA and PassiveTotal use username + apikey
    pair_sources = [
        ("FOFA", ("AMASS_FOFA_USERNAME", "FOFA_EMAIL"), ("AMASS_FOFA_APIKEY", "FOFA_API_KEY", "FOFA_KEY"), "SUBFINDER_FOFA"),
        ("PassiveTotal", ("AMASS_PASSIVETOTAL_USERNAME", "PASSIVETOTAL_USERNAME"), ("AMASS_PASSIVETOTAL_APIKEY", "PASSIVETOTAL_API_KEY"), "SUBFINDER_PASSIVETOTAL"),
    ]
    for ds_name, user_envs, key_envs, subfinder_env in pair_sources:
        user_val = first_nonempty(*user_envs)
        key_val = first_nonempty(*key_envs)
        if not (user_val and key_val):
            pair_items = split_csv(clean_val(subfinder_env))
            if pair_items:
                p_user, p_key = split_pair(pair_items[0])
                user_val = user_val or p_user
                key_val = key_val or p_key
        if user_val and key_val:
            datasources.append((ds_name, {"account": {"username": user_val, "apikey": key_val}}))

    # ZoomEye uses username + password (preferred in Amass) or apikey
    zoomeye_user = first_nonempty("AMASS_ZOOMEYE_USERNAME", "ZOOMEYE_USERNAME")
    zoomeye_pass = first_nonempty("AMASS_ZOOMEYE_PASSWORD", "ZOOMEYE_PASSWORD")
    if not (zoomeye_user and zoomeye_pass):
        sub_zy_user = split_csv(clean_val("SUBFINDER_ZOOMEYE"))
        if sub_zy_user and ":" in sub_zy_user[0]:
            p_user, p_pass = split_pair(sub_zy_user[0])
            zoomeye_user = zoomeye_user or p_user
            zoomeye_pass = zoomeye_pass or p_pass
    zoomeye_key = first_nonempty("AMASS_ZOOMEYE_APIKEY", "ZOOMEYE_API_KEY")
    if not zoomeye_key:
        sub_zy_api = split_csv(clean_val("SUBFINDER_ZOOMEYEAPI"))
        if sub_zy_api:
            zoomeye_key = split_pair(sub_zy_api[0])[1] if ":" in sub_zy_api[0] else sub_zy_api[0]

    if zoomeye_user and zoomeye_pass:
        acct = {"username": zoomeye_user, "password": zoomeye_pass}
        if zoomeye_key:
            acct["apikey"] = zoomeye_key
        datasources.append(("ZoomEye", {"account": acct}))
    elif zoomeye_key:
        acct = {"apikey": zoomeye_key}
        if zoomeye_user:
            acct["username"] = zoomeye_user
        datasources.append(("ZoomEye", {"account": acct}))

    ds_lines = [
        "# Managed by Kartoos from api.env",
        "global_options:",
        "  minimum_ttl: 1440",
    ]
    if datasources:
        ds_lines.append("datasources:")
        for ds_name, creds in datasources:
            ds_lines.append(f"  - name: {json.dumps(ds_name)}")
            ds_lines.append("    ttl: 10080")
            ds_lines.append("    creds:")
            for acct_name, fields in creds.items():
                ds_lines.append(f"      {acct_name}:")
                for field, val in fields.items():
                    ds_lines.append(f"        {field}: {json.dumps(val)}")
    else:
        ds_lines.append("datasources: []")

    cfg_lines = [
        "# Managed by Kartoos",
        "options:",
        f"  datasources: {json.dumps(str(datasources_path))}",
    ]

    write_secure(datasources_path, "\n".join(ds_lines) + "\n")
    write_secure(config_path, "\n".join(cfg_lines) + "\n")
    return len(datasources)


def render_gau(out_path: Path) -> int:
    """Create a restrained GAU config and add URLScan credentials when present."""
    urlscan_key = first_nonempty("URLSCAN_API_KEY", "GAU_URLSCAN_API_KEY")
    lines = [
        "# Managed by Kartoos from api.env",
        "threads = 2",
        "verbose = false",
        "retries = 15",
        "subdomains = false",
        "parameters = false",
        'providers = ["wayback", "commoncrawl", "otx", "urlscan"]',
        'blacklist = ["ttf", "woff", "svg", "png", "jpg"]',
        "json = false",
    ]
    if urlscan_key:
        lines.extend([
            "",
            "[urlscan]",
            f"apikey = {json.dumps(urlscan_key)}",
        ])

    write_secure(out_path, "\n".join(lines) + "\n")
    return 1 if urlscan_key else 0


def render_github_tokens(out_path: Path) -> int:
    """Write one token per line for tools that accept a token file."""
    tokens = split_csv(first_nonempty("GITHUB_TOKEN"))
    if not tokens:
        if out_path.exists():
            out_path.unlink()
        return 0
    write_secure(out_path, "\n".join(tokens) + "\n")
    return len(tokens)


def render_interactsh_configs(nuclei_path: Path, interactsh_path: Path) -> tuple[int, int]:
    """Keep Nuclei and Interactsh client settings aligned from the same keys."""
    server = first_nonempty("INTERACTSH_SERVER", "NUCLEI_INTERACTSH_SERVER")
    token = first_nonempty("INTERACTSH_TOKEN", "NUCLEI_INTERACTSH_TOKEN")
    if not (server or token):
        for p in (nuclei_path, interactsh_path):
            if p.exists():
                p.unlink()
        return (0, 0)

    nuclei_lines = ["# Managed by Kartoos from api.env"]
    interactsh_lines = ["# Managed by Kartoos from api.env"]
    if server:
        nuclei_lines.append(f"interactsh-server: {json.dumps(server)}")
        interactsh_lines.append(f"server: {json.dumps(server)}")
    if token:
        nuclei_lines.append(f"interactsh-token: {json.dumps(token)}")
        interactsh_lines.append(f"token: {json.dumps(token)}")

    write_secure(nuclei_path, "\n".join(nuclei_lines) + "\n")
    write_secure(interactsh_path, "\n".join(interactsh_lines) + "\n")
    return (1, 1)


def main() -> int:
    """Create all per-run configs and print counts without exposing credential data."""
    # The counts help the shell report which providers were wired while keeping
    # the generated secrets confined to the private temporary output directory.
    parser = argparse.ArgumentParser(description="Render Kartoos temp API config files.")
    parser.add_argument("--out-dir", default=os.environ.get("KARTOOS_API_TMP_DIR", ""), help="Directory for temp config files.")
    args = parser.parse_args()

    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        out_dir = Path(tempfile.mkdtemp(prefix="kartoos-api."))

    try:
        os.chmod(out_dir, 0o700)
    except OSError:
        pass

    subfinder_count = render_subfinder(out_dir / "subfinder-provider-config.yaml")
    amass_count = render_amass(out_dir / "amass-datasources.yaml", out_dir / "amass-config.yaml")
    gau_count = render_gau(out_dir / "gau.toml")
    github_count = render_github_tokens(out_dir / "github.tokens")
    nuclei_cfg, interactsh_cfg = render_interactsh_configs(
        out_dir / "nuclei-config.yaml",
        out_dir / "interactsh-config.yaml",
    )

    print(
        f"subfinder={subfinder_count} amass={amass_count} gau_urlscan={gau_count} "
        f"github_tokens={github_count} nuclei_cfg={nuclei_cfg} interactsh_cfg={interactsh_cfg}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
