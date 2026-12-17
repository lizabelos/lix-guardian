# -*- coding: utf-8 -*-
"""PHP security, repository maintenance, reverse-proxy probing, and static fallback module."""

from __future__ import annotations

import glob
import html
import json
import logging
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Optional, Set, Tuple

from guardian import __version__
from guardian.config.loader import ensure_default_modules_file
from guardian.context import AlertItem
from guardian.modules.base import GuardianModule, ModuleResult

if TYPE_CHECKING:
    from guardian.context import ExecutionContext

logger = logging.getLogger("guardian.modules.php")

# Dedicated permissive SSL context used ONLY when probing internal reverse-proxy backends.
INTERNAL_PROBE_SSL_CTX = ssl.create_default_context()
INTERNAL_PROBE_SSL_CTX.check_hostname = False
INTERNAL_PROBE_SSL_CTX.verify_mode = ssl.CERT_NONE

# Strict TLS context for external security intelligence endpoints (php.net, api.osv.dev).
EXTERNAL_API_SSL_CTX = ssl.create_default_context()

NON_PHP_SERVER_PATTERNS = re.compile(
    r"\b(Werkzeug|gunicorn|uvicorn|daphne|waitress|tornado|TwistedWeb|Jetty|WildFly|Kestrel|"
    r"Cowboy|Express|Next\.js|Python|WEBrick|Puma|Unicorn)\b",
    re.I,
)


def version_tuple(v_str: str) -> Tuple[int, int, int]:
    """Convert '8.5.12' into integer tuple (8, 5, 12)."""
    clean = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", str(v_str or ""))
    if not clean:
        return (0, 0, 0)
    return tuple(int(x or 0) for x in clean.groups())


def http_fetch_with_retries(
    url: str,
    data: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 8,
    retries: int = 2,
    delay: float = 2.0,
    context: Optional[ssl.SSLContext] = None,
) -> str:
    """Perform an HTTP(S) request with immediate retries on transient glitches."""
    req_headers = headers or {"User-Agent": f"LIX-Guardian/{__version__}"}
    ctx = context if context is not None else EXTERNAL_API_SSL_CTX
    last_exc: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, data=data, headers=req_headers)
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return resp.read().decode("utf-8", errors="ignore")
        except Exception as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(delay)
    assert last_exc is not None
    raise last_exc


def get_installed_php_version(ctx: "ExecutionContext") -> Optional[str]:
    res = ctx.runner.run(["php", "-r", "echo PHP_VERSION;"], read_only=True, check=False, timeout=10)
    if not res.ok or not res.stdout.strip():
        return None
    return res.stdout.strip()


def fetch_php_net_state(ctx: "ExecutionContext", max_failures: int = 3):
    """Query php.net supported branches and latest patch versions with fault-tolerant caching."""
    headers = {"User-Agent": f"LIX-Guardian/{__version__}"}
    supported_branches: Set[str] = set()
    state = ctx.load_state()
    php_cache = state.setdefault("php_net", {})
    warnings: List[str] = []

    try:
        html_sup = http_fetch_with_retries(
            "https://www.php.net/supported-versions.php", headers=headers, timeout=8, retries=2
        )
        for tr in re.finditer(r'<tr\s+class=["\'](?:stable|security)["\'][^>]*>(.*?)</tr>', html_sup, re.S | re.I):
            m = re.search(r'<a[^>]*>\s*(\d+\.\d+)\s*</a>', tr.group(1), re.I)
            if m:
                supported_branches.add(m.group(1))

        raw_json = http_fetch_with_retries(
            "https://www.php.net/releases/index.php?json", headers=headers, timeout=8, retries=2
        )
        main_data = json.loads(raw_json)

        latest_overall_ver: Optional[str] = None
        for _, info in main_data.items():
            if isinstance(info, dict) and "version" in info:
                v = info["version"]
                if not latest_overall_ver or version_tuple(v) > version_tuple(latest_overall_ver):
                    latest_overall_ver = v

        if not latest_overall_ver:
            raise RuntimeError("Impossible de determiner la derniere version PHP depuis php.net.")

        if not supported_branches:
            maj, min_v, _ = version_tuple(latest_overall_ver)
            for m_idx in range(max(0, min_v - 3), min_v + 1):
                supported_branches.add(f"{maj}.{m_idx}")

        supported_versions: Dict[str, str] = {}
        for branch in sorted(supported_branches, key=version_tuple):
            url_b = f"https://www.php.net/releases/index.php?json&version={branch}"
            raw_b = http_fetch_with_retries(url_b, headers=headers, timeout=8, retries=2)
            b_data = json.loads(raw_b)
            ver = b_data.get("version")
            if not ver:
                raise RuntimeError(f"Aucune version retournee par php.net pour la branche {branch}")
            supported_versions[branch] = ver

        min_branch_str = sorted(supported_versions.keys(), key=version_tuple)[0]
        max_branch_str = sorted(supported_versions.keys(), key=version_tuple)[-1]
        min_branch_tuple = version_tuple(min_branch_str)[:2]
        latest_ver = supported_versions[max_branch_str]

        php_cache["failures"] = 0
        php_cache["supported_versions"] = supported_versions
        php_cache["min_branch"] = list(min_branch_tuple)
        php_cache["latest_ver"] = latest_ver
        php_cache["updated_at"] = int(time.time())
        ctx.save_state(state)

        summary_str = ", ".join(
            f"{k}: {v}" for k, v in sorted(supported_versions.items(), key=lambda x: version_tuple(x[0]), reverse=True)
        )
        logger.info("Etat php.net en direct : branche min=%s, versions=%s", min_branch_str, summary_str)
        return supported_versions, min_branch_tuple, latest_ver, None, warnings

    except Exception as exc:
        failures = int(php_cache.get("failures", 0)) + 1
        php_cache["failures"] = failures
        ctx.save_state(state)

        cached_sup = php_cache.get("supported_versions") or {}
        cached_min = tuple(php_cache.get("min_branch", [8, 2]))
        cached_latest = php_cache.get("latest_ver")

        if not cached_sup:
            local_ver = get_installed_php_version(ctx)
            if local_ver:
                m_loc = re.match(r"^(\d+\.\d+)", local_ver)
                if m_loc:
                    b_loc = m_loc.group(1)
                    cached_sup = {b_loc: local_ver}
                    cached_min = version_tuple(b_loc)[:2]
                    cached_latest = local_ver

        if failures <= max_failures and cached_sup:
            warn_msg = (
                f"php.net est temporairement injoignable ({exc}) — "
                f"echec {failures}/{max_failures} tolere, utilisation du cache local sans blocage."
            )
            logger.warning(warn_msg)
            warnings.append(warn_msg)
            return cached_sup, cached_min, cached_latest or "Inconnue", None, warnings

        err = (
            f"php.net est injoignable depuis {failures} executions consecutives "
            f"(seuil tolere : {max_failures}, erreur : {exc})."
        )
        logger.error(err)
        warnings.append(err)
        return cached_sup, (99, 99), cached_latest or "Inconnue (php.net injoignable)", err, warnings


def evaluate_php_version(
    ctx: "ExecutionContext",
    installed_version: str,
    php_net_state,
    *,
    max_failures: int = 3,
    force_test: bool = False,
    is_local: bool = False,
) -> Tuple[bool, str, List[str]]:
    """Evaluate whether a PHP version is healthy, EOL, outdated, or vulnerable on OSV."""
    supported_versions, min_supported_branch, latest_ver, php_net_err, _ = php_net_state
    reasons: List[str] = []

    if php_net_err:
        reasons.append(php_net_err)
        return True, latest_ver, reasons

    m = re.match(r"^(\d+\.\d+)", installed_version)
    branch = m.group(1) if m else ""

    if re.search(r"(rc|alpha|beta|dev)", installed_version, re.I):
        reasons.append(f"Version de pre-version/test non autorisee en production ({installed_version}).")

    # Detect distro-packaged PHP (e.g. 8.3.6-0ubuntu0.24.04.3) where upstream version lags due to distro backports.
    is_distro_backport_pkg = is_local and bool(re.search(r"(ubuntu|deb|el\d|remi)", installed_version, re.I))

    if not branch or version_tuple(branch)[:2] < min_supported_branch:
        min_b_str = f"{min_supported_branch[0]}.{min_supported_branch[1]}"
        reasons.append(
            f"La branche PHP {branch or installed_version} est en fin de vie (EOL) — "
            f"branche minimale supportee par php.net : PHP {min_b_str}."
        )
        required_ver = latest_ver
    elif branch not in supported_versions:
        reasons.append(f"La branche PHP {branch} n'est pas encore publiee comme version stable officielle sur php.net.")
        required_ver = latest_ver
    else:
        required_ver = supported_versions[branch]
        if version_tuple(installed_version) < version_tuple(required_ver) and not is_distro_backport_pkg:
            reasons.append(
                f"Version obsolete : PHP {installed_version} est installe alors que php.net requiert PHP {required_ver}."
            )

    state = ctx.load_state()
    osv_state = state.setdefault("osv", {})
    osv_cache = osv_state.setdefault("cache", {})

    clean_upstream_ver = re.match(r"^(\d+\.\d+\.\d+)", installed_version)
    query_ver = clean_upstream_ver.group(1) if clean_upstream_ver else installed_version

    try:
        osv_url = "https://api.osv.dev/v1/query"
        payload = json.dumps({"version": query_ver, "package": {"name": "php", "ecosystem": "GIT"}}).encode("utf-8")
        raw_osv = http_fetch_with_retries(
            osv_url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": f"LIX-Guardian/{__version__}"},
            timeout=8,
            retries=2,
        )
        osv_data = json.loads(raw_osv)
        vuln_ids: List[str] = []
        for vuln in osv_data.get("vulns", []):
            vid = vuln.get("id", "CVE")
            aliases = [a for a in (vuln.get("aliases") or []) if str(a).startswith("CVE-")]
            if is_local and ctx.os_adapter.capabilities.distro_cve_tracking:
                pkg_candidates = (f"php{branch}-cli", "php-cli", "php")
                if any(
                    ctx.os_adapter.is_cve_patched_locally(pkg_c, cve)
                    for pkg_c in pkg_candidates
                    for cve in ([vid] + aliases)
                    if str(cve).startswith("CVE-")
                ):
                    continue
            vuln_ids.append(vid)

        osv_state["failures"] = 0
        osv_cache[installed_version] = vuln_ids
        ctx.save_state(state)
        for vuln_id in vuln_ids:
            reasons.append(f"Vulnerabilite active referencee sur OSV.dev : {vuln_id}")
    except Exception as exc:
        failures = int(osv_state.get("failures", 0)) + 1
        osv_state["failures"] = failures
        ctx.save_state(state)
        if failures <= max_failures:
            logger.warning("api.osv.dev injoignable (%s) — echec %d/%d tolere.", exc, failures, max_failures)
            for vuln_id in osv_cache.get(installed_version, []):
                reasons.append(f"Vulnerabilite active referencee sur OSV.dev (cache) : {vuln_id}")
        else:
            osv_err = f"api.osv.dev est injoignable depuis {failures} executions ({exc})."
            logger.error(osv_err)
            reasons.append(osv_err)

    if force_test:
        reasons.append("Test manuel force (force_test_maintenance = true).")

    return bool(reasons), required_ver, reasons


def select_target_branch(
    ctx: "ExecutionContext",
    supported_versions: Dict[str, str],
    upgrade_to_latest: bool = False,
) -> Optional[str]:
    available_branches = ctx.os_adapter.select_available_php_branches(supported_versions)
    current_ver = get_installed_php_version(ctx)
    if current_ver and not upgrade_to_latest and not re.search(r"(rc|alpha|beta|dev)", current_ver, re.I):
        m_cur = re.match(r"^(\d+\.\d+)", current_ver)
        if m_cur:
            cur_branch = m_cur.group(1)
            if cur_branch in available_branches or (
                not available_branches and (not supported_versions or cur_branch in supported_versions)
            ):
                logger.info("Branche actuelle PHP %s supportee par php.net : maintien sur %s.", cur_branch, cur_branch)
                return cur_branch

    if not available_branches:
        if current_ver:
            m_cur = re.match(r"^(\d+\.\d+)", current_ver)
            if m_cur:
                return m_cur.group(1)
        logger.error("Aucune branche PHP stable et supportee trouvee dans les depots.")
        return None

    latest = sorted(available_branches, key=version_tuple)[-1]
    logger.info("Branche stable cible selectionnee : PHP %s", latest)
    return latest


def get_internal_ip_apache_expr(internal_allowed_ips: str) -> str:
    ip_conds = ["%{REMOTE_ADDR} == '127.0.0.1'", "%{REMOTE_ADDR} == '::1'"]
    for token in internal_allowed_ips.split():
        if "/" in token:
            ip_conds.append(f"-R '{token}'")
        else:
            octets = token.strip(".").split(".")
            if len(octets) == 4:
                ip_conds.append(f"-R '{token}/32'")
            elif len(octets) == 3:
                ip_conds.append(f"-R '{token}.0/24'")
            elif len(octets) == 2:
                ip_conds.append(f"-R '{token}.0.0/16'")
    return " || ".join(ip_conds)


def build_local_php_exposure_conf(
    installed_ver: str,
    cfg,
    *,
    php_disabled_or_blocked: bool,
    uses_fpm: bool,
) -> str:
    """Build Apache config exposing X-LIX-PHP-Version internally and guarding unparsed .php files."""
    apache_if_expr = get_internal_ip_apache_expr(cfg.php.internal_allowed_ips)
    lines = [
        "<IfModule mod_headers.c>",
        "  Header always unset X-Powered-By",
        f'  <If "{apache_if_expr}">',
        f'    Header always set X-LIX-PHP-Version "{installed_ver}"',
        "  </If>",
        "</IfModule>",
        '<Location "/">',
        '  <If "%{REQUEST_URI} =~ m#/(wp-config\\.php|\\.ht)#i">',
        "    Require all denied",
        "  </If>",
        "</Location>",
    ]

    php_block = (
        '<Location "/">\n'
        '  <If "%{REQUEST_FILENAME} =~ m#\\.(php|phtml|phar|php[0-9]*|inc)$#i || '
        '%{REQUEST_URI} =~ m#\\.(php|phtml|phar|php[0-9]*|inc)(/|$)#i">\n'
        "    Require all denied\n"
        "  </If>\n"
        "</Location>"
    )

    if php_disabled_or_blocked:
        lines.append(php_block)
    elif not uses_fpm:
        lines.extend(["<IfModule !php_module>", php_block, "</IfModule>"])

    return "\n".join(lines) + "\n"


def get_local_hostnames(ctx: "ExecutionContext") -> Set[str]:
    names = {"127.0.0.1", "localhost", "::1"}
    for cmd in (["hostname"], ["hostname", "-f"], ["hostname", "-A"]):
        res = ctx.runner.run(cmd, read_only=True, check=False, timeout=5)
        for part in res.stdout.split():
            if part.strip():
                names.add(part.strip().lower())
    return names


def discover_apache_proxies(ctx: "ExecutionContext") -> Dict[str, Dict[str, Set]]:
    """Scan Apache/httpd configuration for ProxyPass / ProxyPassMatch / RewriteRule [P] backends."""
    adapter = ctx.os_adapter
    local_hosts = get_local_hostnames(ctx)
    skip_names = {
        "zzz-php-security-maintenance.conf",
        "php-guardian-version-header.conf",
        "guardian-apache-hardening.conf",
        "guardian-distribution.conf",
        "guardian-wp-static.conf",
        "zzz-guardian-ssl-crypto.conf",
    }

    files_to_scan: List[Tuple[Path, Optional[str]]] = []
    for d in adapter.apache_scan_dirs:
        if d.exists():
            for f in sorted(d.glob("*.conf")):
                if f.name not in skip_names:
                    files_to_scan.append((f, None))

    scanned: Set[Tuple[Path, Optional[str]]] = set()
    backends: Dict[str, Dict[str, Set]] = {}
    static_dir = ctx.config.host.static_fallback_dir

    while files_to_scan:
        conf_file, inherited_vhost = files_to_scan.pop(0)
        real_path = conf_file.resolve() if conf_file.exists() else conf_file
        if (real_path, inherited_vhost) in scanned or not conf_file.exists():
            continue
        scanned.add((real_path, inherited_vhost))

        try:
            content = conf_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        current_vhost = inherited_vhost or conf_file.stem.replace(".conf", "")
        current_scheme = "https" if ("ssl" in conf_file.stem.lower() or ":443" in content) else "http"
        current_loc = "/"

        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            vh_match = re.match(r"^<VirtualHost\s+([^>]+)>", line, re.I)
            if vh_match:
                current_scheme = "https" if ":443" in vh_match.group(1) else "http"
                continue

            if re.match(r"^SSLEngine\s+on\b", line, re.I):
                current_scheme = "https"
                continue

            sn_match = re.match(r"^ServerName\s+(\S+)", line, re.I)
            if sn_match:
                current_vhost = sn_match.group(1).lower()
                continue

            loc_match = re.match(r"^<Location(?:Match)?\s+[\"']?([^\"'>\s]+)[\"']?\s*>", line, re.I)
            if loc_match:
                current_loc = loc_match.group(1)
                continue
            if re.match(r"^</Location", line, re.I):
                current_loc = "/"
                continue

            inc_match = re.match(r"^Include(?:Optional)?\s+(\S+)", line, re.I)
            if inc_match:
                inc_pattern = inc_match.group(1)
                if not inc_pattern.startswith("/"):
                    inc_pattern = str(adapter.apache_base_dir / inc_pattern)
                for matched_path in sorted(glob.glob(inc_pattern)):
                    mp = Path(matched_path)
                    if mp.name not in skip_names:
                        files_to_scan.append((mp, current_vhost))
                continue

            found_rules = []
            pp_match = re.match(r"^ProxyPass(?:Match)?\s+(?:(\S+)\s+)?(https?://\S+)", line, re.I)
            if pp_match:
                src_path = pp_match.group(1) or current_loc
                found_rules.append((src_path, pp_match.group(2)))

            rw_match = re.match(r"^RewriteRule\s+(\S+)\s+(https?://\S+)\s+\[.*?\bP\b.*?\]", line, re.I)
            if rw_match:
                found_rules.append((rw_match.group(1), rw_match.group(2)))

            for src_path, raw_url in found_rules:
                clean_url = re.sub(r"\$\d+", "", raw_url)
                parsed = urllib.parse.urlparse(clean_url)
                host = (parsed.hostname or "").lower()
                if not host or host in local_hosts:
                    continue
                if host == "www.lix.polytechnique.fr" and static_dir.exists():
                    continue

                clean_src = src_path if src_path.startswith("/") else "/" + src_path
                info = backends.setdefault(
                    host, {"urls": set(), "sources": set(), "conf_files": set(), "routes": []}
                )
                info["urls"].add(clean_url)
                info["sources"].add(f"{current_vhost}{clean_src}")
                info["conf_files"].add(real_path)
                info["routes"].append(
                    {
                        "public_host": current_vhost,
                        "public_scheme": current_scheme,
                        "base_path": clean_src.rstrip("/") or "/",
                        "backend_url": clean_url,
                        "conf_file": real_path,
                    }
                )

    return backends


def collect_vhost_excluded_subpaths(ctx: "ExecutionContext") -> Dict[str, Set[str]]:
    """
    Recursively collect non-root Alias/ProxyPass/Location subpaths per VirtualHost ServerName
    (and '*' for global drop-ins) so WordPress static mirrors never overwrite sibling apps.
    """
    adapter = ctx.os_adapter
    skip_names = {
        "zzz-php-security-maintenance.conf",
        "php-guardian-version-header.conf",
        "guardian-apache-hardening.conf",
        "guardian-wp-static.conf",
        "zzz-guardian-ssl-crypto.conf",
    }
    excluded: Dict[str, Set[str]] = {}
    files_to_scan: List[Tuple[Path, Optional[str]]] = []
    for d in [*adapter.apache_scan_dirs, adapter.apache_conf_dropin_dir]:
        if d.exists():
            for f in sorted(d.glob("*.conf")):
                if f.name not in skip_names:
                    files_to_scan.append((f, None))

    scanned: Set[Tuple[Path, Optional[str]]] = set()
    patterns = (
        re.compile(r'^\s*(?:Alias|ScriptAlias|WSGIScriptAlias)\s+["\']?(/[^\s"\']*)', re.I),
        re.compile(r'^\s*(?:AliasMatch|ScriptAliasMatch)\s+["\']?\^?(/[a-zA-Z0-9_\-\.]+)', re.I),
        re.compile(r'^\s*ProxyPass\s+["\']?(/[^\s"\']*)\s+(?!!)', re.I),
        re.compile(r'^\s*ProxyPassMatch\s+["\']?\^?(/[a-zA-Z0-9_\-\.]+)', re.I),
        re.compile(r'^\s*Redirect\s+(?:(?:permanent|temp|seeother|gone|\d{3})\s+)?["\']?(/[^\s"\']*)', re.I),
    )

    while files_to_scan:
        conf_file, inherited_vhost = files_to_scan.pop(0)
        real_path = conf_file.resolve() if conf_file.exists() else conf_file
        if (real_path, inherited_vhost) in scanned or not conf_file.exists():
            continue
        scanned.add((real_path, inherited_vhost))
        try:
            content = conf_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        is_global = conf_file.parent == adapter.apache_conf_dropin_dir
        current_vhost = inherited_vhost or ("*" if is_global else conf_file.stem.replace(".conf", "").lower())

        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            sn_match = re.match(r"^ServerName\s+(\S+)", line, re.I)
            if sn_match:
                current_vhost = sn_match.group(1).lower()
                continue
            inc_match = re.match(r"^Include(?:Optional)?\s+(\S+)", line, re.I)
            if inc_match:
                inc_pattern = inc_match.group(1)
                if not inc_pattern.startswith("/"):
                    inc_pattern = str(adapter.apache_base_dir / inc_pattern)
                for matched_path in sorted(glob.glob(inc_pattern)):
                    mp = Path(matched_path)
                    if mp.name not in skip_names:
                        files_to_scan.append((mp, current_vhost))
                continue
            for pat in patterns:
                m = pat.match(line)
                if m:
                    clean = "/" + m.group(1).strip("/").split("$")[0].rstrip("*^").strip("/")
                    if clean != "/":
                        excluded.setdefault(current_vhost, set()).add(clean)

        for loc_m in re.finditer(
            r'<Location(?:Match)?\s+["\']?\^?(/[^\s"\'>]+)["\']?[^>]*>(.*?)</Location',
            content,
            re.I | re.S,
        ):
            if re.search(r"^\s*ProxyPass\s+", loc_m.group(2), re.I | re.M):
                clean_loc = "/" + loc_m.group(1).strip("/").split("$")[0].rstrip("*^").strip("/")
                if clean_loc != "/":
                    excluded.setdefault(current_vhost, set()).add(clean_loc)

    return excluded


def detect_remote_php_version_http(urls: Set[str]) -> Tuple[Optional[str], str, bool]:
    """3-pass HTTP probe on backend URLs: native headers -> X-LIX-PHP-Version -> non-PHP detection."""
    candidate_urls: List[str] = []
    php_probe_urls: Set[str] = set()
    root_urls: Set[str] = set()

    for u in sorted(urls):
        parsed = urllib.parse.urlparse(u)
        root_url = f"{parsed.scheme}://{parsed.netloc}/"
        base = u.rstrip("/")
        root_urls.add(u)
        root_urls.add(root_url)
        for candidate in (
            u,
            f"{base}/index.php",
            f"{base}/doku.php",
            f"{base}/wp-login.php",
            root_url,
            f"{root_url}index.php",
        ):
            if candidate not in candidate_urls:
                candidate_urls.append(candidate)
            if candidate.endswith(".php"):
                php_probe_urls.add(candidate)

    last_status = None
    root_status = None
    php_probe_statuses: List[int] = []
    fallback_lix_header = None
    saw_php_hint = False
    non_php_server_detected = None
    backend_maintenance_detected = False

    for test_url in candidate_urls:
        headers = None
        body_snippet = ""
        status_code = None
        try:
            req = urllib.request.Request(test_url, headers={"User-Agent": f"LIX-Guardian-Probe/{__version__}"})
            with urllib.request.urlopen(req, timeout=4, context=INTERNAL_PROBE_SSL_CTX) as resp:
                status_code = resp.status
                headers = resp.headers
                if test_url in root_urls:
                    body_snippet = resp.read(4096).decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            status_code = e.code
            headers = e.headers
            try:
                body_snippet = e.read(4096).decode("utf-8", errors="ignore")
            except Exception:
                body_snippet = ""
        except Exception:
            continue

        last_status = status_code
        if test_url in root_urls and root_status is None:
            root_status = status_code
            if status_code in (403, 503) and "Acc" in body_snippet and "PHP" in body_snippet:
                backend_maintenance_detected = True
        if test_url in php_probe_urls and status_code is not None:
            php_probe_statuses.append(status_code)

        if not headers:
            continue

        set_cookie = " ".join(headers.get_all("Set-Cookie", []) or [])
        if "PHPSESSID" in set_cookie or "wordpress_" in set_cookie or "dokuwiki" in set_cookie.lower():
            saw_php_hint = True

        server_hdr = (headers.get("Server", "") or "") + " " + (headers.get("X-Powered-By", "") or "")
        m_non_php = NON_PHP_SERVER_PATTERNS.search(server_hdr)
        if m_non_php and "php" not in server_hdr.lower():
            non_php_server_detected = m_non_php.group(1)

        for h_name in ("X-Powered-By", "Server", "X-PHP-Version"):
            val = headers.get(h_name, "") or ""
            m = re.search(r"PHP/(\d+\.\d+\.\d+(?:~?[a-zA-Z0-9._-]+)?)", val, re.I)
            if m:
                return m.group(1), f"{h_name} natif sur {test_url}", backend_maintenance_detected

        lix_ver = (headers.get("X-LIX-PHP-Version", "") or "").strip()
        if lix_ver and not fallback_lix_header:
            if lix_ver.upper() == "NONE" or re.match(r"^\d+\.\d+\.\d+", lix_ver):
                fallback_lix_header = (lix_ver, test_url)

    if fallback_lix_header:
        val, url_seen = fallback_lix_header
        if val.upper() == "NONE":
            return "NONE", f"Serveur declare sans PHP (X-LIX-PHP-Version: NONE sur {url_seen})", False
        return val, f"En-tete interne X-LIX-PHP-Version sur {url_seen}", backend_maintenance_detected

    if non_php_server_detected and not saw_php_hint:
        return "NONE", f"Serveur non-PHP detecte automatiquement ({non_php_server_detected})", False

    if (
        root_status is not None
        and root_status < 500
        and not saw_php_hint
        and php_probe_statuses
        and all(code in (404, 400, 405) for code in php_probe_statuses)
    ):
        return "NONE", f"Aucun script PHP present (sondes .php en 404, racine HTTP {root_status})", False

    status_info = f"HTTP {last_status}" if last_status else "Serveur injoignable en HTTP"
    return None, f"Aucun en-tete PHP detecte ({status_info})", backend_maintenance_detected


def build_inline_error_html(
    server_label: str,
    installed_ver: str,
    required_ver: str,
    reasons: List[str],
    unexposed: bool = False,
) -> str:
    safe_server = html.escape(server_label)
    safe_inst = html.escape(installed_ver)
    safe_req = html.escape(required_ver)
    reasons_items = "".join(f"<li>{html.escape(r)}</li>" for r in reasons)

    if unexposed:
        title = "Maintenance de sécurité — Version de PHP non vérifiable"
        intro = (
            "L'accès à ce service est temporairement bloqué par le reverse-proxy car le serveur backend "
            "ne permet pas au frontal de vérifier sa version de PHP sur le réseau interne."
        )
        action_box = (
            "<div style='background:#fff7ed;border-left:4px solid #ea580c;padding:1rem;margin-top:1rem;'>"
            "<strong>Action requise pour l'administrateur de ce serveur :</strong><br>"
            "<ul>"
            "<li>Si ce serveur utilise PHP : lancez <code>php_guardian</code> sur la machine "
            "(l'en-tête de version ne sera visible que depuis le réseau interne du LIX et masqué sur Internet).</li>"
            "<li>Si ce serveur n'utilise pas PHP : lancez <code>php_guardian --no-php</code>.</li>"
            "</ul></div>"
        )
    else:
        title = "Accès temporairement bloqué par sécurité (PHP)"
        intro = (
            "Ce service dynamique PHP a été automatiquement mis en maintenance par mesure de sécurité "
            "(version de PHP non conforme ou vulnérabilité détectée)."
        )
        action_box = ""

    page = (
        "<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'>"
        f"<title>{title} - LIX</title>"
        "<style>"
        "body{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:5% 1rem;}"
        ".card{max-width:720px;margin:0 auto;background:#fff;border-top:6px solid #dc2626;border-radius:8px;"
        "padding:2rem;box-shadow:0 10px 15px -3px rgba(0,0,0,0.1);line-height:1.5;}"
        "h1{margin-top:0;color:#dc2626;font-size:1.45rem;}"
        ".meta{background:#f1f5f9;border-radius:6px;padding:1rem;margin:1.2rem 0;}"
        ".meta p{margin:0.4rem 0;font-size:1rem;}"
        ".bad{color:#dc2626;font-weight:700;font-family:monospace;font-size:1.05rem;}"
        ".good{color:#16a34a;font-weight:700;font-family:monospace;font-size:1.05rem;}"
        "code{background:#e2e8f0;padding:0.15rem 0.35rem;border-radius:4px;font-family:monospace;}"
        "ul{margin:0.5rem 0 0 1.2rem;color:#475569;}"
        "</style></head><body>"
        "<div class='card'>"
        f"<h1>{title}</h1>"
        f"<p>{intro}</p>"
        "<div class='meta'>"
        f"<p><strong>Serveur concerné :</strong> <code>{safe_server}</code></p>"
        f"<p><strong>Version de PHP détectée :</strong> <span class='bad'>{safe_inst}</span></p>"
        f"<p><strong>Version de PHP minimale requise :</strong> <span class='good'>{safe_req}</span></p>"
        "</div>"
        f"<p><strong>Détails :</strong></p><ul>{reasons_items}</ul>"
        f"{action_box}"
        "</div></body></html>"
    )
    clean_page = page.replace('"', "'").replace("\n", "")
    return clean_page.encode("ascii", "xmlcharrefreplace").decode("ascii")


def get_proxy_authz_directive(cfg) -> str:
    if cfg.php.bypass_maintenance_for_internal_ips and cfg.php.internal_allowed_ips:
        return (
            "    <RequireAll>\n"
            f"      Require ip {cfg.php.internal_allowed_ips}\n"
            "      Require not env bad_bot\n"
            "    </RequireAll>"
        )
    return "    Require all denied"


def stage_static_fallback_rewrite_conds(tx, conf_files: Set[Path], flag_file: Path, backends: Set[str]) -> None:
    """Ensure RewriteRule proxying to any configured static_fallback_backends checks RewriteCond <flag_file> !-f."""
    if not backends:
        return
    cond_line = f"RewriteCond {flag_file} !-f"
    hosts_pattern = "|".join(re.escape(h) for h in sorted(backends))
    rule_re = re.compile(rf"^\s*RewriteRule\s+\S+\s+https?://(?:{hosts_pattern})(?::\d+)?/", re.I)

    for conf_path in sorted(conf_files):
        if not conf_path.exists():
            continue
        try:
            text = conf_path.read_text(encoding="utf-8")
        except OSError:
            continue
        if cond_line in text:
            continue

        lines = text.splitlines()
        new_lines: List[str] = []
        changed = False
        for line in lines:
            if rule_re.match(line):
                insert_idx = len(new_lines)
                while insert_idx > 0 and re.match(r"^\s*RewriteCond\s+", new_lines[insert_idx - 1], re.I):
                    insert_idx -= 1
                indent = re.match(r"^(\s*)", line).group(1)  # type: ignore[union-attr]
                new_lines.insert(insert_idx, f"{indent}{cond_line}")
                changed = True
            new_lines.append(line)

        if changed:
            tx.stage_write(conf_path, "\n".join(new_lines) + "\n", mode=0o644)


def build_static_fallback_banner_block(static_dir: Path, reasons: List[str]) -> str:
    reason_short = html.escape(reasons[0] if reasons else "Maintenance de securite PHP en cours")
    banner_html = (
        "<div id='php-guardian-static-warning' "
        "style='position:fixed;bottom:12px;right:12px;z-index:99999;background:rgba(180,83,9,0.95);"
        "color:#fff;padding:8px 14px;border-radius:10px;font-size:12px;font-family:system-ui,sans-serif;"
        "box-shadow:0 4px 12px rgba(0,0,0,0.3);display:flex;align-items:center;gap:8px;"
        "border:1px solid rgba(255,255,255,0.3);max-width:460px;' "
        f"title='{reason_short}'>"
        "<span style='width:8px;height:8px;border-radius:50%;background:#fbbf24;display:inline-block;flex-shrink:0;'></span>"
        "<span>"
        "<span class='fr'><strong>Mode statique de secours</strong> : maintenance PHP en cours sur le serveur dynamique.</span>"
        "<span class='en'><strong>Static fallback mode</strong>: PHP maintenance in progress on the dynamic server.</span>"
        "</span>"
        "<span onclick='this.parentElement.remove();' "
        "style='cursor:pointer;opacity:0.85;padding-left:6px;font-weight:bold;' title='Masquer'>&#10005;</span>"
        "</div>"
    ).encode("ascii", "xmlcharrefreplace").decode("ascii")

    return (
        f'<Directory "{static_dir}">\n'
        "  <IfModule mod_substitute.c>\n"
        "    AddOutputFilterByType SUBSTITUTE text/html\n"
        f'    Substitute "s|<body([^>]*)>|<body$1>{banner_html}|i"\n'
        "  </IfModule>\n"
        "</Directory>\n"
    )


class PhpGuardianModule(GuardianModule):
    """Manages local PHP lifecycle, reverse-proxy PHP probing, Apache maintenance, and static fallback."""

    name = "php"

    def is_enabled(self, ctx: "ExecutionContext") -> bool:
        return ctx.config.php.enabled and ("php" in ctx.config.host.roles)

    def run(self, ctx: "ExecutionContext") -> ModuleResult:
        cfg = ctx.config
        adapter = ctx.os_adapter
        max_failures = cfg.php.max_api_failures
        force_test = cfg.php.force_test_maintenance or ctx.force_test_maintenance

        php_net_state = fetch_php_net_state(ctx, max_failures=max_failures)
        supported_versions, _, latest_ver, php_net_err, api_warnings = php_net_state
        ctx.warnings.extend(api_warnings)

        local_block_info: Optional[Tuple[str, str, List[str]]] = None
        target_branch: Optional[str] = None
        installed_ver: Optional[str] = None

        if cfg.host.disable_local_php:
            logger.info("Mode SANS PHP actif : verification / desinstallation de PHP local...")
            adapter.set_local_php_engine(False)
            if adapter.capabilities.package_management:
                adapter.uninstall_all_php_packages()
            installed_ver = "NONE"
        else:
            if adapter.capabilities.package_management:
                adapter.setup_php_repository(supported_versions, upgrade_to_latest=cfg.php.upgrade_to_latest_branch)
                target_branch = select_target_branch(
                    ctx, supported_versions, upgrade_to_latest=cfg.php.upgrade_to_latest_branch
                )
                if target_branch:
                    ensure_default_modules_file(cfg.php.modules_file, dry_run=(ctx.dry_run or ctx.check_only))
                    if cfg.php.modules_file.exists():
                        req_mods = [
                            line.strip()
                            for line in cfg.php.modules_file.read_text(encoding="utf-8").splitlines()
                            if line.strip() and not line.strip().startswith("#")
                        ]
                    else:
                        req_mods = []
                    adapter.install_php_branch(target_branch, req_mods)
                    adapter.purge_old_php_versions(target_branch)

            installed_ver = get_installed_php_version(ctx)
            if not installed_ver:
                if not (ctx.dry_run or ctx.check_only):
                    local_block_info = ("Introuvable", latest_ver, ["Le binaire PHP n'est pas fonctionnel apres installation."])
                else:
                    installed_ver = "NOT_INSTALLED"
            else:
                logger.info("Version PHP locale active : %s", installed_ver)
                if not target_branch:
                    m_b = re.match(r"^(\d+\.\d+)", installed_ver)
                    target_branch = m_b.group(1) if m_b else None
                is_vuln, req_ver, reasons = evaluate_php_version(
                    ctx,
                    installed_ver,
                    php_net_state,
                    max_failures=max_failures,
                    force_test=force_test,
                    is_local=True,
                )
                # If local PHP appears outdated and APT cache wasn't forced yet, force-refresh once to pick up brand-new patches.
                if (
                    is_vuln
                    and target_branch
                    and adapter.capabilities.package_management
                    and not (ctx.dry_run or ctx.check_only)
                    and version_tuple(installed_ver) < version_tuple(req_ver)
                ):
                    if adapter.refresh_package_index(force=True):
                        adapter.install_php_branch(target_branch, req_mods if cfg.php.modules_file.exists() else [])
                        new_ver = get_installed_php_version(ctx)
                        if new_ver and new_ver != installed_ver:
                            installed_ver = new_ver
                            is_vuln, req_ver, reasons = evaluate_php_version(
                                ctx,
                                installed_ver,
                                php_net_state,
                                max_failures=max_failures,
                                force_test=force_test,
                                is_local=True,
                            )
                if is_vuln:
                    local_block_info = (installed_ver, req_ver, reasons)

        # Probe proxied Apache backends.
        blocked_proxies: Dict[str, Tuple[str, str, List[str], str, bool]] = {}
        backends: Dict[str, Dict[str, Set]] = {}
        if cfg.php.check_proxied_servers and adapter.is_apache_installed():
            backends = discover_apache_proxies(ctx)
            logger.info("%d serveur(s) backend(s) detecte(s) dans Apache :", len(backends))

            min_versions_summary = " / ".join(
                f"{b}: {v}" for b, v in sorted(supported_versions.items(), key=lambda x: version_tuple(x[0]), reverse=True)
            ) or latest_ver

            for host, info in sorted(backends.items()):
                sources_str = ", ".join(sorted(info["sources"]))
                remote_ver, diag, backend_in_maint = detect_remote_php_version_http(info["urls"])

                if remote_ver == "NONE":
                    logger.info("  -> [OK - SANS PHP] %s [via %s] : %s", host, sources_str, diag)
                    continue

                if not remote_ver:
                    logger.warning("  -> [EXPOSE_PHP=OFF / INJOIGNABLE] %s [via %s] : %s", host, sources_str, diag)
                    if cfg.php.block_unexposed_php or host in cfg.php.static_fallback_backends:
                        blocked_proxies[host] = (
                            "Non exposee ou serveur injoignable",
                            min_versions_summary,
                            [
                                f"Impossible de verifier la version de PHP sur {host} ({diag}).",
                                "Aucun en-tete de version n'est accessible par le frontal sur le reseau interne.",
                            ],
                            sources_str,
                            True,
                        )
                    continue

                is_vuln, req_ver, reasons = evaluate_php_version(
                    ctx,
                    remote_ver,
                    php_net_state,
                    max_failures=max_failures,
                    force_test=(force_test and host in cfg.php.static_fallback_backends),
                    is_local=False,
                )
                if backend_in_maint and not is_vuln:
                    is_vuln = True
                    reasons.append(f"Le serveur backend {host} est lui-meme en page de maintenance PHP.")

                if is_vuln:
                    logger.warning("  -> [VULNERABLE / MAINTENANCE] %s [via %s] : PHP %s (requis : %s)", host, sources_str, remote_ver, req_ver)
                    blocked_proxies[host] = (remote_ver, req_ver, reasons, sources_str, False)
                else:
                    logger.info("  -> [OK] %s [via %s] : PHP %s (a jour, requis : %s)", host, sources_str, remote_ver, req_ver)

        ctx.blocked_proxy_hosts = set(blocked_proxies.keys())

        static_fallback_hosts = self._apply_apache_and_ini_changes(
            ctx,
            target_branch=target_branch,
            installed_ver=installed_ver,
            local_block_info=local_block_info,
            blocked_proxies=blocked_proxies,
            backends_info=backends,
        )

        # Register unified alerts.
        if local_block_info:
            inst_v, req_v, reasons = local_block_info
            ctx.add_alert(
                AlertItem(
                    issue_type="LOCAL_PHP",
                    target="local",
                    severity="critical",
                    summary=f"PHP local bloque en maintenance ({inst_v})",
                    installed=inst_v,
                    required=req_v,
                    reasons=reasons,
                )
            )

        for host, (inst_v, req_v, reasons, sources_str, is_unexposed) in sorted(blocked_proxies.items()):
            mode = "STATIC_FALLBACK" if host in static_fallback_hosts else ("UNEXPOSED" if is_unexposed else "BLOCKED_PROXY")
            ctx.add_alert(
                AlertItem(
                    issue_type=mode,
                    target=f"{host} ({sources_str})",
                    severity="high" if mode != "STATIC_FALLBACK" else "medium",
                    summary=f"Backend proxifie {host} en maintenance ({mode})",
                    installed=inst_v,
                    required=req_v,
                    reasons=reasons,
                )
            )

        if local_block_info or blocked_proxies:
            ctx.add_finding(
                self.name,
                "vulnerable",
                f"Maintenance active (local={'oui' if local_block_info else 'non'}, proxies={len(blocked_proxies)})",
                {"local_blocked": bool(local_block_info), "blocked_proxies": sorted(blocked_proxies.keys())},
            )
            return ModuleResult(
                name=self.name,
                status="vulnerable",
                summary=f"Maintenance PHP active ({len(blocked_proxies)} proxy(s) bloquee(s))",
            )

        ctx.add_finding(self.name, "ok", f"PHP local ({installed_ver or 'NONE'}) et {len(backends)} proxy(s) conformes")
        return ModuleResult(
            name=self.name,
            status="ok",
            summary=f"PHP ({installed_ver or 'NONE'}) et {len(backends)} backend(s) conformes",
        )

    def _apply_apache_and_ini_changes(
        self,
        ctx: "ExecutionContext",
        *,
        target_branch: Optional[str],
        installed_ver: Optional[str],
        local_block_info: Optional[Tuple[str, str, List[str]]],
        blocked_proxies: Dict[str, Tuple[str, str, List[str], str, bool]],
        backends_info: Dict[str, Dict[str, Set]],
    ) -> Set[str]:
        cfg = ctx.config
        adapter = ctx.os_adapter

        if not adapter.is_apache_installed():
            return set()

        tx = ctx.new_transaction(
            service_name="apache-php",
            validate_fn=adapter.validate_apache_config,
            reload_fn=lambda: adapter.reload_service(adapter.apache_service_name),
        )

        # Write expose_php = Off in php.ini conf.d directories.
        if not cfg.host.disable_local_php and target_branch:
            for ini_dir in adapter.get_php_ini_conf_dirs(target_branch):
                tx.stage_write(ini_dir / "99-php-guardian-expose.ini", "expose_php = Off\n", mode=0o644)

        # Manage local PHP engine state.
        if local_block_info:
            adapter.set_local_php_engine(False, target_branch)
        elif not cfg.host.disable_local_php and target_branch:
            adapter.set_local_php_engine(True, target_branch)

        expose_conf = adapter.apache_conf_dropin_dir / "php-guardian-version-header.conf"
        maint_conf = adapter.apache_conf_dropin_dir / "zzz-php-security-maintenance.conf"

        # Configure X-LIX-PHP-Version exposure and unparsed-PHP guard.
        if cfg.host.disable_local_php:
            exp_ver = "NONE"
            disabled_or_blocked = True
        elif local_block_info:
            exp_ver = f"DISABLED ({local_block_info[0]} - MAINTENANCE)"
            disabled_or_blocked = True
        else:
            exp_ver = installed_ver or "NONE"
            disabled_or_blocked = False

        exposure_content = build_local_php_exposure_conf(
            exp_ver,
            cfg,
            php_disabled_or_blocked=disabled_or_blocked,
            uses_fpm=adapter.uses_php_fpm(),
        )
        adapter.enable_apache_modules(["headers"])
        if tx.stage_write(expose_conf, exposure_content, mode=0o644):
            tx.stage_hook(
                lambda p=expose_conf: adapter.enable_apache_conf(p),
                lambda p=expose_conf: adapter.disable_apache_conf(p),
                f"enable {expose_conf.name}",
            )

        # Build maintenance & static fallback blocks.
        conf_blocks = [
            "# Fichier genere automatiquement par LIX Guardian - NE PAS MODIFIER MANUELLEMENT\n"
            "<IfModule mod_headers.c>\n"
            "  Header always unset X-Powered-By\n"
            "  Header always unset X-LIX-PHP-Version\n"
            "</IfModule>\n"
        ]
        static_fallback_hosts: Set[str] = set()
        static_fallback_reasons: List[str] = []
        all_fallback_confs: Set[Path] = set()

        for fb_host in cfg.php.static_fallback_backends:
            if fb_host in backends_info:
                all_fallback_confs.update(backends_info[fb_host].get("conf_files", set()))

        if local_block_info:
            inst_ver, req_ver, reasons = local_block_info
            inline_html = build_inline_error_html("PHP local", inst_ver, req_ver, reasons, unexposed=False)
            static_fallback_reasons.extend(reasons)
            conf_blocks.append(
                "<IfModule mod_dir.c>\n"
                "  DirectoryIndex index.html index.htm index.php\n"
                "</IfModule>\n"
                '<Location "/">\n'
                '  <If "%{REQUEST_FILENAME} =~ m#\\.(php|phtml|phar|php[0-9]*|inc)$#i || '
                '%{REQUEST_URI} =~ m#\\.(php|phtml|phar|php[0-9]*|inc)(/|$)#i">\n'
                f'    ErrorDocument 403 "{inline_html}"\n'
                f'    ErrorDocument 503 "{inline_html}"\n'
                "    Require all denied\n"
                "  </If>\n"
                "</Location>\n"
            )

        proxy_authz = get_proxy_authz_directive(cfg)
        static_dir = cfg.host.static_fallback_dir
        has_local_static = bool(static_dir and (static_dir / "index.html").exists())

        # Discover any WordPress static mirror directories maintained by WordPressStaticModule.
        wp_mirrors_by_host: Dict[str, List[Path]] = {}
        wp_state_path = ctx.state_dir / "wp_static_state.json"
        if wp_state_path.exists():
            try:
                wp_meta = json.loads(wp_state_path.read_text(encoding="utf-8"))
                for site_info in (wp_meta.get("sites") or {}).values():
                    b_host = str(site_info.get("internal_host", "")).lower()
                    t_dir = Path(str(site_info.get("target_dir", "")))
                    if b_host and t_dir and (t_dir / "index.html").exists():
                        wp_mirrors_by_host.setdefault(b_host, []).append(t_dir)
            except Exception:
                pass

        for host, (inst_ver, req_ver, reasons, sources_str, is_unexposed) in sorted(blocked_proxies.items()):
            inline_html = build_inline_error_html(
                f"{host} (via {sources_str})", inst_ver, req_ver, reasons, unexposed=is_unexposed
            )
            escaped_host = re.escape(host)
            wp_dirs = wp_mirrors_by_host.get(host, [])
            use_mainlix = has_local_static and host in cfg.php.static_fallback_backends

            if use_mainlix or wp_dirs:
                static_fallback_hosts.add(host)
                static_fallback_reasons.extend(reasons)
                conf_blocks.append(
                    '<Location "/">\n'
                    f'  <If "%{{REQUEST_FILENAME}} =~ m#^proxy:https?://{escaped_host}(:[0-9]+)?(/|$)#i">\n'
                    f'    ErrorDocument 403 "{inline_html}"\n'
                    "    Require all denied\n"
                    "  </If>\n"
                    "</Location>\n"
                )
                for wp_dir in wp_dirs:
                    tx.stage_write(wp_dir / ".php_maintenance", "\n".join(reasons or ["Maintenance PHP"]) + "\n", mode=0o644)
                    adapter.enable_apache_modules(["substitute", "filter"])
                    conf_blocks.append(build_static_fallback_banner_block(wp_dir, reasons))
            else:
                conf_blocks.append(
                    '<Location "/">\n'
                    f'  <If "%{{REQUEST_FILENAME}} =~ m#^proxy:https?://{escaped_host}(:[0-9]+)?(/|$)#i">\n'
                    f'    ErrorDocument 403 "{inline_html}"\n'
                    f"{proxy_authz}\n"
                    "  </If>\n"
                    "</Location>\n"
                )

        # Clean .php_maintenance flags on WordPress mirrors whose backend returned to healthy state.
        for b_host, wp_dirs in wp_mirrors_by_host.items():
            if b_host not in blocked_proxies:
                for wp_dir in wp_dirs:
                    tx.stage_delete(wp_dir / ".php_maintenance")

        need_static_fallback = bool(static_fallback_hosts or (local_block_info and has_local_static))
        if has_local_static:
            flag_file = static_dir / ".php_maintenance"
            if all_fallback_confs:
                stage_static_fallback_rewrite_conds(tx, all_fallback_confs, flag_file, cfg.php.static_fallback_backends)
            if need_static_fallback:
                tx.stage_write(flag_file, "\n".join(static_fallback_reasons or ["Maintenance PHP"]) + "\n", mode=0o644)
                adapter.enable_apache_modules(["substitute", "filter"])
                conf_blocks.append(build_static_fallback_banner_block(static_dir, static_fallback_reasons))
            else:
                tx.stage_delete(flag_file)

        if local_block_info or blocked_proxies or need_static_fallback:
            adapter.enable_apache_modules(["proxy", "headers"])
            if tx.stage_write(maint_conf, "\n".join(conf_blocks), mode=0o644):
                tx.stage_hook(
                    lambda p=maint_conf: adapter.enable_apache_conf(p),
                    lambda p=maint_conf: adapter.disable_apache_conf(p),
                    f"enable {maint_conf.name}",
                )
        else:
            if maint_conf.exists():
                tx.stage_hook(
                    lambda p=maint_conf: adapter.disable_apache_conf(p),
                    lambda p=maint_conf: adapter.enable_apache_conf(p),
                    f"disable {maint_conf.name}",
                )
                tx.stage_delete(maint_conf)

        outcome = tx.commit()
        ctx.record_transaction(outcome)
        return static_fallback_hosts
