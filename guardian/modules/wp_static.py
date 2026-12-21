# -*- coding: utf-8 -*-
"""Automatic multi-WordPress static mirror generator and Apache shield/fallback module."""

from __future__ import annotations

import gzip
import hashlib
import html
import http.client
import json
import logging
import os
import re
import shutil
import subprocess
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple

from guardian import __version__
from guardian.modules.base import GuardianModule, ModuleResult
from guardian.modules.php import (
    INTERNAL_PROBE_SSL_CTX,
    collect_vhost_excluded_subpaths,
    discover_apache_proxies,
    get_local_hostnames,
)
from guardian.transaction import atomic_write_text

if TYPE_CHECKING:
    from guardian.context import ExecutionContext

logger = logging.getLogger("guardian.modules.wp_static")

WP_STATIC_CONF_NAME = "guardian-wp-static.conf"
WP_STATIC_STATE_FILE = "wp_static_state.json"

STATIC_EXTENSIONS = frozenset(
    {
        ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
        ".pdf", ".zip", ".tar", ".gz", ".woff", ".woff2", ".ttf", ".eot", ".otf",
        ".xml", ".txt", ".json", ".ics", ".webmanifest", ".mp4", ".webm", ".ogg", ".mp3",
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv", ".html", ".htm",
    }
)

# Extra assets dynamically loaded by the LIX custom WordPress theme's JS Web Components.
LIX_THEME_REQUIRED_ASSETS = (
    "/favicon.ico",
    "/merged.ics",
    "/wp-content/plugins/lixics/merged.ics",
    "/static-data/members.json",
    "/static-data/hal_articles.json",
    "/static-data/hal_theses.json",
    "/static-data/current_theses.json",
    "/static-data/news.json",
    "/wp-content/themes/lix/manifest.json",
    "/wp-includes/js/wp-emoji-release.min.js",
    "/wp-content/themes/lix/dist/bundle.css",
    "/wp-content/themes/lix/dist/bundle.js",
    "/wp-content/themes/lix/components/consent/consent.js",
    "/wp-content/themes/lix/thirdparty/mmenu-js/dist/mmenu.js",
    "/wp-content/themes/lix/thirdparty/mburger/dist/mburger/index.js",
    "/wp-content/themes/lix/thirdparty/mburger/dist/mburger/js/index.js",
    "/wp-content/themes/lix/images/icons/copy.svg",
    "/wp-content/themes/lix/images/icons/mail.svg",
    "/wp-content/themes/lix/images/icons/phone.svg",
    "/wp-content/themes/lix/images/icons/web.svg",
    "/wp-content/themes/lix/images/icons/search.svg",
    "/wp-content/themes/lix/images/icons/rss.svg",
    "/wp-content/themes/lix/images/icons/twitter.svg",
    "/wp-content/themes/lix/images/icons/english.svg",
    "/wp-content/themes/lix/images/icons/person-profile-icon.svg",
    "/wp-content/themes/lix/images/icons/angle-circle-arrow-right-icon.svg",
    "/wp-content/themes/lix/images/icons/clock-date-calendar-icon.svg",
    "/wp-content/themes/lix/images/icons/tag-icon.svg",
    "/wp-content/themes/lix/images/icons/world-globe-line-icon.svg",
    "/wp-content/themes/lix/images/icons/pencil-icon.svg",
    "/wp-content/themes/lix/images/logos/lix/LIX.svg",
    "/wp-content/themes/lix/images/logos/lix/LIX.pdf",
    "/wp-content/themes/lix/images/logos/lix/LIX.ico",
    "/wp-content/themes/lix/images/logos/lix/LIX_72ppi.png",
    "/wp-content/themes/lix/images/logos/lix/LIX_150ppi.png",
    "/wp-content/themes/lix/images/logos/lix/LIX_300ppi.png",
    "/wp-content/themes/lix/images/logos/lix/LIX_600ppi.png",
    "/wp-content/themes/lix/images/logos/lix/LIX_72ppi.jpg",
    "/wp-content/themes/lix/images/logos/lix/LIX_150ppi.jpg",
    "/wp-content/themes/lix/images/logos/lix/LIX_300ppi.jpg",
    "/wp-content/themes/lix/images/logos/lix/LIX_600ppi.jpg",
    "/wp-content/themes/lix/images/logos/lix/LIX_72ppi.webp",
    "/wp-content/themes/lix/images/logos/lix/LIX_150ppi.webp",
    "/wp-content/themes/lix/images/logos/lix/LIX_300ppi.webp",
    "/wp-content/themes/lix/images/logos/lix/LIX_600ppi.webp",
)


@dataclass
class WordPressSiteTarget:
    """Discovered or configured WordPress site served via Apache reverse-proxy."""

    slug: str
    public_host: str
    public_scheme: str
    base_path: str  # "/" or "/subpath" (no trailing slash unless "/")
    backend_url: str
    internal_host: str
    internal_port: Optional[int]
    internal_scheme: str
    mode: str  # "shield" | "fallback"
    target_dir: Path
    excluded_subpaths: Set[str] = field(default_factory=set)
    conf_files: Set[Path] = field(default_factory=set)
    is_local: bool = False  # run by this very Apache (extra_sites only)


@dataclass
class HttpResponseData:
    status: int
    headers: Dict[str, str]
    body: bytes
    final_url: str

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def content_type(self) -> str:
        return self.header("content-type", "")

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class InternalHostHttpClient:
    """Thread-safe stdlib HTTP(S) client routing public_host directly to internal_host."""

    def __init__(
        self,
        *,
        internal_host: str,
        internal_port: Optional[int],
        internal_scheme: str,
        public_host: str,
        public_scheme: str,
        timeout: int = 15,
    ) -> None:
        self.internal_host = internal_host
        self.internal_port = internal_port
        self.internal_scheme = internal_scheme
        self.public_host = public_host
        self.public_scheme = public_scheme
        self.timeout = timeout

    def _raw_request(
        self,
        scheme: str,
        host: str,
        port: Optional[int],
        path_and_query: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> HttpResponseData:
        headers = {
            "Host": self.public_host,
            "X-Forwarded-Host": self.public_host,
            "X-Forwarded-Proto": self.public_scheme,
            "User-Agent": f"LIX-Guardian-StaticMirror/{__version__}",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        if extra_headers:
            headers.update(extra_headers)

        if scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port=port or 443, timeout=self.timeout, context=INTERNAL_PROBE_SSL_CTX
            )
        else:
            conn = http.client.HTTPConnection(host, port=port or 80, timeout=self.timeout)

        try:
            conn.request("GET", path_and_query, headers=headers)
            resp = conn.getresponse()
            raw_body = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            enc = hdrs.get("content-encoding", "").lower()
            if "gzip" in enc and raw_body:
                try:
                    raw_body = gzip.decompress(raw_body)
                except Exception:
                    pass
            elif "deflate" in enc and raw_body:
                try:
                    raw_body = zlib.decompress(raw_body)
                except Exception:
                    try:
                        raw_body = zlib.decompress(raw_body, -zlib.MAX_WBITS)
                    except Exception:
                        pass
            return HttpResponseData(
                status=resp.status,
                headers=hdrs,
                body=raw_body,
                final_url=f"{self.public_scheme}://{self.public_host}{path_and_query}",
            )
        finally:
            conn.close()

    def get(
        self,
        url: str,
        *,
        extra_headers: Optional[Dict[str, str]] = None,
        max_redirects: int = 5,
    ) -> Optional[HttpResponseData]:
        current = url
        for _ in range(max_redirects + 1):
            parsed = urllib.parse.urlparse(current)
            target_host = (parsed.hostname or "").lower()
            if target_host and target_host not in (self.public_host.lower(), self.internal_host.lower()):
                return None

            pq = parsed.path or "/"
            if parsed.query:
                pq = f"{pq}?{parsed.query}"

            try:
                resp = self._raw_request(
                    self.internal_scheme,
                    self.internal_host,
                    self.internal_port,
                    pq,
                    extra_headers=extra_headers,
                )
            except Exception:
                return None

            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.header("location")
                if not loc:
                    return resp
                next_url = urllib.parse.urljoin(current, loc)
                # Strip any port introduced by internal redirect to internal_host:port when public_host is used.
                np = urllib.parse.urlparse(next_url)
                if (np.hostname or "").lower() in (self.public_host.lower(), self.internal_host.lower()):
                    current = urllib.parse.urlunparse((self.public_scheme, self.public_host, np.path, np.params, np.query, ""))
                    continue
                return resp

            resp.final_url = urllib.parse.urlunparse(
                (self.public_scheme, self.public_host, parsed.path or "/", parsed.params, parsed.query, "")
            )
            return resp
        return None


class _LinkExtractor(HTMLParser):
    """Stdlib HTMLParser extracting internal assets, page links, and inline style URLs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.asset_urls: List[str] = []
        self.link_urls: List[str] = []
        self.inline_style_chunks: List[str] = []
        self._in_style = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "style":
            self._in_style = True
        if "style" in attr_map and attr_map["style"]:
            self.inline_style_chunks.append(attr_map["style"])

        if t == "link":
            href = attr_map.get("href", "")
            rel = attr_map.get("rel", "").lower().split()
            if href and any(r in rel for r in ("stylesheet", "icon", "shortcut", "apple-touch-icon", "manifest", "preload")):
                self.asset_urls.append(href)
        elif t == "script":
            if attr_map.get("src"):
                self.asset_urls.append(attr_map["src"])
        elif t in ("img", "image", "source"):
            for k in ("src", "data-src", "data-original"):
                if attr_map.get(k):
                    self.asset_urls.append(attr_map[k])
            if attr_map.get("srcset"):
                for entry in attr_map["srcset"].split(","):
                    parts = entry.strip().split()
                    if parts:
                        self.asset_urls.append(parts[0])
        elif t in ("video", "audio", "track", "object", "embed"):
            for k in ("src", "data", "poster"):
                if attr_map.get(k):
                    self.asset_urls.append(attr_map[k])
        elif t == "a":
            if attr_map.get("href"):
                self.link_urls.append(attr_map["href"])

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "style":
            self._in_style = False

    def handle_data(self, data: str) -> None:
        if self._in_style and data:
            self.inline_style_chunks.append(data)


def _site_slug(public_host: str, base_path: str) -> str:
    clean_bp = base_path.strip("/")
    raw = public_host.lower() if not clean_bp else f"{public_host.lower()}__{clean_bp.replace('/', '_')}"
    return re.sub(r"[^a-z0-9._-]+", "_", raw)


def _build_client(site: WordPressSiteTarget, timeout: int = 15) -> InternalHostHttpClient:
    return InternalHostHttpClient(
        internal_host=site.internal_host,
        internal_port=site.internal_port,
        internal_scheme=site.internal_scheme,
        public_host=site.public_host,
        public_scheme=site.public_scheme,
        timeout=timeout,
    )


def _prefix_url(site: WordPressSiteTarget, rel_subpath: str) -> str:
    bp = "" if site.base_path == "/" else site.base_path.rstrip("/")
    sub = rel_subpath if rel_subpath.startswith("/") else "/" + rel_subpath
    return f"{site.public_scheme}://{site.public_host}{bp}{sub}"


def probe_is_wordpress(client: InternalHostHttpClient, site: WordPressSiteTarget) -> bool:
    """Detect whether a proxied backend site is powered by WordPress."""
    root_resp = client.get(_prefix_url(site, "/"))
    if root_resp and root_resp.status == 200:
        body = root_resp.text
        if "/wp-content/" in body or "/wp-includes/" in body or re.search(
            r'<meta[^>]+name=["\']generator["\'][^>]+WordPress', body, re.I
        ):
            return True

    wp_json = client.get(_prefix_url(site, "/wp-json/"))
    if wp_json and wp_json.status == 200 and "wp/v2" in wp_json.text:
        return True

    wp_login = client.get(_prefix_url(site, "/wp-login.php"))
    if wp_login and wp_login.status in (200, 403) and (
        "wp-submit" in wp_login.text or "wordpress_test_cookie" in wp_login.header("set-cookie")
    ):
        return True

    return False


def _is_broken_wp_response(resp: Optional[HttpResponseData]) -> bool:
    if resp is None or resp.status != 200:
        return True
    body = resp.text
    if not body.strip():
        return True
    fatal_markers = (
        "Error establishing a database connection",
        "There has been a critical error on this website",
        "Fatal error:",
        "Parse error:",
    )
    return any(m in body for m in fatal_markers)


def compute_wp_change_fingerprint(client: InternalHostHttpClient, site: WordPressSiteTarget) -> Optional[str]:
    """
    Fast (< 200ms) fingerprint combining WP REST API latest modified_gmt + totals, RSS feed, and home body hash.
    Returns None if the backend is unhealthy (so existing healthy static mirror is never overwritten).
    """
    home = client.get(_prefix_url(site, "/"))
    if _is_broken_wp_response(home):
        return None
    assert home is not None

    # Strip volatile CSRF nonces / HTML timing comments before hashing home HTML.
    norm_home = re.sub(r"<!--.*?-->", "", home.text, flags=re.S)
    norm_home = re.sub(r'(["\'])(?:_wpnonce|nonce)["\']\s*:\s*["\'][a-f0-9]+["\']', r"\1nonce\1:\1x\1", norm_home, flags=re.I)
    norm_home = re.sub(r'name=["\']_wpnonce["\']\s+value=["\'][a-f0-9]+["\']', 'name="_wpnonce" value="x"', norm_home, flags=re.I)
    home_hash = hashlib.sha256(norm_home.encode("utf-8", errors="replace")).hexdigest()

    parts: List[str] = [f"home={home_hash}"]
    for ep in ("posts", "pages"):
        r = client.get(
            _prefix_url(site, f"/wp-json/wp/v2/{ep}?per_page=1&orderby=modified&order=desc&_fields=id,modified_gmt")
        )
        if r and r.status == 200:
            total = r.header("x-wp-total", "?")
            parts.append(f"{ep}={total}:{r.text.strip()}")

    feed = client.get(_prefix_url(site, "/feed/"))
    if feed and feed.status == 200:
        m = re.search(r"<lastBuildDate>(.*?)</lastBuildDate>", feed.text, re.I)
        if m:
            parts.append(f"feed={m.group(1).strip()}")

    combined = "|".join(parts)
    return hashlib.sha256(combined.encode("utf-8")).hexdigest()


class WordPressStaticCrawler:
    """Generic stdlib WordPress-to-static crawler with disk streaming and incremental asset cache."""

    def __init__(
        self,
        site: WordPressSiteTarget,
        *,
        workers: int = 8,
        timeout: int = 15,
        max_pages: int = 1500,
        max_size_mb: int = 500,
        max_query_variants: int = 12,
        owner_user_group: Tuple[str, str] = ("www-data", "www-data"),
        previous_asset_meta: Optional[Dict[str, Dict[str, str]]] = None,
    ) -> None:
        self.site = site
        self.workers = max(1, workers)
        self.timeout = max(3, timeout)
        self.max_pages = max(1, max_pages)
        self.max_bytes = max(1, max_size_mb) * 1024 * 1024
        self.max_query_variants = max(1, max_query_variants)
        self.owner_user_group = owner_user_group
        self.previous_asset_meta = previous_asset_meta or {}
        self.new_asset_meta: Dict[str, Dict[str, str]] = {}

        self.client = _build_client(site, timeout=self.timeout)
        self.staging_dir = site.target_dir.parent / f".{site.slug}_staging"
        self.raw_html_dir = self.staging_dir / ".raw_html"

        self.visited_urls: Set[str] = set()
        self.failed_urls: Dict[str, str] = {}
        self.keep_missing = False  # the mirror holds pages or files that did not answer this time
        self.url_map: Dict[str, str] = {}
        self.query_variant_counts: Dict[str, int] = {}
        self.total_bytes = 0
        self.total_pages = 0
        self.total_assets = 0
        self.is_lix_theme = False

    def is_internal(self, url: str) -> bool:
        parsed = urllib.parse.urlparse(url)
        if not parsed.netloc:
            return True
        return (parsed.hostname or "").lower() in (self.site.public_host.lower(), self.site.internal_host.lower())

    def is_within_base_path(self, url: str) -> bool:
        path = urllib.parse.unquote(urllib.parse.urlparse(url).path or "/")
        if self.site.base_path == "/":
            return True
        bp = self.site.base_path.rstrip("/")
        return path == bp or path.startswith(bp + "/")

    def is_excluded_path(self, url: str) -> bool:
        path = urllib.parse.unquote(urllib.parse.urlparse(url).path or "/")
        norm = "/" + path.strip("/")
        if norm == "/~" or norm.startswith("/~"):
            return True
        for prefix in self.site.excluded_subpaths:
            np = "/" + prefix.strip("/")
            if norm == np or norm.startswith(np + "/"):
                return True
        return False

    def normalize_url(self, raw_url: str, base_url: str) -> Optional[str]:
        if not raw_url:
            return None
        raw = raw_url.strip()
        if raw.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
            return None
        full = urllib.parse.urljoin(base_url, raw)
        parsed = urllib.parse.urlparse(full)
        if not self.is_internal(full):
            return None
        path = parsed.path or "/"
        if self.is_lix_theme and (path == "/centauri" or path.startswith("/centauri/")):
            path = "/" + path[len("/centauri"):].lstrip("/")
        return urllib.parse.urlunparse((self.site.public_scheme, self.site.public_host, path, parsed.params, parsed.query, ""))

    def should_skip(self, url: str, *, is_asset: bool = False) -> bool:
        if not self.is_within_base_path(url) or self.is_excluded_path(url):
            return True
        parsed = urllib.parse.urlparse(url)
        path_l = parsed.path.lower()
        query_l = parsed.query.lower()

        if any(p in path_l for p in ("/wp-admin", "wp-login.php", "wp-cron.php", "xmlrpc.php", "/preview/")):
            return True
        if not is_asset and "/wp-json/" in path_l:
            return True
        if any(q in query_l for q in ("action=logout", "replytocom=", "preview=true")):
            return True
        if not is_asset and parsed.query:
            qs = urllib.parse.parse_qs(parsed.query)
            if "s" in qs:
                return True
            cnt = self.query_variant_counts.get(path_l, 0)
            if cnt >= self.max_query_variants and url not in self.visited_urls:
                return True
        return False

    def map_url_to_storage(self, url: str, content_type: str = "") -> Tuple[str, str, Optional[str]]:
        parsed = urllib.parse.urlparse(url)
        path = urllib.parse.unquote(parsed.path or "/")
        if self.is_lix_theme and (path == "/centauri" or path.startswith("/centauri/")):
            path = "/" + path[len("/centauri"):].lstrip("/")

        bp = "" if self.site.base_path == "/" else self.site.base_path.rstrip("/")
        if bp and (path == bp or path.startswith(bp + "/")):
            rel_site_path = path[len(bp):].lstrip("/")
        else:
            rel_site_path = path.lstrip("/")

        if not rel_site_path and not parsed.query:
            return "index.html", f"{bp}/", None

        _, ext = os.path.splitext(rel_site_path)
        ext = ext.lower()

        if self.is_lix_theme and rel_site_path.endswith("style.php"):
            return "wp-content/themes/lix/style.css", f"{bp}/wp-content/themes/lix/style.css", "wp-content/themes/lix/style.php"
        if self.is_lix_theme and rel_site_path.endswith("script.php"):
            return "wp-content/themes/lix/script.js", f"{bp}/wp-content/themes/lix/script.js", "wp-content/themes/lix/script.php"
        if "compress-image.php" in rel_site_path:
            qs = urllib.parse.parse_qs(parsed.query)
            img_param = qs.get("imagePath", [""])[0]
            base_stem = os.path.splitext(os.path.basename(img_param) if img_param else "img")[0]
            if not base_stem:
                base_stem = f"image_{hashlib.md5(parsed.query.encode('utf-8')).hexdigest()[:8]}"
            target_ext = ".webp" if "webp" in content_type.lower() else (".png" if "png" in content_type.lower() else ".jpg")
            rel_p = f"api/compressed/{base_stem}{target_ext}"
            return rel_p, f"{bp}/{rel_p}", None

        if ext in STATIC_EXTENSIONS:
            return rel_site_path, f"{bp}/{rel_site_path}", None

        if parsed.query:
            qs = urllib.parse.parse_qs(parsed.query)
            if "lang" in qs:
                lang_val = re.sub(r"[^a-zA-Z0-9_-]", "", qs["lang"][0]) or "alt"
                base = rel_site_path.rstrip("/")
                rel = f"{base}/lang-{lang_val}/index.html" if base else f"lang-{lang_val}/index.html"
                web = f"{bp}/{base}/lang-{lang_val}/" if base else f"{bp}/lang-{lang_val}/"
                return rel, web, None
            h = hashlib.md5(parsed.query.encode("utf-8")).hexdigest()[:8]
            base = rel_site_path.rstrip("/")
            safe_q = re.sub(r"[^a-zA-Z0-9_-]", "_", parsed.query)[:20]
            rel = f"{base}/q_{safe_q}_{h}/index.html" if base else f"q_{safe_q}_{h}/index.html"
            web = f"{bp}/{base}/q_{safe_q}_{h}/" if base else f"{bp}/q_{safe_q}_{h}/"
            return rel, web, None

        base = rel_site_path.rstrip("/")
        return f"{base}/index.html", f"{bp}/{base}/", None

    def _save_bytes(self, rel_path: str, content: bytes) -> None:
        if self.total_bytes + len(content) > self.max_bytes:
            raise RuntimeError(f"Quota disque depasse ({self.max_bytes // (1024 * 1024)} Mo) pour {self.site.slug}")
        dest = self.staging_dir / rel_path
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
        except (FileExistsError, IsADirectoryError, NotADirectoryError):
            logger.warning("[wp_static] %s : %s est a la fois un fichier et un dossier, une version ignoree.", self.site.slug, rel_path)
            return
        self.total_bytes += len(content)

    def _record_failure(self, url: str, resp: Optional[HttpResponseData]) -> None:
        """Unless the page or file is gone or moved, the version already in the mirror stays in use."""
        self.failed_urls[url] = f"HTTP {resp.status}" if resp else "unreachable"
        if resp and 300 <= resp.status < 500 and resp.status != 429:
            return
        meta = self.previous_asset_meta.get(url, {})
        rel_path, web_path, _ = self.map_url_to_storage(url, meta.get("content_type", ""))
        if (self.site.target_dir / rel_path).exists():
            self.keep_missing = True
            self.url_map[url] = web_path
            if meta:
                self.new_asset_meta[url] = meta

    def _discover_seeds(self) -> Set[str]:
        seeds: Set[str] = {_prefix_url(self.site, "/"), _prefix_url(self.site, "/robots.txt")}

        # Check LIX custom theme & optional export-static-info.php manifest.
        home = self.client.get(_prefix_url(self.site, "/"))
        if home and home.status == 200 and "/wp-content/themes/lix/" in home.text:
            self.is_lix_theme = True

        manifest_resp = self.client.get(_prefix_url(self.site, "/api/export-static-info.php"))
        if manifest_resp and manifest_resp.status == 200:
            try:
                manifest = json.loads(manifest_resp.text)
                for rel_u in manifest.get("urls", []):
                    if rel_u == "/centauri" or rel_u.startswith("/centauri/"):
                        rel_u = "/" + rel_u[len("/centauri"):].lstrip("/")
                    full_u = self.normalize_url(rel_u, _prefix_url(self.site, "/"))
                    if full_u and not self.should_skip(full_u):
                        seeds.add(full_u)
            except Exception:
                pass

        # Recursive XML sitemaps (WP core wp-sitemap.xml, Yoast sitemap_index.xml, sitemap.xml).
        to_parse = [
            _prefix_url(self.site, "/wp-sitemap.xml"),
            _prefix_url(self.site, "/sitemap_index.xml"),
            _prefix_url(self.site, "/sitemap.xml"),
        ]
        seen_sitemaps: Set[str] = set()
        while to_parse:
            sm_url = to_parse.pop(0)
            if sm_url in seen_sitemaps or self.is_excluded_path(sm_url):
                continue
            seen_sitemaps.add(sm_url)
            resp = self.client.get(sm_url)
            if resp is None or resp.status != 200:
                self._record_failure(sm_url, resp)
                continue
            try:
                root = ET.fromstring(resp.body)
                tag = root.tag.split("}")[-1] if "}" in root.tag else root.tag
                locs = [el.text.strip() for el in root.iter() if el.tag.endswith("loc") and el.text]
                if tag == "sitemapindex":
                    for loc in locs:
                        norm = self.normalize_url(loc, sm_url)
                        if norm and norm not in seen_sitemaps:
                            to_parse.append(norm)
                elif tag == "urlset":
                    for loc in locs:
                        norm = self.normalize_url(loc, sm_url)
                        if norm and not self.should_skip(norm):
                            seeds.add(norm)
                local_rel, web_p, sec_rel = self.map_url_to_storage(sm_url, "application/xml")
                self._save_bytes(local_rel, resp.body)
                if sec_rel:
                    self._save_bytes(sec_rel, resp.body)
                self.url_map[sm_url] = web_p
                self.total_assets += 1
            except Exception:
                continue

        # Also query WP REST API pages & posts in case sitemaps are disabled or incomplete.
        for ep in ("pages", "posts"):
            page_num = 1
            while page_num <= 5:
                r = self.client.get(_prefix_url(self.site, f"/wp-json/wp/v2/{ep}?per_page=100&page={page_num}&_fields=link"))
                if not r or r.status != 200:
                    break
                try:
                    items = json.loads(r.text)
                    if not isinstance(items, list) or not items:
                        break
                    for item in items:
                        link = item.get("link") if isinstance(item, dict) else None
                        norm = self.normalize_url(link, _prefix_url(self.site, "/")) if link else None
                        if norm and not self.should_skip(norm):
                            seeds.add(norm)
                    if len(items) < 100:
                        break
                    page_num += 1
                except Exception:
                    break

        return seeds

    def _extract_from_html(self, html_text: str, base_url: str) -> Tuple[Set[str], Set[str]]:
        parser = _LinkExtractor()
        try:
            parser.feed(html_text)
        except Exception:
            pass

        assets: Set[str] = set()
        pages: Set[str] = set()

        for raw in parser.asset_urls:
            u = self.normalize_url(raw, base_url)
            if u and not self.should_skip(u, is_asset=True):
                assets.add(u)

        for css_chunk in parser.inline_style_chunks:
            for m in re.findall(r"url\s*\(\s*['\"]?([^'\"\)\s]+)['\"]?\s*\)", css_chunk):
                u = self.normalize_url(m, base_url)
                if u and not self.should_skip(u, is_asset=True):
                    assets.add(u)

        for raw in parser.link_urls:
            u = self.normalize_url(raw, base_url)
            if not u:
                continue
            ext = os.path.splitext(urllib.parse.urlparse(u).path.lower())[1]
            if ext in STATIC_EXTENSIONS and ext not in (".html", ".htm", ".php", ""):
                if not self.should_skip(u, is_asset=True):
                    assets.add(u)
            else:
                if not self.should_skip(u, is_asset=False):
                    pages.add(u)

        return assets, pages

    def _extract_from_css(self, css_text: str, base_url: str) -> Set[str]:
        found: Set[str] = set()
        for m in re.findall(r"url\s*\(\s*['\"]?([^'\"\)\s]+)['\"]?\s*\)", css_text):
            u = self.normalize_url(m, base_url)
            if u and not self.should_skip(u, is_asset=True):
                found.add(u)
        for imp in re.findall(r"@import\s+['\"]([^'\"]+)['\"]", css_text):
            u = self.normalize_url(imp, base_url)
            if u and not self.should_skip(u, is_asset=True):
                found.add(u)
        return found

    def _fetch_and_save_asset(self, url: str) -> None:
        if url in self.visited_urls or self.should_skip(url, is_asset=True):
            return
        self.visited_urls.add(url)

        prev = self.previous_asset_meta.get(url, {})
        cond_headers: Dict[str, str] = {}
        local_existing = self.site.target_dir / prev["rel_path"] if prev.get("rel_path") else None
        if local_existing and local_existing.exists():
            if prev.get("etag"):
                cond_headers["If-None-Match"] = prev["etag"]
            if prev.get("last_modified"):
                cond_headers["If-Modified-Since"] = prev["last_modified"]

        resp = self.client.get(url, extra_headers=cond_headers or None)
        if resp and resp.status == 304 and local_existing and local_existing.exists():
            content = local_existing.read_bytes()
            content_type = prev.get("content_type", "")
            etag = prev.get("etag", "")
            last_mod = prev.get("last_modified", "")
        elif resp and resp.status == 200:
            content = resp.body
            content_type = resp.content_type
            etag = resp.header("etag")
            last_mod = resp.header("last-modified")
        else:
            self._record_failure(url, resp)
            return

        local_rel, web_path, sec_rel = self.map_url_to_storage(url, content_type)
        if "text/css" in content_type or local_rel.endswith(".css"):
            css_text = content.decode("utf-8", errors="ignore")
            for sub in self._extract_from_css(css_text, url):
                if sub not in self.visited_urls:
                    self._fetch_and_save_asset(sub)

        self._save_bytes(local_rel, content)
        if sec_rel:
            self._save_bytes(sec_rel, content)
        self.url_map[url] = web_path
        self.total_assets += 1
        self.new_asset_meta[url] = {
            "rel_path": local_rel,
            "etag": etag,
            "last_modified": last_mod,
            "content_type": content_type,
        }

    def _rewrite_html(self, html_text: str, page_url: str) -> str:
        # Links relative to the page first become absolute: the mirror may store the page at another depth.
        html_text = re.sub(
            r"""(?<=[\s"'])((?:href|src|action)=)(["'])(?![a-z][a-z0-9+.-]*:|[/#{$<])([^"']+)\2""",
            lambda m: f"{m[1]}{m[2]}{self.normalize_url(html.unescape(m[3]), page_url) or m[3]}{m[2]}",
            html_text,
            flags=re.I,
        )
        for orig_url, static_path in self.url_map.items():
            parsed = urllib.parse.urlparse(orig_url)
            html_text = html_text.replace(f'"{orig_url}"', f'"{static_path}"')
            html_text = html_text.replace(f"'{orig_url}'", f"'{static_path}'")
            if parsed.path:
                rel_ver = parsed.path + (f"?{parsed.query}" if parsed.query else "")
                html_text = html_text.replace(f'"{rel_ver}"', f'"{static_path}"')
                html_text = html_text.replace(f"'{rel_ver}'", f"'{static_path}'")

        for host in (
            f"https://{self.site.internal_host}",
            f"http://{self.site.internal_host}",
            f"https://{self.site.public_host}",
            f"http://{self.site.public_host}",
        ):
            html_text = html_text.replace(f'"{host}/', '"/')
            html_text = html_text.replace(f"'{host}/", "'/")
            html_text = html_text.replace(f'"{host}"', '"/"')
            html_text = html_text.replace(f"'{host}'", "'/'")

        if self.is_lix_theme:
            html_text = re.sub(r"/(?:centauri/)+(wp-content/)", r"/\1", html_text)
            html_text = re.sub(r'href=[\'"]/centauri/', 'href="/', html_text)
            html_text = re.sub(r'src=[\'"]/centauri/', 'src="/', html_text)
            html_text = re.sub(
                r'href=[\'"][^\'"]*style\.php(\?[^\'"]*)?[\'"]',
                'href="/wp-content/themes/lix/dist/bundle.css"',
                html_text,
            )
            html_text = re.sub(
                r'src=[\'"][^\'"]*script\.php(\?[^\'"]*)?[\'"]',
                'src="/wp-content/themes/lix/dist/bundle.js"',
                html_text,
            )
            html_text = re.sub(r'<script id="internal-version-badge-script">.*?</script>', "", html_text, flags=re.S)

        return html_text

    def _deploy_staging_to_target(self) -> None:
        self.site.target_dir.mkdir(parents=True, exist_ok=True)
        if self.keep_missing:
            logger.warning("[wp_static] %s : copie partielle, les pages sans reponse gardent leur version precedente.", self.site.slug)
        rsync_bin = shutil.which("rsync")
        if rsync_bin and os.name == "posix":
            cmd = [rsync_bin, "-a", "--exclude", "/.php_maintenance"]
            if not self.keep_missing:
                cmd.append("--delete")
            for p in self.site.excluded_subpaths:
                clean = p.strip("/")
                if clean:
                    cmd.extend(["--exclude", f"/{clean}", "--exclude", f"/{clean}/**"])
            cmd.extend([f"{self.staging_dir}/", f"{self.site.target_dir}/"])
            subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
        else:
            protected = {p.strip("/").split("/")[0] for p in self.site.excluded_subpaths if p.strip("/")} | {".php_maintenance"}
            for existing in [] if self.keep_missing else list(self.site.target_dir.iterdir()):
                if existing.name in protected:
                    continue
                if existing.is_dir():
                    shutil.rmtree(str(existing), ignore_errors=True)
                else:
                    existing.unlink()
            for item in self.staging_dir.iterdir():
                dest = self.site.target_dir / item.name
                if item.is_dir():
                    shutil.copytree(str(item), str(dest), dirs_exist_ok=True)
                else:
                    shutil.copy2(str(item), str(dest))

        if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0:
            user, group = self.owner_user_group
            subprocess.run(["chown", "-R", f"{user}:{group}", str(self.site.target_dir)], check=False, timeout=60)
            subprocess.run(["find", str(self.site.target_dir), "-type", "d", "-exec", "chmod", "755", "{}", "+"], check=False, timeout=60)
            subprocess.run(["find", str(self.site.target_dir), "-type", "f", "-exec", "chmod", "644", "{}", "+"], check=False, timeout=60)
            if shutil.which("restorecon"):
                subprocess.run(["restorecon", "-Rv", str(self.site.target_dir)], check=False, timeout=60)

    def run(self) -> Dict[str, Any]:
        start_ts = time.time()
        if self.staging_dir.exists():
            shutil.rmtree(str(self.staging_dir), ignore_errors=True)
        self.raw_html_dir.mkdir(parents=True, exist_ok=True)

        try:
            seeds = self._discover_seeds()
            pending_pages = [u for u in seeds if not self.should_skip(u, is_asset=False)]
            discovered_assets: Set[str] = set()
            if self.is_lix_theme:
                discovered_assets.update(_prefix_url(self.site, a) for a in LIX_THEME_REQUIRED_ASSETS)

            staged_html_records: List[Tuple[str, Path, str]] = []
            page_idx = 0

            while pending_pages and self.total_pages < self.max_pages:
                batch: List[str] = []
                for u in pending_pages:
                    if u in self.visited_urls or self.should_skip(u, is_asset=False):
                        continue
                    parsed = urllib.parse.urlparse(u)
                    if parsed.query:
                        pl = parsed.path.lower()
                        self.query_variant_counts[pl] = self.query_variant_counts.get(pl, 0) + 1
                    self.visited_urls.add(u)
                    batch.append(u)
                    if len(batch) + self.total_pages >= self.max_pages:
                        break
                pending_pages.clear()
                if not batch:
                    break

                with ThreadPoolExecutor(max_workers=self.workers) as executor:
                    futures = {executor.submit(self.client.get, u): u for u in batch}
                    for fut in as_completed(futures):
                        url = futures[fut]
                        resp = fut.result()
                        if _is_broken_wp_response(resp):
                            self._record_failure(url, resp)
                            continue

                        ct = resp.content_type
                        if "text/html" in ct:
                            html_text = resp.text
                            local_rel, web_path, _ = self.map_url_to_storage(url, ct)
                            self.url_map[url] = web_path
                            page_idx += 1
                            raw_file = self.raw_html_dir / f"{page_idx}.html"
                            raw_file.write_text(html_text, encoding="utf-8")
                            staged_html_records.append((resp.final_url, raw_file, local_rel))
                            self.total_pages += 1

                            assets, child_pages = self._extract_from_html(html_text, resp.final_url)
                            discovered_assets.update(assets)
                            for cp in child_pages:
                                if cp not in self.visited_urls:
                                    pending_pages.append(cp)
                        else:
                            local_rel, web_path, sec_rel = self.map_url_to_storage(url, ct)
                            self._save_bytes(local_rel, resp.body)
                            if sec_rel:
                                self._save_bytes(sec_rel, resp.body)
                            self.url_map[url] = web_path
                            self.total_assets += 1

            # Fetch static assets concurrently.
            assets_to_fetch = sorted(a for a in discovered_assets if not self.should_skip(a, is_asset=True))
            if assets_to_fetch:
                with ThreadPoolExecutor(max_workers=self.workers) as executor:
                    futs = [executor.submit(self._fetch_and_save_asset, a) for a in assets_to_fetch]
                    for fut in as_completed(futs):
                        fut.result()

            # Stream-rewrite HTML files from disk and clean temporary raw HTML folder.
            for page_url, raw_file, local_rel in staged_html_records:
                rewritten = self._rewrite_html(raw_file.read_text(encoding="utf-8"), page_url)
                self._save_bytes(local_rel, rewritten.encode("utf-8"))

            shutil.rmtree(str(self.raw_html_dir), ignore_errors=True)

            if self.total_pages < 1 or not (self.staging_dir / "index.html").exists():
                raise RuntimeError(
                    f"Generation statique invalide pour {self.site.slug} (pages={self.total_pages}, index.html absent) "
                    "— miroir precedent conserve."
                )

            self._deploy_staging_to_target()
            return {
                "slug": self.site.slug,
                "pages": self.total_pages,
                "assets": self.total_assets,
                "bytes": self.total_bytes,
                "elapsed_sec": round(time.time() - start_ts, 2),
                "failed_count": len(self.failed_urls),
            }
        finally:
            if self.staging_dir.exists():
                shutil.rmtree(str(self.staging_dir), ignore_errors=True)


def _apache_internal_ip_expr(internal_allowed_ips: str) -> str:
    conds = ["%{REMOTE_ADDR} == '127.0.0.1'", "%{REMOTE_ADDR} == '::1'"]
    for token in (internal_allowed_ips or "").split():
        if "/" in token:
            conds.append(f"-R '{token}'")
        else:
            octets = token.strip(".").split(".")
            if len(octets) == 4:
                conds.append(f"-R '{token}/32'")
            elif len(octets) == 3:
                conds.append(f"-R '{token}.0/24'")
            elif len(octets) == 2:
                conds.append(f"-R '{token}.0.0/16'")
    return " || ".join(conds)


def build_apache_wp_static_conf(
    sites: List[WordPressSiteTarget],
    *,
    storage_root: Path,
    internal_allowed_ips: str,
    bypass_maintenance_for_internal_ips: bool,
) -> str:
    """Build central Apache 2.4 drop-in enforcing shield/fallback static routing across WordPress sites."""
    active_sites = [s for s in sites if (s.target_dir / "index.html").exists()]
    if not active_sites:
        return ""

    internal_expr = _apache_internal_ip_expr(internal_allowed_ips)
    lines: List[str] = [
        "# Fichier genere automatiquement par LIX Guardian - NE PAS MODIFIER MANUELLEMENT",
        "# Miroirs statiques multi-WordPress (modes shield et fallback)",
        "",
        "<IfModule mod_mime.c>",
        "  AddType image/webp .webp",
        "  AddType font/ttf .ttf",
        "  AddType font/woff .woff",
        "  AddType font/woff2 .woff2",
        "  AddType application/json .json",
        "  AddType text/calendar .ics",
        "  AddType application/manifest+json .webmanifest",
        "</IfModule>",
        "",
        f'<Directory "{storage_root}">',
        "  Options -Indexes +FollowSymLinks",
        "  AllowOverride None",
        "  Require all granted",
        r'  <FilesMatch "\.(php|phtml|phar)$">',
        "    SetHandler None",
        "  </FilesMatch>",
        "</Directory>",
        "",
        "<IfModule mod_rewrite.c>",
        "  RewriteEngine On",
        "  RewriteOptions InheritDownBefore",
        "</IfModule>",
        "",
    ]

    for idx, site in enumerate(active_sites):
        env_var = f"guardian_wp_{idx}"
        host_re = re.escape(site.public_host)
        base_path = site.base_path.rstrip("/") or "/"
        maint_flag = site.target_dir / ".php_maintenance"

        # Build host + path + sibling exclusions condition (SERVER_NAME: Host header without its port or final dot).
        scope_parts = [f"%{{SERVER_NAME}} =~ m#^{host_re}$#i"]
        if base_path != "/":
            scope_parts.append(f"%{{REQUEST_URI}} =~ m#^{re.escape(base_path)}(/|$)#")

        # Exclude /~* and the apps living below the site.
        siblings = "|".join(["~", *(f"{re.escape(p.strip('/'))}(/|$)" for p in sorted(site.excluded_subpaths))])
        scope_parts.append(f"!(%{{REQUEST_URI}} =~ m#^/(?:{siblings})#)")

        scope_expr = " && ".join(scope_parts)

        if site.mode == "shield":
            if bypass_maintenance_for_internal_ips:
                cond_expr = (
                    f"( {scope_expr} ) && ( !({internal_expr}) || %{{QUERY_STRING}} =~ /(^|&)static=1(&|$)/ )"
                )
            else:
                cond_expr = (
                    f"( {scope_expr} ) && ( !({internal_expr}) || %{{QUERY_STRING}} =~ /(^|&)static=1(&|$)/ || -f '{maint_flag}' )"
                )
        else:  # fallback
            if bypass_maintenance_for_internal_ips:
                cond_expr = (
                    f"( {scope_expr} ) && ( %{{QUERY_STRING}} =~ /(^|&)static=1(&|$)/ || ( -f '{maint_flag}' && !({internal_expr}) ) )"
                )
            else:
                cond_expr = (
                    f"( {scope_expr} ) && ( %{{QUERY_STRING}} =~ /(^|&)static=1(&|$)/ || -f '{maint_flag}' )"
                )

        # Escape embedded double quotes if any (none expected, keep safe).
        safe_expr = cond_expr.replace('"', '\\"')
        prefix = "" if base_path == "/" else re.escape(base_path)
        public_url = f"{site.public_scheme}://{site.public_host}%{{REQUEST_URI}}"
        tdir = site.target_dir
        when_static = f"  RewriteCond %{{ENV:{env_var}}} =1"

        # Decided by mod_rewrite, on the decoded path: SetEnvIfExpr only sees the raw one and would miss "/%62log/".
        lines.extend(
            [
                f"# --- Site WordPress : {site.public_host}{base_path} (mode={site.mode}, backend={site.internal_host}) ---",
                "<IfModule mod_rewrite.c>",
                f'  RewriteCond expr "{safe_expr}"',
                f"  RewriteRule ^ - [E=no-proxy:1,E={env_var}:1]",
                "",
            ]
        )
        if site.public_scheme == "https":
            # These rules run before those of the virtual host, its own redirection to HTTPS included.
            lines.extend(
                [
                    when_static,
                    "  RewriteCond %{HTTPS} !=on",
                    "  RewriteCond %{HTTP:X-Forwarded-Proto} !=https",
                    rf"  RewriteRule ^/(?!\.well-known/) {public_url} [R=301,L]",
                    "",
                ]
            )
        lines.extend(
            [
                when_static,
                rf"  RewriteRule ^{prefix}/(?:wp-admin|wp-login\.php|xmlrpc\.php)(?:/|$) - [F,L]",
                "",
                when_static,
                f'  RewriteCond "{tdir}$1/index.html" -f',
                f"  RewriteRule ^{prefix}(|/.*[^/])$ {public_url}/ [R=301,L]",
                "",
                when_static,
                f'  RewriteCond "{tdir}$1" -f',
                f'  RewriteRule ^{prefix}(/.*[^/])$ "{tdir}$1" [L]',
                "",
                when_static,
                f'  RewriteCond "{tdir}$1index.html" -f',
                f'  RewriteRule ^{prefix}(/(?:.*/)?)$ "{tdir}$1index.html" [L]',
                "</IfModule>",
                "",
            ]
        )
        if site.is_local:
            # This very Apache runs the site: no proxy to cut, so its PHP is refused to whoever gets the mirror.
            lines.extend(
                [
                    rf"""<If "reqenv('{env_var}') == '1' && %{{REQUEST_FILENAME}} =~ m#\.(php|phtml|phar)$#i">""",
                    "  Require all denied",
                    "</If>",
                    "",
                ]
            )

    return "\n".join(lines)


def _load_wp_state(state_dir: Path) -> Dict[str, Any]:
    p = state_dir / WP_STATIC_STATE_FILE
    try:
        if p.exists():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("sites", {})
                data.setdefault("detection", {})
                return data
    except Exception:
        pass
    return {"sites": {}, "detection": {}}


def _save_wp_state(state_dir: Path, state: Dict[str, Any]) -> None:
    atomic_write_text(state_dir / WP_STATIC_STATE_FILE, json.dumps(state, indent=2, ensure_ascii=False) + "\n", mode=0o644)


def _resolve_site_mode(public_host: str, base_path: str, internal_host: str, wp_cfg) -> Optional[str]:
    bp = "" if base_path == "/" else base_path.rstrip("/")
    keys = {public_host.lower(), f"{public_host.lower()}{bp}", internal_host.lower()}
    if keys & wp_cfg.excluded_sites:
        return None
    if keys & wp_cfg.fallback_sites:
        return "fallback"
    if keys & wp_cfg.shield_sites:
        return "shield"
    default_m = (wp_cfg.default_mode or "shield").strip().lower()
    if default_m == "off":
        return None
    return "fallback" if default_m == "fallback" else "shield"


def discover_wordpress_targets(ctx: "ExecutionContext") -> List[WordPressSiteTarget]:
    """Discover all WordPress sites proxied by Apache (or listed in extra_sites)."""
    wp_cfg = ctx.config.wordpress_static
    adapter = ctx.os_adapter
    if not adapter.is_apache_installed() and not wp_cfg.extra_sites:
        return []

    excluded_map = collect_vhost_excluded_subpaths(ctx) if adapter.is_apache_installed() else {}
    global_excl = excluded_map.get("*", set()) | {"/guardian"}
    local_hosts = get_local_hostnames(ctx)

    raw_routes: List[Dict[str, Any]] = []
    if adapter.is_apache_installed():
        backends = discover_apache_proxies(ctx)
        for _, info in sorted(backends.items()):
            for r in info.get("routes", []):
                raw_routes.append(r)

    for extra in wp_cfg.extra_sites:
        if "=" not in extra:
            continue
        lhs, rhs = extra.split("=", 1)
        lhs_p = urllib.parse.urlparse(lhs if "://" in lhs else f"https://{lhs}")
        pub_h = (lhs_p.hostname or "").lower()
        bp = (lhs_p.path or "/").rstrip("/") or "/"
        if pub_h and rhs.strip():
            raw_routes.append(
                {
                    "public_host": pub_h,
                    "public_scheme": lhs_p.scheme or "https",
                    "base_path": bp,
                    "backend_url": rhs.strip(),
                    "conf_file": None,
                }
            )
            if bp != "/":
                excluded_map.setdefault(pub_h, set()).add(bp)

    state = _load_wp_state(ctx.state_dir)
    det_cache = state.setdefault("detection", {})
    now = time.time()
    targets_by_slug: Dict[str, WordPressSiteTarget] = {}

    for route in raw_routes:
        pub_host = str(route["public_host"]).lower()
        pub_scheme = str(route.get("public_scheme", "https"))
        base_path = str(route.get("base_path", "/")).rstrip("/") or "/"
        backend_url = str(route["backend_url"])
        parsed_b = urllib.parse.urlparse(backend_url)
        int_host = (parsed_b.hostname or "").lower()
        if not int_host or not pub_host:
            continue

        mode = _resolve_site_mode(pub_host, base_path, int_host, wp_cfg)
        if mode is None:
            continue

        slug = _site_slug(pub_host, base_path)
        if slug in targets_by_slug:
            if route.get("conf_file"):
                targets_by_slug[slug].conf_files.add(route["conf_file"])
            continue

        # Only the apps living below the site are siblings: its own path in the list would exclude its every page.
        site_root = "" if base_path == "/" else base_path
        siblings = global_excl | excluded_map.get(pub_host, set())
        site = WordPressSiteTarget(
            slug=slug,
            public_host=pub_host,
            public_scheme=pub_scheme,
            base_path=base_path,
            backend_url=backend_url,
            internal_host=int_host,
            internal_port=parsed_b.port,
            internal_scheme=parsed_b.scheme or "http",
            mode=mode,
            target_dir=wp_cfg.storage_root / slug,
            excluded_subpaths={p for p in siblings if p.startswith(f"{site_root}/")},
            conf_files={route["conf_file"]} if route.get("conf_file") else set(),
            is_local=int_host in local_hosts,
        )

        # A mirror on disk settles it: a blocked or unreachable backend must never take its site out of the shield.
        if (site.target_dir / "index.html").exists():
            targets_by_slug[slug] = site
            continue

        cached_det = det_cache.get(slug, {})
        is_wp: Optional[bool] = None
        if cached_det:
            age = now - float(cached_det.get("checked_at", 0))
            if cached_det.get("is_wp") is True and age < 86400:
                is_wp = True
            elif cached_det.get("is_wp") is False and age < 21600:
                is_wp = False

        if is_wp is None:
            client = _build_client(site, timeout=min(6, wp_cfg.request_timeout))
            is_wp = probe_is_wordpress(client, site)
            det_cache[slug] = {"is_wp": is_wp, "checked_at": now}

        if is_wp:
            targets_by_slug[slug] = site

    if not (ctx.dry_run or ctx.check_only):
        _save_wp_state(ctx.state_dir, state)

    return [targets_by_slug[k] for k in sorted(targets_by_slug.keys())]


def _ensure_vhosts_rewrite_engine(tx, sites: List[WordPressSiteTarget]) -> None:
    """Ensure every VirtualHost hosting a static WordPress site has `RewriteEngine On`."""
    conf_files = {cf for s in sites for cf in s.conf_files if cf and cf.exists()}
    for cf in sorted(conf_files):
        try:
            text = cf.read_text(encoding="utf-8")
        except OSError:
            continue
        if re.search(r"^\s*RewriteEngine\s+On\b", text, re.I | re.M):
            continue
        new_text = re.sub(
            r"(^\s*<VirtualHost\b[^>]*>\s*$)",
            r"\1\n  RewriteEngine On",
            text,
            flags=re.I | re.M,
        )
        if new_text != text:
            tx.stage_write(cf, new_text, mode=0o644)


def collect_static_status(ctx: "ExecutionContext") -> Dict[str, Any]:
    state = _load_wp_state(ctx.state_dir)
    sites_meta = state.get("sites", {})
    out: List[Dict[str, Any]] = []
    for slug, info in sorted(sites_meta.items()):
        tdir = Path(str(info.get("target_dir", "")))
        out.append(
            {
                "slug": slug,
                "public_host": info.get("public_host", ""),
                "base_path": info.get("base_path", "/"),
                "internal_host": info.get("internal_host", ""),
                "mode": info.get("mode", "shield"),
                "pages": info.get("pages", 0),
                "assets": info.get("assets", 0),
                "last_generated_at": info.get("last_generated_at", 0),
                "ready": (tdir / "index.html").exists(),
                "maintenance_active": (tdir / ".php_maintenance").exists(),
            }
        )
    return {
        "enabled": ctx.config.wordpress_static.enabled,
        "default_mode": ctx.config.wordpress_static.default_mode,
        "storage_root": str(ctx.config.wordpress_static.storage_root),
        "sites": out,
    }


class WordPressStaticModule(GuardianModule):
    """Generates and serves static mirrors (shield or fallback) for all proxied WordPress sites."""

    name = "wp_static"

    def is_enabled(self, ctx: "ExecutionContext") -> bool:
        return ctx.config.wordpress_static.enabled and ("apache" in ctx.config.host.roles)

    def run(self, ctx: "ExecutionContext") -> ModuleResult:
        cfg = ctx.config
        wp_cfg = cfg.wordpress_static
        adapter = ctx.os_adapter

        if not adapter.is_apache_installed():
            return ModuleResult(name=self.name, status="skipped", summary="Apache non installe")

        sites = discover_wordpress_targets(ctx)
        if not sites:
            return ModuleResult(name=self.name, status="ok", summary="Aucun site WordPress proxifie detecte")

        state = _load_wp_state(ctx.state_dir)
        sites_state = state.setdefault("sites", {})
        now = time.time()
        refresh_sec = max(60, wp_cfg.full_refresh_minutes * 60)

        regenerated: List[str] = []
        skipped_unchanged: List[str] = []
        skipped_unhealthy: List[str] = []
        errors: List[str] = []

        for site in sites:
            s_entry = sites_state.setdefault(site.slug, {})
            s_entry.update(
                {
                    "public_host": site.public_host,
                    "base_path": site.base_path,
                    "internal_host": site.internal_host,
                    "mode": site.mode,
                    "target_dir": str(site.target_dir),
                }
            )

            mirror_exists = (site.target_dir / "index.html").exists()
            if site.internal_host in ctx.blocked_proxy_hosts or (site.target_dir / ".php_maintenance").exists():
                logger.warning(
                    "[wp_static] Backend %s bloque/en maintenance : miroir statique %s conserve sans ecrasement.",
                    site.internal_host,
                    site.slug,
                )
                skipped_unhealthy.append(site.slug)
                continue

            last_gen = float(s_entry.get("last_generated_at", 0.0))
            age_sec = now - last_gen
            need_crawl = ctx.force_refresh_static or (not mirror_exists) or (age_sec >= refresh_sec)

            new_fp: Optional[str] = None
            if not need_crawl and wp_cfg.fast_change_detection:
                client = _build_client(site, timeout=min(6, wp_cfg.request_timeout))
                new_fp = compute_wp_change_fingerprint(client, site)
                if new_fp is None:
                    logger.warning("[wp_static] Sonde de sante echouee pour %s — miroir precedent conserve.", site.slug)
                    skipped_unhealthy.append(site.slug)
                    continue
                if new_fp != s_entry.get("fingerprint"):
                    logger.info("[wp_static] Modification detectee sur %s — regeneration immediate.", site.slug)
                    need_crawl = True

            if not need_crawl:
                skipped_unchanged.append(site.slug)
                continue

            if ctx.dry_run or ctx.check_only:
                logger.info("[DRY-RUN] [wp_static] Regeneration prevue pour %s (%s -> %s)", site.slug, site.backend_url, site.target_dir)
                regenerated.append(site.slug)
                continue

            try:
                if new_fp is None:
                    probe_client = _build_client(site, timeout=min(6, wp_cfg.request_timeout))
                    new_fp = compute_wp_change_fingerprint(probe_client, site)
                    if new_fp is None:
                        logger.warning("[wp_static] Backend %s non sain au demarrage du crawl — abandon sans ecrasement.", site.slug)
                        skipped_unhealthy.append(site.slug)
                        continue

                crawler = WordPressStaticCrawler(
                    site,
                    workers=wp_cfg.workers,
                    timeout=wp_cfg.request_timeout,
                    max_pages=wp_cfg.max_pages_per_site,
                    max_size_mb=wp_cfg.max_size_mb_per_site,
                    max_query_variants=wp_cfg.max_query_variants_per_path,
                    owner_user_group=adapter.apache_user_group,
                    previous_asset_meta=s_entry.get("asset_meta", {}),
                )
                stats = crawler.run()
                s_entry["fingerprint"] = new_fp
                s_entry["last_generated_at"] = time.time()
                s_entry["pages"] = stats["pages"]
                s_entry["assets"] = stats["assets"]
                s_entry["bytes"] = stats["bytes"]
                s_entry["asset_meta"] = crawler.new_asset_meta
                regenerated.append(site.slug)
                logger.info(
                    "[wp_static] Miroir %s regenere (%d pages, %d assets, %.2f Mo en %.2fs).",
                    site.slug,
                    stats["pages"],
                    stats["assets"],
                    stats["bytes"] / (1024 * 1024),
                    stats["elapsed_sec"],
                )
            except Exception as exc:
                logger.error("[wp_static] Echec generation pour %s : %s", site.slug, exc)
                errors.append(f"{site.slug}: {exc}")

        if not (ctx.dry_run or ctx.check_only):
            _save_wp_state(ctx.state_dir, state)

        # Configure central Apache drop-in for all sites having a valid mirror on disk.
        conf_path = adapter.apache_conf_dropin_dir / WP_STATIC_CONF_NAME
        conf_content = build_apache_wp_static_conf(
            sites,
            storage_root=wp_cfg.storage_root,
            internal_allowed_ips=cfg.php.internal_allowed_ips,
            bypass_maintenance_for_internal_ips=cfg.php.bypass_maintenance_for_internal_ips,
        )

        tx = ctx.new_transaction(
            service_name="apache-wp-static",
            validate_fn=adapter.validate_apache_config,
            reload_fn=lambda: adapter.reload_service(adapter.apache_service_name),
        )
        if conf_content:
            adapter.enable_apache_modules(["rewrite", "headers", "mime", "substitute", "filter"])
            _ensure_vhosts_rewrite_engine(tx, [s for s in sites if (s.target_dir / "index.html").exists()])
            if tx.stage_write(conf_path, conf_content, mode=0o644):
                tx.stage_hook(
                    lambda p=conf_path: adapter.enable_apache_conf(p),
                    lambda p=conf_path: adapter.disable_apache_conf(p),
                    f"enable {conf_path.name}",
                )
        elif conf_path.exists():
            tx.stage_hook(
                lambda p=conf_path: adapter.disable_apache_conf(p),
                lambda p=conf_path: adapter.enable_apache_conf(p),
                f"disable {conf_path.name}",
            )
            tx.stage_delete(conf_path)

        outcome = tx.commit()
        ctx.record_transaction(outcome)

        status = "error" if (errors or outcome.rolled_back) else ("updated" if (regenerated or outcome.changed) else "ok")
        summary = (
            f"{len(sites)} WP detecte(s): {len(regenerated)} regenere(s), "
            f"{len(skipped_unchanged)} inchanges, {len(skipped_unhealthy)} ignores/sante"
        )
        ctx.add_finding(
            self.name,
            "error" if status == "error" else "ok",
            summary,
            {"regenerated": regenerated, "unchanged": skipped_unchanged, "unhealthy": skipped_unhealthy, "errors": errors},
        )
        return ModuleResult(
            name=self.name,
            status=status,
            summary=summary,
            details={"regenerated": regenerated, "unchanged": skipped_unchanged, "errors": errors},
        )
