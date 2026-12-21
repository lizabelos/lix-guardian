# -*- coding: utf-8 -*-
"""Unit and live Apache2 WSL integration tests for multi-WordPress static mirrors (shield & fallback)."""

import http.client
import http.server
import json
import os
import shutil
import socketserver
import sys
import threading
from pathlib import Path

import pytest

from guardian.config import load_merged_config
from guardian.context import ExecutionContext
from guardian.modules.php import build_static_fallback_banner_block
from guardian.modules.wp_static import (
    WP_STATIC_CONF_NAME,
    WordPressSiteTarget,
    WordPressStaticModule,
    _build_client,
    compute_wp_change_fingerprint,
    discover_wordpress_targets,
)
from guardian.os_abstraction import detect_os_adapter
from guardian.runner import CommandRunner

IS_LINUX_ROOT = sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def _make_wp_backend_state(base: str = ""):
    return {
        "base": base,
        "version": 1,
        "broken": False,
        "status": {},  # path -> HTTP error of that page alone
        "modified_gmt": "2026-12-17T10:00:00",
        "about_body": "About initial",
        "etag_hits": 0,
        "dynamic_hits": 0,
    }


def _start_mock_wp_server(state: dict):
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"

    class WpHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if state["broken"]:
                self.send_response(500)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Error establishing a database connection")
                return

            base = state["base"]
            path, _, qs = self.path.partition("?")
            if not path.startswith(f"{base}/"):
                self._send(404, "text/plain", b"Not Found")
                return
            path = path[len(base):]
            if path in state["status"]:
                self._send(state["status"][path], "text/plain", b"")
                return

            if path == "/" and qs == "page_id=7":
                self._send(200, "text/html; charset=utf-8", b"<html><body><h1>PAGE 7</h1></body></html>")
            elif path in ("/old/", "/old/index.html"):
                self._send(200, "text/html; charset=utf-8", b'<html><body><h1>OLD</h1><a href="index.html">Top</a></body></html>')
            elif path == "/wp-sitemap.xml":
                body = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    f"<url><loc>http://wp-wsl.test{base}/</loc></url>"
                    f"<url><loc>http://wp-wsl.test{base}/about/</loc></url>"
                    "</urlset>"
                ).encode("utf-8")
                self._send(200, "application/xml", body)
            elif path == "/wp-json/":
                self._send(200, "application/json", b'{"namespaces":["wp/v2"]}')
            elif path.startswith("/wp-json/wp/v2/posts"):
                payload = json.dumps([{"id": 1, "modified_gmt": state["modified_gmt"], "link": f"http://wp-wsl.test{base}/about/"}]).encode("utf-8")
                self._send(200, "application/json", payload, extra={"X-WP-Total": "1"})
            elif path.startswith("/wp-json/wp/v2/pages"):
                payload = json.dumps([{"id": 2, "modified_gmt": state["modified_gmt"], "link": f"http://wp-wsl.test{base}/contact/"}]).encode("utf-8")
                self._send(200, "application/json", payload, extra={"X-WP-Total": "1"})
            elif path == "/feed/":
                body = f"<rss><channel><lastBuildDate>{state['modified_gmt']}</lastBuildDate></channel></rss>".encode("utf-8")
                self._send(200, "application/xml", body)
            elif path == "/":
                state["dynamic_hits"] += 1
                html = (
                    "<html><head>"
                    '<meta name="generator" content="WordPress 6.7"/>'
                    f'<link rel="stylesheet" href="{base}/wp-content/themes/demo/style.css"/>'
                    "</head><body>"
                    f"<h1>DYNAMIC HOME v{state['version']}</h1>"
                    f'<a href="{base}/about/">About</a>'
                    f'<a href="{base}/news/?lang=en">EN</a>'
                    f'<a href="{base}/wiki/doc">Wiki</a>'
                    f'<a href="{base}/wp-login.php">Login</a>'
                    f'<a href="{base}/old/">Old</a>'
                    '<a href="?page_id=7">Seven</a>'
                    '<a href="http://wp-wsl.test">Lab</a>'
                    f'<img src="{base}/wp-content/uploads/logo.png"/>'
                    "</body></html>"
                ).encode("utf-8")
                self._send(200, "text/html; charset=utf-8", html)
            elif path == "/about/":
                state["dynamic_hits"] += 1
                html = f"<html><body><h1>ABOUT</h1><p>{state['about_body']}</p><a href=\"/\">Home</a></body></html>".encode("utf-8")
                self._send(200, "text/html; charset=utf-8", html)
            elif path == "/contact/":
                self._send(200, "text/html; charset=utf-8", b"<html><body><h1>CONTACT</h1></body></html>")
            elif path == "/news/" and "lang=en" in qs:
                self._send(200, "text/html; charset=utf-8", b"<html><body><h1>NEWS EN</h1></body></html>")
            elif path == "/news/":
                self._send(200, "text/html; charset=utf-8", b"<html><body><h1>NEWS FR</h1></body></html>")
            elif path == "/wp-content/themes/demo/style.css":
                self._send(200, "text/css", f"body{{background:url('{base}/wp-content/uploads/bg.png');}}".encode("utf-8"))
            elif path in ("/wp-content/uploads/logo.png", "/wp-content/uploads/bg.png"):
                etag = '"png-v1"'
                if self.headers.get("If-None-Match") == etag:
                    state["etag_hits"] += 1
                    self.send_response(304)
                    self.end_headers()
                    return
                self._send(200, "image/png", png_bytes, extra={"ETag": etag})
            elif path == "/wp-login.php":
                self._send(200, "text/html; charset=utf-8", b"<html><body><form id='wp-submit'>WP LOGIN</form></body></html>")
            elif path == "/robots.txt":
                self._send(200, "text/plain", b"User-agent: *\nAllow: /\n")
            else:
                self._send(404, "text/plain", b"Not Found")

        def _send(self, code, ctype, body, extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

    srv = _ThreadedHTTPServer(("127.0.0.10", 0), WpHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _start_mock_wiki_server():
    class WikiHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            body = b"WIKI_SIBLING_OK"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _ThreadedHTTPServer(("127.0.0.11", 0), WikiHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _offline_context(temp_env, monkeypatch, vhost_body: str) -> ExecutionContext:
    """Context of a Debian server whose only virtual host is wp-wsl.test, with Apache itself mocked."""
    root, cfg_dir, state_dir = temp_env
    for name in ("sites-enabled", "conf-available"):
        (root / "etc" / "apache2" / name).mkdir(parents=True, exist_ok=True)
    (root / "etc" / "os-release").write_text("ID=debian\nVERSION_ID=12\n", encoding="utf-8")
    (root / "etc" / "apache2" / "sites-enabled" / "wp-wsl.conf").write_text(
        f"<VirtualHost *:80>\n  ServerName wp-wsl.test\n{vhost_body}</VirtualHost>\n", encoding="utf-8"
    )

    cfg = load_merged_config(cfg_dir, state_dir)
    cfg.wordpress_static.storage_root = root / "var" / "www" / "guardian-static"
    cfg.wordpress_static.full_refresh_minutes = 60

    runner = CommandRunner()
    adapter = detect_os_adapter(runner, root_prefix=root)
    monkeypatch.setattr(adapter, "is_apache_installed", lambda: True)
    monkeypatch.setattr(adapter, "validate_apache_config", lambda: (True, "Syntax OK"))
    monkeypatch.setattr(adapter, "reload_service", lambda svc: (True, "reloaded"))
    monkeypatch.setattr(adapter, "enable_apache_conf", lambda p: None)
    monkeypatch.setattr(adapter, "enable_apache_modules", lambda mods: None)
    return ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=cfg_dir, state_dir=state_dir)


@pytest.mark.parametrize("has_rsync", [True, False])
def test_wp_crawler_fast_change_detection_304_and_outage_protection(temp_env, monkeypatch, has_rsync):
    if not has_rsync:
        monkeypatch.setattr(shutil, "which", lambda name: None)
    wp_state = _make_wp_backend_state()
    srv = _start_mock_wp_server(wp_state)
    port = srv.server_address[1]

    try:
        ctx = _offline_context(
            temp_env,
            monkeypatch,
            "  ProxyPass /wiki http://127.0.0.11:19998/wiki\n"
            f"  ProxyPass / http://127.0.0.10:{port}/\n",
        )
        cfg = ctx.config
        mod = WordPressStaticModule()
        staging_dir = cfg.wordpress_static.storage_root / ".wp-wsl.test_staging"
        (staging_dir / "interrupted").mkdir(parents=True)

        # 1. Initial crawl generates static mirror, without the leftovers of an interrupted one.
        r1 = mod.run(ctx)
        assert r1.status == "updated"
        assert not staging_dir.exists()
        mirror_dir = cfg.wordpress_static.storage_root / "wp-wsl.test"
        assert (mirror_dir / "index.html").exists()
        assert (mirror_dir / "about" / "index.html").exists()
        assert (mirror_dir / "contact" / "index.html").exists()
        assert (mirror_dir / "news" / "lang-en" / "index.html").exists()
        assert (mirror_dir / "wp-content" / "uploads" / "bg.png").exists()
        assert not (mirror_dir / "wp-login.php").exists()
        assert not (mirror_dir / "wiki").exists()

        # Link rewriting for ?lang=en.
        home_html = (mirror_dir / "index.html").read_text(encoding="utf-8")
        assert "/news/lang-en/" in home_html

        # 2. Second run with no changes -> fast fingerprint matches -> zero crawl.
        r2 = mod.run(ctx)
        assert r2.details["unchanged"] == ["wp-wsl.test"]
        assert r2.details["regenerated"] == []

        # 3. Modify post -> fast change detection triggers immediate re-crawl + 304 asset cache!
        wp_state["version"] = 2
        wp_state["modified_gmt"] = "2026-12-17T10:05:00"
        wp_state["about_body"] = "About updated v2"
        r3 = mod.run(ctx)
        assert r3.details["regenerated"] == ["wp-wsl.test"]
        assert "About updated v2" in (mirror_dir / "about" / "index.html").read_text(encoding="utf-8")
        assert wp_state["etag_hits"] >= 1

        # 4. Backend broken (HTTP 500) -> existing healthy mirror preserved untouched!
        wp_state["broken"] = True
        ctx.force_refresh_static = True
        r4 = mod.run(ctx)
        assert r4.details["regenerated"] == []
        assert "About updated v2" in (mirror_dir / "about" / "index.html").read_text(encoding="utf-8")
        wp_state["broken"] = False

        # 5. Failures in the middle of a crawl: the rest is updated and nothing leaves the mirror.
        wp_state["version"] = 10
        wp_state["status"] = {"/about/": 500, "/news/": 500, "/wp-content/uploads/logo.png": 503, "/contact/": 404}
        assert mod.run(ctx).details["regenerated"] == ["wp-wsl.test"]
        home_html = (mirror_dir / "index.html").read_text(encoding="utf-8")
        assert "DYNAMIC HOME v10" in home_html
        assert "/news/lang-en/" in home_html
        assert "About updated v2" in (mirror_dir / "about" / "index.html").read_text(encoding="utf-8")
        assert (mirror_dir / "wp-content" / "uploads" / "logo.png").is_file()

        # 6. Every other page answers again: the removed one leaves the mirror.
        wp_state["status"] = {"/contact/": 404}
        assert mod.run(ctx).details["regenerated"] == ["wp-wsl.test"]
        assert (mirror_dir / "about" / "index.html").is_file()
        assert not (mirror_dir / "contact").exists()

        # Sanity check on compute_wp_change_fingerprint returning None when broken.
        wp_state["broken"] = True
        site = WordPressSiteTarget(
            slug="wp-wsl.test",
            public_host="wp-wsl.test",
            public_scheme="http",
            base_path="/",
            backend_url=f"http://127.0.0.10:{port}/",
            internal_host="127.0.0.10",
            internal_port=port,
            internal_scheme="http",
            mode="shield",
            target_dir=mirror_dir,
        )
        assert compute_wp_change_fingerprint(_build_client(site), site) is None
    finally:
        srv.shutdown()
        srv.server_close()


def test_sub_path_site_is_mirrored_and_stays_shielded_during_an_outage(temp_env, monkeypatch):
    wp_state = _make_wp_backend_state(base="/team")
    wp_srv = _start_mock_wp_server(wp_state)
    wiki_srv = _start_mock_wiki_server()

    try:
        ctx = _offline_context(
            temp_env,
            monkeypatch,
            f"  ProxyPass /team/wiki http://127.0.0.11:{wiki_srv.server_address[1]}/wiki\n"
            f"  ProxyPass /team http://127.0.0.10:{wp_srv.server_address[1]}/team\n",
        )
        assert WordPressStaticModule().run(ctx).details["regenerated"] == ["wp-wsl.test__team"]
        mirror_dir = ctx.config.wordpress_static.storage_root / "wp-wsl.test__team"
        assert (mirror_dir / "about" / "index.html").is_file()
        assert (mirror_dir / "wp-content" / "uploads" / "bg.png").is_file()
        assert not (mirror_dir / "wiki").exists()

        # "/old/" and "/old/index.html" are one page, "/?page_id=7" is another one than the home page.
        assert (mirror_dir / "old" / "index.html").is_file()
        home_html = (mirror_dir / "index.html").read_text(encoding="utf-8")
        assert "DYNAMIC HOME" in home_html
        assert '<a href="/team/q_page_id_7_' in home_html
        assert '<a href="/">Lab</a>' in home_html

        # Backend down, and the last detection as a WordPress is too old to count: the site keeps its shield.
        wp_state["broken"] = True
        (ctx.state_dir / "wp_static_state.json").unlink()
        sites = discover_wordpress_targets(ctx)
        assert [(s.slug, s.excluded_subpaths) for s in sites] == [("wp-wsl.test__team", {"/team/wiki"})]
        assert WordPressStaticModule().run(ctx).details["regenerated"] == []
        assert "DYNAMIC HOME" in (mirror_dir / "index.html").read_text(encoding="utf-8")
    finally:
        for srv in (wp_srv, wiki_srv):
            srv.shutdown()
            srv.server_close()


def _http_get_from_source(host_header: str, path: str, source_ip: str = "127.0.0.1", **extra_headers: str):
    conn = http.client.HTTPConnection("127.0.0.1", 80, timeout=5, source_address=(source_ip, 0))
    try:
        conn.request("GET", path, headers={"Host": host_header, **{k.replace("_", "-"): v for k, v in extra_headers.items()}})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()


@pytest.fixture
def real_apache(tmp_path: Path):
    """Serve wp-wsl.test with the Apache of this machine, and put everything back afterwards."""
    if not IS_LINUX_ROOT or not shutil.which("apache2ctl"):
        pytest.skip("Requires Linux/WSL root with Apache2")
    runner = CommandRunner()
    adapter = detect_os_adapter(runner)
    if not adapter.is_service_active(adapter.apache_service_name):
        res = runner.run(["systemctl", "start", adapter.apache_service_name], check=False, timeout=20)
        if not res.ok:
            pytest.skip(f"Apache2 could not start in WSL: {res.stderr}")

    vhost = Path("/etc/apache2/sites-available/99-wp-wsl-test.conf")
    storage_root = Path("/var/www/guardian_static_wsl_test")
    dropins = [adapter.apache_conf_dropin_dir / name for name in (WP_STATIC_CONF_NAME, "zzz-php-security-maintenance.conf")]
    originals = {path: path.read_bytes() if path.exists() else None for path in dropins}

    def serve(vhost_body: str) -> ExecutionContext:
        vhost.write_text(
            f"<VirtualHost *:80>\n  ServerName wp-wsl.test\n  RewriteEngine On\n{vhost_body}</VirtualHost>\n", encoding="utf-8"
        )
        runner.run(["a2ensite", vhost.stem], check=True)
        runner.run(["systemctl", "reload", "apache2"], check=True)
        cfg_dir, state_dir = tmp_path / "etc" / "guardian", tmp_path / "var" / "lib" / "guardian"
        cfg = load_merged_config(cfg_dir, state_dir)
        cfg.wordpress_static.storage_root = storage_root
        cfg.wordpress_static.default_mode = "shield"
        return ExecutionContext(config=cfg, os_adapter=adapter, runner=runner, config_dir=cfg_dir, state_dir=state_dir)

    yield serve

    runner.run(["a2dissite", vhost.stem], check=False)
    vhost.unlink(missing_ok=True)
    for path, content in originals.items():
        if content is not None:
            path.write_bytes(content)
            adapter.enable_apache_conf(path)
        elif path.exists():
            adapter.disable_apache_conf(path)
            path.unlink()
    adapter.reload_service(adapter.apache_service_name)
    shutil.rmtree(storage_root, ignore_errors=True)


def test_wsl_real_apache_shield_and_fallback_modes(real_apache):
    wp_srv = _start_mock_wp_server(_make_wp_backend_state())
    wiki_srv = _start_mock_wiki_server()

    try:
        ctx = real_apache(
            f"  ProxyPass /wiki http://127.0.0.11:{wiki_srv.server_address[1]}/wiki\n"
            f"  ProxyPass / http://127.0.0.10:{wp_srv.server_address[1]}/\n"
        )
        cfg, adapter, storage_root = ctx.config, ctx.os_adapter, ctx.config.wordpress_static.storage_root
        maint_conf = adapter.apache_conf_dropin_dir / "zzz-php-security-maintenance.conf"
        res = WordPressStaticModule().run(ctx)
        assert res.status == "updated", res

        # Mark the static mirror slightly differently so we distinguish static vs live dynamic hits!
        mirror_index = storage_root / "wp-wsl.test" / "index.html"
        mirror_index.write_text(mirror_index.read_text(encoding="utf-8").replace("DYNAMIC HOME", "STATIC SHIELD"), encoding="utf-8")

        # 1. SHIELD MODE:
        # External IP (127.0.0.2) -> sees STATIC SHIELD, blocked 403 on /wp-login.php, sibling /wiki works!
        st_ext, body_ext = _http_get_from_source("wp-wsl.test", "/", source_ip="127.0.0.2")
        assert st_ext == 200 and "STATIC SHIELD" in body_ext

        st_ext_login, _ = _http_get_from_source("wp-wsl.test", "/wp-login.php", source_ip="127.0.0.2")
        assert st_ext_login == 403

        st_ext_wiki, body_wiki = _http_get_from_source("wp-wsl.test", "/wiki/", source_ip="127.0.0.2")
        assert st_ext_wiki == 200 and "WIKI_SIBLING_OK" in body_wiki

        # A mirror never runs PHP, not even from a file named like a script.
        (mirror_index.parent / "probe.php").write_text("<?php echo 6 * 7;", encoding="utf-8")
        assert _http_get_from_source("wp-wsl.test", "/probe.php", source_ip="127.0.0.2") == (200, "<?php echo 6 * 7;")

        # Internal IP (127.0.0.1) -> sees DYNAMIC HOME & wp-login.php, and ?static=1 shows STATIC SHIELD!
        st_int, body_int = _http_get_from_source("wp-wsl.test", "/", source_ip="127.0.0.1")
        assert st_int == 200 and "DYNAMIC HOME" in body_int

        st_int_login, _ = _http_get_from_source("wp-wsl.test", "/wp-login.php", source_ip="127.0.0.1")
        assert st_int_login == 200

        st_int_prev, body_prev = _http_get_from_source("wp-wsl.test", "/?static=1", source_ip="127.0.0.1")
        assert st_int_prev == 200 and "STATIC SHIELD" in body_prev

        # 2. FALLBACK MODE:
        cfg.wordpress_static.default_mode = "fallback"
        res_fb = WordPressStaticModule().run(ctx)
        assert res_fb.status in ("ok", "updated")
        mirror_index.write_text(mirror_index.read_text(encoding="utf-8").replace("STATIC SHIELD", "STATIC FALLBACK"), encoding="utf-8")

        # Healthy backend -> external sees DYNAMIC HOME.
        st_fb_ok, body_fb_ok = _http_get_from_source("wp-wsl.test", "/", source_ip="127.0.0.2")
        assert st_fb_ok == 200 and "DYNAMIC HOME" in body_fb_ok

        # Maintenance triggered (.php_maintenance + mod_substitute banner) -> external sees STATIC FALLBACK + warning banner!
        (storage_root / "wp-wsl.test" / ".php_maintenance").write_text("PHP EOL\n", encoding="utf-8")
        maint_conf.write_text(
            build_static_fallback_banner_block(storage_root / "wp-wsl.test", ["PHP EOL"]),
            encoding="utf-8",
        )
        adapter.enable_apache_modules(["substitute", "filter"])
        adapter.enable_apache_conf(maint_conf)
        adapter.reload_service(adapter.apache_service_name)

        st_fb_down, body_fb_down = _http_get_from_source("wp-wsl.test", "/", source_ip="127.0.0.2")
        assert st_fb_down == 200
        assert "STATIC FALLBACK" in body_fb_down
        assert "php-guardian-static-warning" in body_fb_down

        # Internal IP (127.0.0.1) still bypasses maintenance!
        st_fb_int, body_fb_int = _http_get_from_source("wp-wsl.test", "/", source_ip="127.0.0.1")
        assert st_fb_int == 200 and "DYNAMIC HOME" in body_fb_int
    finally:
        for srv in (wp_srv, wiki_srv):
            srv.shutdown()
            srv.server_close()


def test_wsl_real_apache_local_site_refuses_php_and_keeps_https(real_apache):
    """A WordPress run by this very Apache: whatever the spelling of the address, outside visitors only get the mirror."""
    site_root = Path("/var/www/guardian_local_wsl_test")
    (site_root / "team" / "about").mkdir(parents=True, exist_ok=True)
    (site_root / "team" / "index.html").write_text('<a href="/team/about/">LIVE</a><img src="/wp-content/x.png">', encoding="utf-8")
    (site_root / "team" / "about" / "index.html").write_text("LIVE ABOUT", encoding="utf-8")
    (site_root / "team" / "tool.php").write_text("TOOL", encoding="utf-8")

    def outside(path, host="wp-wsl.test", **headers):
        return _http_get_from_source(host, path, source_ip="127.0.0.2", **headers)

    try:
        ctx = real_apache(f"  DocumentRoot {site_root}\n")
        ctx.config.wordpress_static.extra_sites = ["https://wp-wsl.test/team=http://127.0.0.1"]
        assert WordPressStaticModule().run(ctx).status == "updated"
        mirror_dir = ctx.config.wordpress_static.storage_root / "wp-wsl.test__team"
        (mirror_dir / "index.html").write_text("STATIC", encoding="utf-8")

        # Plain HTTP is sent to the HTTPS site, whether or not the virtual host does it.
        status, body = outside("/team/")
        assert status == 301 and "https://wp-wsl.test/team/" in body

        # X-Forwarded-Proto stands for the HTTPS side from here on.
        assert outside("/team/", X_Forwarded_Proto="https") == (200, "STATIC")
        status, body = outside("/team/about", X_Forwarded_Proto="https")
        assert status == 301 and "https://wp-wsl.test/team/about/" in body

        # PHP is refused outside however the request is written.
        for path in ("/team/tool.php", "/%74eam/tool.php", "//team/./tool.php"):
            assert outside(path, X_Forwarded_Proto="https")[0] == 403, path
            assert _http_get_from_source("wp-wsl.test", path) == (200, "TOOL"), path
        assert outside("/team/tool.php", host="wp-wsl.test.", X_Forwarded_Proto="https")[0] == 403
        assert "LIVE" in _http_get_from_source("wp-wsl.test", "/team/")[1]
    finally:
        shutil.rmtree(site_root, ignore_errors=True)
