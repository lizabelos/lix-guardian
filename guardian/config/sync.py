# -*- coding: utf-8 -*-
"""Fault-tolerant synchronization of the central global configuration policy."""

from __future__ import annotations

import configparser
import hashlib
import hmac
import json
import logging
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional

from guardian import __version__
from guardian.config.schema import KNOWN_POLICY_SECTIONS, SyncConfig
from guardian.transaction import atomic_write_text

logger = logging.getLogger("guardian.config.sync")


@dataclass
class SyncOutcome:
    """Result of syncing global policy from the central source."""

    attempted: bool = False
    updated: bool = False
    used_cache: bool = False
    error: str = ""
    consecutive_failures: int = 0
    alert_needed: bool = False


def validate_policy_ini(raw_text: str) -> configparser.ConfigParser:
    """Validate that downloaded policy is syntactically valid INI with recognized sections."""
    if not raw_text or not raw_text.strip():
        raise ValueError("Politique globale vide.")
    lower_head = raw_text.lstrip()[:200].lower()
    if lower_head.startswith("<!doctype") or lower_head.startswith("<html"):
        raise ValueError("Reponse HTML recue au lieu d'un fichier de configuration INI.")

    parser = configparser.ConfigParser()
    parser.read_string(raw_text)
    sections = {s.lower() for s in parser.sections()}
    if not (sections & KNOWN_POLICY_SECTIONS):
        raise ValueError(
            f"Aucune section Guardian reconnue dans la politique synchronisee (trouve : {sorted(sections)})."
        )
    return parser


def _build_ssl_context(ca_bundle: str) -> ssl.SSLContext:
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


def _load_meta(meta_path: Path) -> Dict[str, object]:
    try:
        if meta_path.exists():
            return json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {"etag": "", "last_modified": "", "sha256": "", "synced_at": 0, "consecutive_failures": 0}


def _save_meta(meta_path: Path, meta: Dict[str, object]) -> None:
    atomic_write_text(meta_path, json.dumps(meta, indent=2, ensure_ascii=False) + "\n", mode=0o644)


def _fetch_optional_text(url: str, headers: Dict[str, str], ctx: ssl.SSLContext, timeout: int) -> Optional[str]:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.read().decode("utf-8", errors="replace").strip()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def sync_global_policy(
    sync_cfg: SyncConfig,
    cache_dir: Path,
    *,
    dry_run: bool = False,
) -> SyncOutcome:
    """
    Synchronize global configuration policy into cache_dir/global_policy.conf.
    Preserves the last valid cached policy on any network or validation error.
    """
    if not sync_cfg.enabled or not sync_cfg.policy_url:
        return SyncOutcome(attempted=False)

    policy_cache = cache_dir / "global_policy.conf"
    meta_path = cache_dir / "global_policy.meta.json"
    meta = _load_meta(meta_path)

    base_headers: Dict[str, str] = {"User-Agent": f"LIX-Guardian/{__version__}"}
    if sync_cfg.auth_token_file:
        token_path = Path(sync_cfg.auth_token_file)
        if token_path.exists():
            token = token_path.read_text(encoding="utf-8").strip()
            if token:
                base_headers["Authorization"] = f"Bearer {token}"

    headers = dict(base_headers)
    if policy_cache.exists():
        if meta.get("etag"):
            headers["If-None-Match"] = str(meta["etag"])
        if meta.get("last_modified"):
            headers["If-Modified-Since"] = str(meta["last_modified"])

    ctx = _build_ssl_context(sync_cfg.ca_bundle)
    url = sync_cfg.policy_url

    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=sync_cfg.timeout_seconds, context=ctx) as resp:
            raw_bytes = resp.read()
            raw_text = raw_bytes.decode("utf-8")
            etag = resp.headers.get("ETag", "") if resp.headers else ""
            last_mod = resp.headers.get("Last-Modified", "") if resp.headers else ""

        # Optional HMAC verification via <policy_url>.hmac (never send policy's ETag/IMS headers).
        if sync_cfg.hmac_secret_file:
            secret_path = Path(sync_cfg.hmac_secret_file)
            if not secret_path.exists():
                raise ValueError(f"Fichier secret HMAC introuvable : {secret_path}")
            secret = secret_path.read_bytes().strip()
            expected_sig = _fetch_optional_text(f"{url}.hmac", base_headers, ctx, sync_cfg.timeout_seconds)
            if not expected_sig:
                raise ValueError(f"Signature HMAC attendue mais absente ({url}.hmac).")
            actual_sig = hmac.new(secret, raw_bytes, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(actual_sig.lower(), expected_sig.split()[0].lower()):
                raise ValueError("Signature HMAC de la politique globale invalide.")

        validate_policy_ini(raw_text)
        sha256 = hashlib.sha256(raw_bytes).hexdigest()

        if not dry_run:
            atomic_write_text(policy_cache, raw_text, mode=0o644)
            meta.update(
                {
                    "etag": etag,
                    "last_modified": last_mod,
                    "sha256": sha256,
                    "synced_at": int(time.time()),
                    "consecutive_failures": 0,
                }
            )
            _save_meta(meta_path, meta)

        logger.info("Politique globale synchronisee avec succes depuis %s (sha256=%.12s).", url, sha256)
        return SyncOutcome(attempted=True, updated=True)

    except urllib.error.HTTPError as exc:
        if exc.code == 304 and policy_cache.exists():
            if not dry_run:
                meta["consecutive_failures"] = 0
                meta["synced_at"] = int(time.time())
                _save_meta(meta_path, meta)
            logger.info("Politique globale deja a jour (HTTP 304).")
            return SyncOutcome(attempted=True, updated=False, used_cache=True)
        err_msg = f"HTTP {exc.code} lors de la synchronisation depuis {url}: {exc.reason}"
    except Exception as exc:
        err_msg = f"Echec de synchronisation depuis {url}: {exc}"

    failures = int(meta.get("consecutive_failures", 0)) + 1
    if not dry_run:
        meta["consecutive_failures"] = failures
        _save_meta(meta_path, meta)

    has_cache = policy_cache.exists()
    logger.warning(
        "%s (echec %d/%d)%s",
        err_msg,
        failures,
        sync_cfg.max_sync_failures,
        " — conservation du cache local." if has_cache else " — aucun cache local disponible.",
    )
    return SyncOutcome(
        attempted=True,
        updated=False,
        used_cache=has_cache,
        error=err_msg,
        consecutive_failures=failures,
        alert_needed=(failures > sync_cfg.max_sync_failures),
    )
