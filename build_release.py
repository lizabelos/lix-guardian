#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build standalone compressed zipapp executable (dist/php_guardian), sha256, and manifest.json."""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import json
import os
import subprocess
import sys
from pathlib import Path

from guardian import __version__, compute_calver
from guardian.transaction import atomic_write_text
from guardian.updater import build_zipapp_from_tree


def main() -> int:
    parser = argparse.ArgumentParser(description="Build standalone LIX Guardian zipapp release.")
    parser.add_argument("--output-dir", default="dist", help="Output directory (default: dist).")
    parser.add_argument("--version", default="", help="Explicit release version override (e.g. 2026.12.5).")
    parser.add_argument(
        "--build-number",
        default=os.environ.get("GUARDIAN_BUILD_NUMBER", ""),
        help="Build number for automatic YYYY.MM.<build> CalVer versioning.",
    )
    parser.add_argument("--channel", default="stable", help="Release channel (default: stable).")
    parser.add_argument("--artifact-url", default="php_guardian", help="Artifact URL in manifest.json.")
    parser.add_argument("--sign-hmac-file", default="", help="Optional HMAC-SHA256 secret file.")
    parser.add_argument("--sign-pem-key", default="", help="Optional RSA/ECDSA private key PEM for signature_b64.")
    args = parser.parse_args()

    if args.version:
        target_version = args.version.strip()
    elif args.build_number:
        target_version = compute_calver(args.build_number.strip())
    else:
        target_version = __version__

    project_root = Path(__file__).resolve().parent
    out_dir = (project_root / args.output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    artifact_path = out_dir / "php_guardian"
    build_zipapp_from_tree(project_root, artifact_path, version_override=target_version)
    artifact_bytes = artifact_path.read_bytes()
    sha256_hex = hashlib.sha256(artifact_bytes).hexdigest()

    sha_path = out_dir / "php_guardian.sha256"
    atomic_write_text(sha_path, f"{sha256_hex}  php_guardian\n", mode=0o644)

    manifest = {
        "version": target_version,
        "channel": args.channel,
        "artifact_url": args.artifact_url,
        "sha256": sha256_hex,
        "min_python": "3.8",
        "published_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    if args.sign_hmac_file:
        secret = Path(args.sign_hmac_file).read_bytes().strip()
        manifest["hmac_sha256"] = hmac.new(secret, artifact_bytes, hashlib.sha256).hexdigest()

    if args.sign_pem_key:
        sig_proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", args.sign_pem_key, str(artifact_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        manifest["signature_b64"] = base64.b64encode(sig_proc.stdout).decode("ascii")

    manifest_path = out_dir / "manifest.json"
    atomic_write_text(manifest_path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", mode=0o644)

    print(f"[+] Built zipapp : {artifact_path} ({len(artifact_bytes)} bytes, version={target_version})")
    print(f"[+] SHA-256      : {sha256_hex} ({sha_path})")
    print(f"[+] Manifest     : {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
