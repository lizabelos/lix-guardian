# LIX Guardian (`YYYY.MM.BUILD`)

[![Tests unitaires & Release](https://github.com/lizabelos/lix-guardian/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/lizabelos/lix-guardian/actions/workflows/release.yml)
[![Dernière release](https://img.shields.io/github/v/release/lizabelos/lix-guardian?label=release&sort=date)](https://github.com/lizabelos/lix-guardian/releases/latest)

> [!IMPORTANT]
> **État des tests unitaires :** [![Tests unitaires](https://github.com/lizabelos/lix-guardian/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/lizabelos/lix-guardian/actions/workflows/release.yml)  
> Le badge passe au vert (`passing`) quand la suite `pytest` réussit sur la branche `main`, et au rouge (`failing`) dans le cas contraire. Une release n'est publiée que si tous les tests passent.  
> **Téléchargements :** [Releases GitHub](https://github.com/lizabelos/lix-guardian/releases) · [Dernière release](https://github.com/lizabelos/lix-guardian/releases/latest) (`php_guardian`, `php_guardian.sha256`, `manifest.json`)

Outil modulaire de protection, de durcissement, de crypto-agilité et de maintien en sécurité pour parcs multi-distributions (**Debian**, **Ubuntu**, **AlmaLinux / RHEL / Rocky / Fedora**, **openSUSE** et fallback Linux générique).

> **Note de transparence — Développement assisté par IA**  
> L'écriture de ce projet a été assistée par des outils d'IA
> Pour garantir une utilisation sûre sur des serveurs de production, l'outil intègre de nombreux garde-fous : validations systématiques avant tout reload (`apachectl -t`, `sshd -t`/`-T`, validation OpenVPN), **rollback transactionnel automatique** en cas d'erreur, **pré-alerte par mail sans coupure** si des clés SSH ou certificats SSL existants sont incompatibles avec une nouvelle politique crypto, verrouillage non bloquant anti-contention APT/DPKG, modes `--dry-run` / `--check`, et tests automatisés.

---

## Architecture

- `guardian/os_abstraction/` : détection `/etc/os-release` et adaptateurs (`DebianAdapter`, `UbuntuAdapter`, `RhelAdapter`, `SuseAdapter`, `GenericLinuxAdapter`).
- `guardian/lock.py` & `guardian/runner.py` : verrou d'instance unique (`/run/guardian.lock`), détection sans contact des verrous APT/DPKG via `/proc/locks` (report propre si un administrateur lance `apt`), timeouts réseau APT et arrêt complet du groupe de processus (`killpg`) en cas de timeout.
- `guardian/transaction.py` : écritures atomiques sur même système de fichiers, diff, sauvegarde avant modification, validation pré-reload (`apachectl -t`, `sshd -t`, OpenVPN) et **rollback automatique** en cas d'échec.
- `guardian/config/` : modèle **Politique globale synchronisée + surcharges locales (`/etc/guardian/local.conf`)** avec cache tolérant aux pannes et migration automatique de `/etc/php-guardian/config.conf`.
- `guardian/modules/php.py` : gestion PHP locale (`deb.sury.org` sur Debian, dépôts natifs/PPA sur Ubuntu, Remi sur AlmaLinux/RHEL), évaluation `php.net` + OSV avec cache, découverte `ProxyPass`/`RewriteRule` + sondes HTTP + bascule statique de secours avec bandeau FR/EN et bypass IP interne.
- `guardian/modules/wp_static.py` : générateur de miroirs statiques multi-WordPress intégré (zéro dépendance externe) avec mode **`shield`** par défaut (Internet sert toujours le statique sans surface PHP, IPs internes sur le WordPress dynamique) et mode **`fallback`** (bascule automatique en cas de panne/vulnérabilité PHP), détection rapide de modifications via REST API/RSS/hash (`~150 ms`) et rafraîchissement complet horaire.
- `guardian/modules/apache.py` : audit CVE Apache/`httpd` via OSV par écosystème distro + changelog local (anti-faux-positifs de backports), mise à jour de sécurité optionnelle, et durcissement de base (`ServerTokens Prod`, `TraceEnable Off`, en-têtes de sécurité, blocage `.git`/`.env`/`wp-config.php`).
- `guardian/modules/crypto/` : module extensible de **crypto-agilité** (`sshd`, `apache_ssl`, `openvpn`) avec :
  - détection dynamique via `ldd` + `ctypes` de la bibliothèque `libssl.so` réellement liée aux services, `ssh -Q`, `sshd -V`, `openvpn --show-*` ;
  - profils `modern_pqc`, `pqc_strict`, `zero_ecc_pure`, `zero_ecc_absolute`, `compat` + listes `prefer`/`allow`/`deny` et `deny_families` ;
  - **pré-vérification avec alerte mail avant application** : si des clés SSH dans `authorized_keys` ou des certificats `SSLCertificateFile` Apache deviendraient inutilisables, Guardian suspend la modification et envoie un mail détaillé (déblocable après migration avec `--force-crypto`).
- `guardian/publisher.py` : publication et mise à jour d'un dépôt HTTP/HTTPS servi directement par Apache (`--publish-apache`).
- `guardian/updater.py` & `build_release.py` : packaging en exécutable autonome déterministe (`zipapp`) et auto-update sécurisé (SHA-256, signature HMAC/PEM optionnelle, compilation bytecode + `--self-check` avant et après bascule, rollback automatique, synchronisation des unités `systemd`).

---

## Versioning (`YYYY.MM.BUILD`) & GitHub Actions Releases

- Le numéro de version suit le format **`année.mois.numero_de_build`** (ex. `2026.12.1`).
- Le workflow [`.github/workflows/release.yml`](.github/workflows/release.yml) s'exécute automatiquement à chaque `push` sur `main`/`master` :
  1. Lance la suite de tests `pytest`.
  2. Compile le binaire autonome avec `--build-number "${{ github.run_number }}"` (numéro de build automatique incrémental).
  3. Vérifie `./dist/php_guardian --self-check`.
  4. Publie `php_guardian`, `php_guardian.sha256` et `manifest.json` dans une **GitHub Release** (`vYYYY.MM.<run_number>`).

L'auto-update des serveurs (`[update] manifest_url`) peut pointer soit vers GitHub Releases (`https://github.com/lizabelos/lix-guardian/releases/latest/download/manifest.json`), soit vers votre propre frontal Apache (`https://<serveur>/guardian/manifest.json`).

---

## Déploiement rapide

```bash
# Construire l'exécutable autonome unique + manifest.json (build manuel optionnel)
python3 build_release.py --build-number 1

# Vérifier l'exécutable autonome
./dist/php_guardian --self-check
./dist/php_guardian --crypto-status
./dist/php_guardian --dry-run

# Installer sur un serveur (/usr/local/bin/php_guardian + timer systemd 15 min)
sudo ./dist/php_guardian --install-service

# Publier ou mettre à jour le dépôt Guardian servi par Apache (binaire, manifest.json, global.conf, install.sh)
sudo php_guardian --publish-apache --publish-base-url https://www.lix.polytechnique.fr/guardian

# Enrôler un sous-serveur en une commande depuis ce dépôt Apache
curl -fsSL https://www.lix.polytechnique.fr/guardian/install.sh | sudo bash

# Forcer l'application d'une politique crypto après migration des clés/certificats signalés par mail
sudo php_guardian --module crypto --force-crypto

# Vérifier l'état des miroirs statiques WordPress et forcer un rafraîchissement
php_guardian --static-status
sudo php_guardian --refresh-static
sudo php_guardian --force-refresh-static
```

---

## Miroirs statiques WordPress

Guardian trouve seul les sites WordPress déclarés par `ProxyPass`. Les autres (proxy par `RewriteRule`, WordPress hébergé sur ce serveur même) s'ajoutent dans `extra_sites`, sous la forme `<adresse publique>=<serveur WordPress>`. Exemple de `/etc/guardian/local.conf` :

```ini
[host]
roles = php, apache

# Miroirs seuls, sans le durcissement ni l'audit d'Apache
[apache]
enabled = false

[wordpress_static]
enabled = true
extra_sites = https://www.example.org=https://wordpress.example.org https://www.example.org/equipe=https://127.0.0.1
```

- Les visiteurs extérieurs reçoivent toujours la copie ; les adresses de `internal_allowed_ips` reçoivent le WordPress. `?static=1` leur montre la vue extérieure.
- Pour un site hébergé sur ce serveur, tout fichier PHP situé sous son adresse est refusé à l'extérieur.
- Une copie existante reste servie pendant un blocage ou une panne du WordPress. `excluded_sites` retire un site.
- Pour désactiver le module, retirez aussi sa configuration Apache : `a2disconf guardian-wp-static && systemctl reload apache2`.
