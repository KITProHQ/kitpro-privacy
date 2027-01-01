# Deployment and recovery

## Clean Docker installation

Use Docker Engine with Compose v2 on `linux/amd64`. ARM64 runtime qualification has not passed, so ARM64 is not a supported release target. First-time users can follow the step-by-step [beginner installation guide](beginner-guide.md). The application can also run under a separately configured native Python/systemd service, but the public quick start uses Docker Compose.

```bash
python3 scripts/init_env.py
# Edit KITPRO_PORT in .env if 8787 is occupied.
docker compose up --build -d
docker compose ps
curl -fsS http://127.0.0.1:8787/api/v1/health
```

Read `KITPRO_SETUP_TOKEN` privately from `.env` and enter it once on the first-account screen. Choose a unique password of at least 12 characters. Do not post the token, key, or screenshots containing them. The service binds only to `127.0.0.1:${KITPRO_PORT:-8787}`, persists `/data` in a named volume, restarts unless stopped, and has a health check. No public ingress is supplied.

## Mail and reverse proxy

SMTP needs `KITPRO_SMTP_HOST`, `KITPRO_SMTP_USER`, `KITPRO_SMTP_FROM`, and `KITPRO_SMTP_PASSWORD` or `KITPRO_SMTP_PASSWORD_FILE`. It uses STARTTLS with system certificate verification on port 587 by default (or `KITPRO_MAIL_CA_FILE` when trusting a private mail CA). The operator must approve and click Send. On any failure during the attempt, inspect the provider's sent folder before deciding what happened; the application will not retry automatically, and provides an operator-evidence recovery action (`Confirmed in mail logs` or `Not sent — return to draft`). IMAP needs host, user, and password or password file, and uses TLS on port 993 by default with `UID SEARCH`/`UID FETCH` and `BODY.PEEK[]`. Import reads at most 50 unseen messages per click without marking them seen. Use an isolated mailbox and app-specific credential. Do not use a production mailbox for qualification.

For remote use, keep the Compose port bound to loopback behind a trusted HTTPS reverse proxy or private VPN. Set `KITPRO_COOKIE_SECURE=true` only when the browser uses HTTPS. Forward the original Host and configure proxy authentication, body-size limits, and rate limits. Review the proxy's logging policy because URL paths and source addresses may be sensitive. This repository does not provide a public deployment profile.

## Encrypted backup

The key and backup are separate recovery assets. Save `.env` in a secret store; do not include it in a shared database archive. For an online consistent backup, run the bundled script in the container and redirect its encrypted bytes to a local file:

```bash
umask 077
docker compose exec -T kitpro-privacy python -m scripts.backup backup - > kitpro-privacy.kppbackup
```

Restore only with the application stopped. Place the encrypted backup in a secure location readable by the container or stream it through stdin:

```bash
docker compose stop kitpro-privacy
cat kitpro-privacy.kppbackup | docker compose run --rm -T --no-deps kitpro-privacy python -m scripts.backup restore - --replace
docker compose start kitpro-privacy
curl -fsS http://127.0.0.1:8787/api/v1/health
```

**Volume ownership and Compose behavior vary by host.** Test this exact restore procedure in an isolated project before relying on it. The restore script checks the AEAD tag, SQLite integrity, and key verifier; it preserves the prior database as `privacy.sqlite3.pre-restore`. If SQLite `-wal` or `-shm` sidecars remain, the script refuses replacement: stop all writers and checkpoint safely before retrying. Confirm login and request counts after restore, then decide when to remove the preserved copy. A copied encrypted backup still exposes broker metadata only after decryption, but leaked key plus backup exposes everything.

## Upgrades, retention, and troubleshooting

Take and test a backup, stop the service, update the checked-out revision, then `docker compose up --build -d`. For `v0.1.0-alpha.1` to `v0.1.0-alpha.2`, see [upgrade-alpha1-to-alpha2.md](upgrade-alpha1-to-alpha2.md). Migrations run on startup; a wrong or missing data key fails closed. If global automation is paused, queued authorized scans wait until you click **Resume automation** on the Dashboard or Automation page. The Settings purge operation deletes old completed request history only after explicit confirmation; profile deletion with history requires a force-delete choice. SQLite file size may retain deleted bytes, so an offline SQLite `VACUUM` and retirement of old backups may be needed for physical erasure. Test migration and restore on a copy before production upgrades.

Use `docker compose config`, `docker compose ps`, and `docker compose logs --tail=100` for configuration and health failures. Avoid sharing raw logs or `.env`. An SMTP attempt with an uncertain outcome is intentionally blocked from another in-app send. Platform-account requests are unsupported. Form-only broker requests are review and evidence workflows; the app never submits forms or bypasses identity verification.

## Uninstall

To stop and remove the container and its named Docker volume (back up first if you want to keep your records):

```bash
docker compose down -v
docker rmi kitpro-privacy:local
```
