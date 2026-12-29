"""Run the single-process orchestrator API."""
import os
import sys

import uvicorn

from .config import DatabaseURLInvalid, validate_database_url


def _key_command(name, argv):
    import argparse
    from pathlib import Path

    from . import keystore
    from .config import database_url
    from .db import cli_engine, make_session_factory
    parser = argparse.ArgumentParser(prog=f"wgoctopus-orch {name}")
    parser.add_argument("--db", default=database_url())
    if name == "rotate-master-key":
        parser.add_argument("--new-key-file")
        parser.add_argument("--generate", action="store_true")
    else:
        parser.add_argument("--out")
        parser.add_argument("--stdout", action="store_true")
        parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    try:
        validate_database_url(args.db)
        data_dir = keystore.data_dir_for(args.db)
        if name == "export-key":
            if bool(args.out) == args.stdout:
                raise RuntimeError("pass exactly one of --out FILE or --stdout")
            from . import ownership
            from .backup import _sidecars

            with ownership.maintenance_lock(args.db):
                key = keystore.export_key(data_dir)
                if args.stdout:
                    sys.stdout.write(key.decode() + "\n")
                else:
                    out = Path(args.out)
                    database = ownership._database_path(args.db, allow_missing=True)
                    if out.resolve() in (database, *_sidecars(database)):
                        raise RuntimeError('Cannot export over the database or its sidecars')
                    if args.force:
                        out.unlink(missing_ok=True)
                    try:
                        keystore.write_key_file(out, key)
                    except FileExistsError:
                        raise RuntimeError(f"{out} exists; use --force to overwrite") from None
                    print(f"master key written to {out} (mode 0600)")
                print("keep this key apart from database backups", file=sys.stderr)
                return 0
        with cli_engine(args.db) as engine:
            result = keystore.rotate_master_key(
                make_session_factory(engine), data_dir,
                new_key_file=Path(args.new_key_file) if args.new_key_file else None, generate=args.generate)
        print(f"master key rotated; new fingerprint {result['fingerprint']}")
        if result["previous_source"] in ("env", "env_file"):
            print("the previous key came from the environment: update WGOCTOPUS_MASTER_KEY(_FILE) "
                  "(or remove it to use master.key) before the next start")
        return 0
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _backup_command(argv):
    import argparse
    from pathlib import Path

    from .backup import BackupError, create_backup
    from .config import database_url
    parser = argparse.ArgumentParser(prog="wgoctopus-orch backup")
    parser.add_argument(
        "--db",
        default=database_url(),
        help="SQLite database URL (opened read/write, never created)",
    )
    parser.add_argument("--out", required=True, help="destination file; never the live database")
    parser.add_argument("--force", action="store_true", help="overwrite an existing destination")
    args = parser.parse_args(argv)
    try:
        result = create_backup(args.db, Path(args.out), force=args.force)
    except (BackupError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    schema = f", schema {result['schema_version']}" if result["schema_version"] else ""
    print(f"backup written to {result['path']} ({result['bytes']} bytes, integrity ok{schema})")
    print("the snapshot holds encrypted secrets but not the master key; "
          "keep the key (export-key) apart from database backups", file=sys.stderr)
    return 0


def _recovery_command(name, argv):
    import argparse
    import getpass
    from pathlib import Path

    from sqlalchemy import delete, select

    from . import api_tokens, keystore, setup, webauth
    from .config import database_url
    from .db import cli_engine, make_session_factory
    from .models import WebAccount, WebSession
    from .settings_live import LiveSettings
    parser = argparse.ArgumentParser(prog=f"wgoctopus-orch {name}")
    parser.add_argument("--db", default=database_url())
    if name == "reset-token":
        parser.add_argument("--revoke-others", action="store_true", help="revoke every other stored API token")
    if name == "reset-admin":
        parser.add_argument("--username", default="admin")
        parser.add_argument("--password-file")
    args = parser.parse_args(argv)
    try:
        validate_database_url(args.db)
        if name == "reset-admin":
            if args.password_file:
                password = Path(args.password_file).read_text().rstrip("\r\n")
            elif sys.stdin.isatty():
                password = getpass.getpass("New admin password: ")
                if getpass.getpass("Repeat password: ") != password:
                    raise RuntimeError("passwords do not match")
            else:
                password = sys.stdin.readline().rstrip("\r\n")
            try:
                webauth.validate_password(password)
                username = webauth._username(args.username)
            except webauth.WebAuthError:
                raise RuntimeError("invalid username, or the password is too weak (at least 12 characters)") from None
        with cli_engine(args.db) as engine:
            factory = make_session_factory(engine)
            live = LiveSettings(os.environ)
            crypto = keystore.crypto_for_url(args.db)
            live.attach_db(factory, crypto)
            if name == "reset-token":
                import secrets
                from datetime import UTC, datetime
                api_tokens.adopt_legacy_hash(factory, crypto)
                with factory.begin() as session:
                    token_name = "cli-" + datetime.now(UTC).strftime("%Y%m%d%H%M%S")
                    if session.scalar(select(api_tokens.ApiToken.id).where(api_tokens.ApiToken.name == token_name)):
                        token_name += "-" + secrets.token_hex(2)  # two runs within one second
                    row, plaintext = api_tokens.create_token(session, token_name, "cli")
                    revoked = api_tokens.revoke_others(session, row.id, "cli") if args.revoke_others else 0
                print("new API token (shown once, store it now):", file=sys.stderr)
                print(plaintext)
                if args.revoke_others:
                    print(f"revoked {revoked} other stored token(s); WGOCTOPUS_API_TOKEN(_FILE) values, if set, stay valid", file=sys.stderr)
                else:
                    print("other tokens were not revoked (use --revoke-others); WGOCTOPUS_API_TOKEN(_FILE) values, if set, stay valid", file=sys.stderr)
                return 0
            with factory.begin() as session:
                account = session.scalar(select(WebAccount).where(WebAccount.username == username))
                if account is None or not (account.web_enabled or account.password_hash or account.subject):
                    account = webauth.create_account(session, username, password, "admin", actor="cli")
                else:
                    account.source, account.subject, account.role, account.web_enabled, account.status = "local", None, "admin", True, "enabled"
                    account.password_hash = webauth.hash_password(password)
                    webauth._event(session, "web_account.updated", username, {"actor": "cli", "reason": "reset_admin"})
                session.flush()
                session.execute(delete(WebSession).where(WebSession.account_id == account.id))
            setup.remove_token_file(keystore.data_dir_for(args.db))
            print(f"admin '{username}' is ready (enabled, role admin, sessions revoked)")
            if live.web_admin_password and username == live.web_admin_username.lower():
                print("warning: an admin password is configured (WGOCTOPUS_WEB_ADMIN_PASSWORD); the app re-applies it at the next start",
                      file=sys.stderr)
            return 0
    except (RuntimeError, OSError, api_tokens.TokenError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _rotate_ssh_key_command(argv):
    import argparse
    import ipaddress
    import math
    from pathlib import Path
    from urllib.parse import urlsplit

    import httpx

    parser = argparse.ArgumentParser(prog="wgoctopus-orch rotate-ssh-key")
    parser.add_argument("--node", help="node id or unique name")
    parser.add_argument("--all", action="store_true", help="rotate every node with a per-node key")
    parser.add_argument("--api-url", default=os.getenv("WGOCTOPUS_API_URL", "http://127.0.0.1:8080"),
                        help="orchestrator API URL (or WGOCTOPUS_API_URL)")
    parser.add_argument("--timeout", type=float, default=300, help="request timeout in seconds (1-3600)")
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or not 1 <= args.timeout <= 3600:
        print("error: timeout must be between 1 and 3600 seconds", file=sys.stderr)
        return 1
    if bool(args.node) == bool(args.all):
        print("error: pass exactly one of --node NODE or --all", file=sys.stderr)
        return 1
    token = None
    posting = False
    try:
        url = urlsplit(args.api_url)
        host = url.hostname
        if not host or url.username is not None or url.password is not None:
            raise ValueError("invalid API URL")
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host.lower() == "localhost"
        if url.scheme != "https" and not (url.scheme == "http" and loopback):
            print("error: API URL must use HTTPS except for loopback HTTP", file=sys.stderr)
            return 1
        token = os.getenv("WGOCTOPUS_API_TOKEN")
        if token is None and os.getenv("WGOCTOPUS_API_TOKEN_FILE"):
            token = Path(os.environ["WGOCTOPUS_API_TOKEN_FILE"]).read_text().strip()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        with httpx.Client(base_url=args.api_url.rstrip("/"), headers=headers,
                          timeout=args.timeout, follow_redirects=False, trust_env=False) as client:
            if args.all:
                posting = True
                response = client.post("/v1/nodes/rotate-ssh-keys")
            else:
                try:
                    node_id = int(args.node)
                except ValueError:
                    response = client.get("/v1/nodes")
                    response.raise_for_status()
                    matches = [node for node in response.json() if node["name"] == args.node]
                    if len(matches) != 1:
                        print(f"error: node {args.node!r} not found or not unique", file=sys.stderr)
                        return 1
                    node_id = matches[0]["id"]
                posting = True
                response = client.post(f"/v1/nodes/{node_id}/rotate-ssh-key")
            response.raise_for_status()
            payload = response.json()
            results = payload["results"] if args.all else [payload]
    except httpx.HTTPStatusError as exc:
        try:
            detail = exc.response.json().get("detail")
        except (ValueError, AttributeError):
            detail = None
        if isinstance(detail, str):
            if token:
                detail = detail.replace(token, "[redacted]")
            detail = "".join(c if c.isprintable() else " " for c in detail)[:1000]
        else:
            detail = ""
        print(f"error: API request failed: HTTP {exc.response.status_code}" +
              (f": {detail}" if detail else ""), file=sys.stderr)
        return 1
    except httpx.RequestError:
        suffix = "; rotation outcome unknown; check before retrying" if posting else ""
        print(f"error: API request failed{suffix}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError):
        print("error: API request failed: invalid configuration or response", file=sys.stderr)
        return 1
    def safe(value):
        text = str(value)
        if token:
            text = text.replace(token, "[redacted]")
        return "".join(c if c.isprintable() else " " for c in text)[:1000]

    failed = 0
    for result in results:
        if result["status"] == "rotated":
            print(f"{safe(result['name'])}: rotated (fingerprint {safe(result['fingerprint'])})")
        else:
            failed += 1
            print(f"{safe(result['name'])}: failed ({safe(result['error'])})")
    print(f"{len(results) - failed} rotated, {failed} failed")
    return 1 if failed else 0


def _print_rotation_report(report: dict) -> None:
    node_keys = report["auto_rotated"]["node_ssh_keys"]
    print(f"pending API rotation: per-node SSH keys — {node_keys} node(s)")
    print("manual — database secrets (re-encrypted under the new data key; rotate at their source):")
    if report["manual_db"]:
        for label, count in sorted(report["manual_db"].items()):
            note = report["manual_db_notes"].get(label)
            print(f"  {label}: {count}" + (f" ({note})" if note else ""))
    else:
        print("  none")
    print("manual — external secrets this command does not rotate:")
    for key in report["manual_external"]:
        print(f"  {key}")


def _rotate_keys_command(name, argv):
    """Rotate database keys offline; SSH rotation is a separate API operation."""
    import argparse

    from . import keystore, ownership
    from .config import database_url
    from .db import cli_engine, make_session_factory

    parser = argparse.ArgumentParser(prog=f"wgoctopus-orch {name}")
    parser.add_argument("--db", default=database_url())
    parser.add_argument("--confirm", action="store_true",
                        help="actually rotate; without it this is a dry run")
    args = parser.parse_args(argv)
    try:
        validate_database_url(args.db)
        with ownership.maintenance_lock(args.db), ownership.acquire(args.db):
            return _rotate_keys_owned(args, keystore, cli_engine, make_session_factory)
    except RuntimeError as exc:
        print(f"error: {exc}; stop the API before rotating keys", file=sys.stderr)
        return 1


def _rotate_keys_owned(args, keystore, cli_engine, make_session_factory):
    try:
        with cli_engine(args.db, migrate=args.confirm, owned=True, readonly=not args.confirm) as engine:
            factory = make_session_factory(engine)
            data_dir = keystore.data_dir_for(args.db)
            if not args.confirm:
                _print_rotation_report(keystore.rotation_report(factory))
                print("DRY RUN — no database or key changes. Cooperative lock files and SQLite sidecars may be created. Stop the API and re-run with --confirm; restart the API, then run rotate-ssh-key --all.")
                return 0
            kek = keystore.find_kek(data_dir)
            if kek is not None and kek[1] in ("env", "env_file"):
                print("error: the master key is supplied from the environment "
                      "(WGOCTOPUS_MASTER_KEY / WGOCTOPUS_MASTER_KEY_FILE); rotate it there "
                      "first, then re-run with --confirm.", file=sys.stderr)
                return 1
            master = keystore.rotate_master_key(factory, data_dir, generate=True)
            print(f"master key rotated; new fingerprint {master['fingerprint']}")
            if master["previous_source"] in ("env", "env_file"):
                print("WARNING: the previous master key came from the environment; the new key "
                      "was written to master.key, but WGOCTOPUS_MASTER_KEY(_FILE) still takes "
                      "precedence. Update or unset it before the next start.", file=sys.stderr)
            data = keystore.rotate_data_key(factory, data_dir)
            print(f"data key rotated; old fingerprint {data['old_fingerprint']}, "
                  f"new fingerprint {data['new_fingerprint']}")
            for table, count in sorted(data["reencrypted"].items()):
                print(f"  re-encrypted {table}: {count}")
            print("Restart the API, then run: wgoctopus-orch rotate-ssh-key --all")
            print()
            print("Still needs manual rotation:")
            _print_rotation_report(keystore.rotation_report(factory))
            return 0
    except (RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "recovery-api":
        import argparse
        from pathlib import Path

        from .recovery_api import run

        parser = argparse.ArgumentParser(prog="wgoctopus-orch recovery-api")
        parser.add_argument("--backup-dir", required=True, type=Path)
        parser.add_argument("--revision", required=True)
        parser.add_argument("--port", type=int, default=18080, choices=range(1, 65536), metavar="PORT")
        parser.add_argument("--ttl", type=int, default=900, choices=range(1, 3601), metavar="SECONDS")
        args = parser.parse_args(sys.argv[2:])
        from .config import database_url
        from .keystore import data_dir_for, find_kek
        found = find_kek(data_dir_for(database_url()))
        run(args.backup_dir, found[0] if found else None, args.revision, args.port, args.ttl)
        return 0
    if len(sys.argv) > 1 and sys.argv[1] == "import":
        from .importer import main as import_main
        return import_main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "import-users":
        from .import_users import main as import_users_main
        return import_users_main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "bootstrap":
        import argparse
        from pathlib import Path

        from .bootstrap import BootstrapError, apply_bootstrap, load_yaml
        from .config import database_url
        from .db import cli_engine, make_session_factory
        from .keystore import crypto_for_url
        parser = argparse.ArgumentParser(prog="wgoctopus-orch bootstrap")
        parser.add_argument("--file", required=True)
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument("--db", default=database_url())
        args = parser.parse_args(sys.argv[2:])
        try:
            with cli_engine(args.db) as engine:
                factory = make_session_factory(engine)
                report = apply_bootstrap(factory, load_yaml(Path(args.file).read_text()), crypto=crypto_for_url(args.db), dry_run=args.dry_run)
            for category in ("created", "updated", "unchanged", "pruned"):
                for kind, names in getattr(report, category).items():
                    print(f"{category}.{kind}: {len(names)} ({', '.join(names)})")
            for warning in report.warnings:
                print(f"warning: {warning}", file=sys.stderr)
            return 0
        except BootstrapError as exc:
            print(f"validation_error: {', '.join(exc.errors)}")
            return 1
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
    if len(sys.argv) > 1 and sys.argv[1] in ("rotate-master-key", "export-key"):
        return _key_command(sys.argv[1], sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "backup":
        return _backup_command(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] in ("reset-admin", "reset-token"):
        return _recovery_command(sys.argv[1], sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "rotate-ssh-key":
        return _rotate_ssh_key_command(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "rotate-keys":
        return _rotate_keys_command(sys.argv[1], sys.argv[2:])
    from .startup_recovery import KeyVerificationFailure, MigrationFailure, select_recovery
    try:
        if select_recovery(prepare=True):
            return 0
    except Exception as exc:
        import sqlite3
        from sqlalchemy.exc import DBAPIError
        from .ownership import OwnershipBusy, OwnershipError

        if isinstance(exc, OwnershipBusy):
            category = 'Database ownership is busy'
        elif isinstance(exc, OwnershipError):
            category = 'Database ownership or recovery state error'
        elif isinstance(exc, KeyVerificationFailure):
            category = 'Master key could not be loaded or verified'
        elif isinstance(exc, MigrationFailure):
            category = 'Database migration failed'
        elif isinstance(exc, (sqlite3.DatabaseError, DBAPIError)):
            category = 'Database access error'
        elif isinstance(exc, OSError):
            category = 'Database preparation filesystem error'
        elif isinstance(exc, (DatabaseURLInvalid, ValueError)):
            category = 'Database or recovery configuration error'
        else:
            category = 'Database preparation or recovery failed'
        print(f'{category}; stop the API and follow the offline procedure in docs/backup-restore.md', file=sys.stderr)
        return 1
    try:
        from .api import _RECOVERY_MESSAGES, create_app
        app = create_app(migrate=False)
        port = int(os.getenv("WGOCTOPUS_API_PORT", "8080"))
    except Exception:
        print('Application factory or configuration failed; stop the API and follow the offline procedure in docs/backup-restore.md', file=sys.stderr)
        return 1

    async def safe_app(scope, receive, send):
        if scope['type'] != 'lifespan':
            await app(scope, receive, send)
            return

        started = False
        shutdown_requested = False
        terminal = False
        startup_category = 'Application startup failed'

        async def safe_receive():
            nonlocal shutdown_requested
            message = await receive()
            if message['type'] == 'lifespan.shutdown':
                shutdown_requested = True
            return message

        async def safe_send(message):
            nonlocal started, terminal, startup_category
            if message['type'] == 'lifespan.startup.complete':
                started = True
            if message['type'] == 'lifespan.startup.failed':
                terminal = True
                detail = message.get('message')
                startup_category = next((category for category in _RECOVERY_MESSAGES.values()
                                         if detail == f'{category}; see docs/backup-restore.md'),
                                        'Application startup failed')
                message = {'type': message['type'], 'message': f'{startup_category}; stop the API and follow the offline procedure in docs/backup-restore.md'}
            elif message['type'] == 'lifespan.shutdown.failed':
                terminal = True
                message = {'type': message['type'], 'message': 'Application shutdown failed'}
            elif message['type'] == 'lifespan.shutdown.complete':
                terminal = True
            await send(message)

        try:
            await app(scope, safe_receive, safe_send)
        except Exception:
            phase = 'shutdown' if started else 'startup'
            if not terminal and (not started or shutdown_requested):
                await safe_send({'type': f'lifespan.{phase}.failed'})
            category = startup_category if phase == 'startup' else 'Application shutdown failed'
            raise RuntimeError(f'{category}; see docs/backup-restore.md') from None

    uvicorn.run(safe_app, host=os.getenv("WGOCTOPUS_API_HOST", "127.0.0.1"), port=port, workers=1)

if __name__ == "__main__": sys.exit(main())
