"""Run the single-process orchestrator API."""
import os
import sys

import uvicorn

from .api import create_app


def _key_command(name, argv):
    import argparse
    from pathlib import Path

    from . import keystore
    from .config import database_url
    from .db import make_engine, make_session_factory, upgrade_to_head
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
    data_dir = keystore.data_dir_for(args.db)
    try:
        if name == "export-key":
            if bool(args.out) == args.stdout:
                raise RuntimeError("pass exactly one of --out FILE or --stdout")
            key = keystore.export_key(data_dir)
            if args.stdout:
                sys.stdout.write(key.decode() + "\n")
            else:
                out = Path(args.out)
                if args.force:
                    out.unlink(missing_ok=True)
                try:
                    keystore.write_key_file(out, key)
                except FileExistsError:
                    raise RuntimeError(f"{out} exists; use --force to overwrite") from None
                print(f"master key written to {out} (mode 0600)")
            print("keep this key apart from database backups", file=sys.stderr)
            return 0
        upgrade_to_head(args.db)
        engine = make_engine(args.db)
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


def main():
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
        from .db import make_engine, make_session_factory, upgrade_to_head
        from .keystore import crypto_for_url
        parser = argparse.ArgumentParser(prog="wgoctopus-orch bootstrap")
        parser.add_argument("--file", required=True)
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument("--db", default=database_url())
        args = parser.parse_args(sys.argv[2:])
        try:
            upgrade_to_head(args.db)
            factory = make_session_factory(make_engine(args.db))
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
    uvicorn.run(create_app(), host=os.getenv("WGOCTOPUS_API_HOST", "127.0.0.1"), port=int(os.getenv("WGOCTOPUS_API_PORT", "8080")), workers=1)

if __name__ == "__main__": sys.exit(main())
