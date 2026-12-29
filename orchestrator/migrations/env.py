import os
from configparser import Error as ConfigParserError
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from wgoctopus_orch.config import DatabaseURLInvalid, validate_database_url
from wgoctopus_orch.models import Base
from wgoctopus_orch.ownership import maintenance_lock

config = context.config
if config.attributes.get("wgoctopus_explicit_url"):
    url = config.get_main_option("sqlalchemy.url")
elif config.cmd_opts is not None and "WGOCTOPUS_DATABASE_URL" in os.environ:
    url = os.environ["WGOCTOPUS_DATABASE_URL"]
else:
    try:
        url = config.file_config.get(config.config_ini_section, "sqlalchemy.url", fallback="")
    except ConfigParserError:
        raise DatabaseURLInvalid("Database URL must be a file-backed SQLite URL") from None
validate_database_url(url)
config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
if config.config_file_name:
    fileConfig(config.config_file_name, disable_existing_loggers=False)
target_metadata = Base.metadata


def run_migrations_offline():
    context.configure(url=config.get_main_option("sqlalchemy.url"), target_metadata=target_metadata,
                      literal_binds=True, dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    connectable = engine_from_config(config.get_section(config.config_ini_section), prefix="sqlalchemy.",
                                     poolclass=pool.NullPool)
    try:
        with connectable.connect() as connection:
            migrate_connection(connection)
    finally:
        connectable.dispose()


def migrate_connection(connection):
    if connection.dialect.name == "sqlite":
        connection.exec_driver_sql("PRAGMA foreign_keys=ON")
        connection.commit()
    context.configure(connection=connection, target_metadata=target_metadata,
                      transactional_ddl=connection.dialect.name == "sqlite")
    with context.begin_transaction():
        if connection.dialect.name == "sqlite":
            # sqlite3's legacy transaction mode does not begin a transaction for DDL.
            connection.exec_driver_sql("BEGIN")
        context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    with maintenance_lock(url):
        if not config.attributes.get('wgoctopus_explicit_url'):
            from wgoctopus_orch.startup_recovery import recovery_reason
            reason = recovery_reason(url)
            auto_init = os.getenv('WGOCTOPUS_AUTO_INIT', '').lower() == 'true'
            if reason and not (reason == 'missing' and auto_init):
                raise RuntimeError(f'Database {reason}; use recovery before migration')
        run_migrations_online()
