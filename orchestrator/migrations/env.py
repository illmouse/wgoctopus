from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from wgoctopus_orch.models import Base

config = context.config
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
    with connectable.connect() as connection:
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


run_migrations_offline() if context.is_offline_mode() else run_migrations_online()
