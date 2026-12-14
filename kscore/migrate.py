"""Run once with a schema-owner identity, not per request or per web replica."""

from sqlalchemy import Engine, create_engine, select, text

from . import schema as s
from .settings import Settings

SCHEMA_VERSION = 1


def prepare_schema(engine: Engine, timescale: bool = True) -> None:
    with engine.begin() as c:
        pg = c.dialect.name == "postgresql"
        if pg:
            c.execute(text("SELECT pg_advisory_xact_lock(896541)"))
        if pg and timescale:
            c.execute(text("CREATE EXTENSION IF NOT EXISTS timescaledb"))
        s.m.create_all(c)
        version = c.scalar(select(s.version.c.version))
        if version is None:
            c.execute(s.version.insert().values(version=SCHEMA_VERSION))
        elif version != SCHEMA_VERSION:
            raise RuntimeError("unsupported schema version")
        if pg and timescale:
            c.execute(
                text(
                    "SELECT create_hypertable('events', 'timestamp', chunk_time_interval => INTERVAL '1 hour', if_not_exists => TRUE)"
                )
            )
            c.execute(
                text(
                    "SELECT create_hypertable('threat_samples', 'timestamp', chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE)"
                )
            )
        if pg:
            # The bundled chart/compose bootstrap creates this non-owner role.
            if c.scalar(text("SELECT 1 FROM pg_roles WHERE rolname='ks_runtime'")):
                c.execute(text("GRANT USAGE ON SCHEMA public TO ks_runtime"))
                for table in s.m.sorted_tables:
                    # Identifiers come exclusively from the local metadata object.
                    priv = "SELECT" if table is s.version else "SELECT,INSERT,UPDATE,DELETE"
                    c.exec_driver_sql(f'GRANT {priv} ON TABLE "{table.name}" TO ks_runtime')
                c.execute(text("GRANT USAGE, SELECT ON SEQUENCE alert_changes_seq_seq TO ks_runtime"))


if __name__ == "__main__":
    cfg = Settings.env("migrate")
    engine = create_engine(cfg.db_url, hide_parameters=True, connect_args={"connect_timeout": 6})
    try:
        prepare_schema(engine)
    finally:
        engine.dispose()
