-- =============================================================
-- TIP Schema Migrations
-- Run: docker exec -i tip-postgres psql -U tip_user -d tip_db -f /docker-entrypoint-initdb.d/migrations.sql
-- Or:  docker exec -i tip-postgres psql -U tip_user -d tip_db < db/migrations.sql
-- =============================================================

-- Add new columns to incidents table
ALTER TABLE incidents
  ADD COLUMN IF NOT EXISTS score_components     JSONB,
  ADD COLUMN IF NOT EXISTS score_explanation    TEXT,
  ADD COLUMN IF NOT EXISTS alert_category       VARCHAR(50),
  ADD COLUMN IF NOT EXISTS llm_summary          TEXT,
  ADD COLUMN IF NOT EXISTS llm_actions          JSONB,
  ADD COLUMN IF NOT EXISTS llm_analyst_note     TEXT,
  ADD COLUMN IF NOT EXISTS llm_source           VARCHAR(50),
  ADD COLUMN IF NOT EXISTS misp_matched         BOOLEAN DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS misp_data            JSONB,
  ADD COLUMN IF NOT EXISTS blacklist_hits       JSONB,
  ADD COLUMN IF NOT EXISTS shuffle_triggered    BOOLEAN DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS shuffle_triggered_at TIMESTAMP,
  ADD COLUMN IF NOT EXISTS ioc_shap_explanation JSONB DEFAULT '{}'::jsonb;

-- MISP IOC cache table
CREATE TABLE IF NOT EXISTS misp_ioc_cache (
    ioc_value   VARCHAR(255) PRIMARY KEY,
    ioc_type    VARCHAR(50),
    misp_data   JSONB,
    cached_at   TIMESTAMP DEFAULT NOW(),
    expires_at  TIMESTAMP
);

-- KPI snapshots table
CREATE TABLE IF NOT EXISTS kpi_snapshots (
    id              SERIAL PRIMARY KEY,
    snapshot_time   TIMESTAMP DEFAULT NOW(),
    mttr_hours      FLOAT,
    fp_rate         FLOAT,
    enrichment_cov  FLOAT,
    soar_rate       FLOAT,
    total_incidents INT,
    by_severity     JSONB
);
