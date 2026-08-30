-- =============================================================
-- CTI Pipeline Migration
-- Run this on existing installations to add CTI tables.
-- Safe to run multiple times (uses IF NOT EXISTS / IF NOT EXISTS).
-- =============================================================

-- Ensure gen_random_uuid() is available
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS cti_vulnerabilities (
  id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  cve_id                VARCHAR(30) UNIQUE NOT NULL,
  title                 TEXT,
  description           TEXT,
  cvss_v3_score         FLOAT,
  cvss_v3_severity      VARCHAR(10),
  cvss_v3_vector        VARCHAR(100),
  attack_vector         VARCHAR(20),
  attack_complexity     VARCHAR(20),
  privileges_required   VARCHAR(20),
  user_interaction      VARCHAR(20),
  epss_score            FLOAT DEFAULT 0,
  epss_percentile       FLOAT DEFAULT 0,
  has_public_poc        BOOLEAN DEFAULT FALSE,
  poc_urls              JSONB DEFAULT '[]'::jsonb,
  poc_count             INTEGER DEFAULT 0,
  is_cisa_kev           BOOLEAN DEFAULT FALSE,
  cisa_kev_date         TIMESTAMP,
  cpe_list              JSONB DEFAULT '[]'::jsonb,
  affected_products     JSONB DEFAULT '[]'::jsonb,
  affected_assets       JSONB DEFAULT '[]'::jsonb,
  asset_criticality_max VARCHAR(10),
  vuln_score            FLOAT DEFAULT 0,
  vuln_severity         VARCHAR(10) DEFAULT 'LOW',
  ml_score              FLOAT,
  ml_confidence         FLOAT,
  ml_features           JSONB DEFAULT '{}'::jsonb,
  score_breakdown       JSONB DEFAULT '{}'::jsonb,
  score_explanation     TEXT,
  patch_available       BOOLEAN DEFAULT FALSE,
  patch_url             TEXT,
  mitigation_steps      JSONB DEFAULT '[]'::jsonb,
  workaround            TEXT,
  vendor_advisory_url   TEXT,
  misp_matched          BOOLEAN DEFAULT FALSE,
  misp_events           JSONB DEFAULT '[]'::jsonb,
  trending_in_news      BOOLEAN DEFAULT FALSE,
  news_mentions         INTEGER DEFAULT 0,
  news_sources          JSONB DEFAULT '[]'::jsonb,
  banking_relevant      BOOLEAN DEFAULT FALSE,
  mitre_techniques      JSONB DEFAULT '[]'::jsonb,
  threat_actors         JSONB DEFAULT '[]'::jsonb,
  llm_summary           TEXT,
  llm_attack_scenario   TEXT,
  llm_mitigation        JSONB DEFAULT '[]'::jsonb,
  llm_long_term         JSONB DEFAULT '[]'::jsonb,
  llm_analyst_note      TEXT,
  llm_generated_at      TIMESTAMP,
  source                VARCHAR(50) DEFAULT 'nvd',
  published_date        TIMESTAMP,
  last_modified         TIMESTAMP,
  first_seen_in_tip     TIMESTAMP DEFAULT NOW(),
  status                VARCHAR(20) DEFAULT 'new',
  created_at            TIMESTAMP DEFAULT NOW(),
  updated_at            TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cti_score     ON cti_vulnerabilities(vuln_score DESC);
CREATE INDEX IF NOT EXISTS idx_cti_severity  ON cti_vulnerabilities(vuln_severity);
CREATE INDEX IF NOT EXISTS idx_cti_kev       ON cti_vulnerabilities(is_cisa_kev);
CREATE INDEX IF NOT EXISTS idx_cti_assets    ON cti_vulnerabilities USING GIN(affected_assets);
CREATE INDEX IF NOT EXISTS idx_cti_published ON cti_vulnerabilities(published_date DESC);
CREATE INDEX IF NOT EXISTS idx_cti_status    ON cti_vulnerabilities(status);

CREATE TABLE IF NOT EXISTS cti_vuln_alerts (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  cve_id          VARCHAR(30) REFERENCES cti_vulnerabilities(cve_id),
  alert_type      VARCHAR(50),
  triggered_at    TIMESTAMP DEFAULT NOW(),
  score           FLOAT,
  severity        VARCHAR(10),
  affected_assets JSONB,
  acknowledged    BOOLEAN DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS cti_news_items (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  title        TEXT,
  url          TEXT UNIQUE,
  source       VARCHAR(100),
  published_at TIMESTAMP,
  cve_mentions JSONB DEFAULT '[]'::jsonb,
  fetched_at   TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cti_ml_training_runs (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  trained_at          TIMESTAMP DEFAULT NOW(),
  n_samples           INTEGER,
  feature_importances JSONB,
  model_version       VARCHAR(50),
  metrics             JSONB
);

-- Extend tip_assets
ALTER TABLE tip_assets
  ADD COLUMN IF NOT EXISTS packages_deep     JSONB DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS os_info           JSONB DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS open_ports        JSONB DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS hotfixes          JSONB DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS last_deep_scan    TIMESTAMP,
  ADD COLUMN IF NOT EXISTS manual_entry      BOOLEAN DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS criticality_label VARCHAR(10) DEFAULT 'MEDIUM',
  ADD COLUMN IF NOT EXISTS asset_tags        JSONB DEFAULT '[]'::jsonb;

\echo 'CTI migration complete.'
