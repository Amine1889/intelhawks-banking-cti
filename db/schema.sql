-- =============================================================
-- TIP Database Schema
-- Threat Intelligence Platform — Banking Sector SOC
-- =============================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";  -- for fast ILIKE searches


-- =============================================================
-- Asset Inventory (populated from Wazuh syscollector)
-- =============================================================

CREATE TABLE IF NOT EXISTS tip_assets (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ip              VARCHAR(45) NOT NULL,
    hostname        VARCHAR(255),
    os              VARCHAR(100),
    os_version      VARCHAR(100),
    services        JSONB DEFAULT '[]',      -- [{"port":22,"service":"openssh","version":"8.2"}]
    packages        JSONB DEFAULT '[]',      -- [{"name":"openssl","version":"1.1.1k"}]
    criticality     INTEGER DEFAULT 5 CHECK (criticality BETWEEN 1 AND 10),
    asset_type      VARCHAR(50) DEFAULT 'workstation',  -- server/workstation/dc/firewall
    last_seen       TIMESTAMPTZ DEFAULT NOW(),
    wazuh_agent_id  VARCHAR(20),
    cve_exposure    JSONB DEFAULT '{}',      -- {CVE-2024-1234: {matched_at, cvss}}
    created_at      TIMESTAMPTZ DEFAULT NOW(),
    updated_at      TIMESTAMPTZ DEFAULT NOW(),

    CONSTRAINT uq_tip_assets_ip UNIQUE (ip)
);

CREATE INDEX IF NOT EXISTS idx_tip_assets_asset_type ON tip_assets (asset_type);
CREATE INDEX IF NOT EXISTS idx_tip_assets_criticality ON tip_assets (criticality);
CREATE INDEX IF NOT EXISTS idx_tip_assets_wazuh_agent ON tip_assets (wazuh_agent_id);


-- =============================================================
-- Wazuh Alerts (normalised, ingested from Wazuh API)
-- =============================================================

CREATE TABLE IF NOT EXISTS wazuh_alerts (
    id                  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    wazuh_id            VARCHAR(50) UNIQUE,         -- original Wazuh alert ID
    timestamp           TIMESTAMPTZ NOT NULL,
    rule_id             INTEGER,
    rule_level          INTEGER,
    rule_description    TEXT,
    rule_group          VARCHAR(255),
    src_ip              INET,
    dst_ip              INET,
    src_ip_asn          VARCHAR(100),
    dst_port            INTEGER,
    country_code        VARCHAR(10),
    event_type          VARCHAR(100),
    alert_frequency     FLOAT DEFAULT 0,             -- events/min from src_ip
    mitre_tactic        VARCHAR(100),
    mitre_technique     VARCHAR(50),
    cluster_id          INTEGER DEFAULT -1,          -- from ML Model 1
    agent_id            VARCHAR(20),
    agent_name          VARCHAR(255),
    raw_data            JSONB DEFAULT '{}',
    ingested_at         TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_timestamp ON wazuh_alerts (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_src_ip ON wazuh_alerts (src_ip);
CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_dst_ip ON wazuh_alerts (dst_ip);
CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_cluster ON wazuh_alerts (cluster_id);
CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_rule_desc ON wazuh_alerts USING gin(to_tsvector('english', COALESCE(rule_description, '')));


-- =============================================================
-- IOC Database
-- =============================================================

CREATE TABLE IF NOT EXISTS ioc_database (
    id                      UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ioc_value               VARCHAR(2048) NOT NULL,
    ioc_type                VARCHAR(20) NOT NULL,   -- ip/domain/url/hash_md5/hash_sha256
    reputation_score        FLOAT DEFAULT 0,
    malware_family          VARCHAR(255),
    threat_actor            VARCHAR(255),
    source_feeds            JSONB DEFAULT '[]',
    first_seen              TIMESTAMPTZ DEFAULT NOW(),
    last_seen               TIMESTAMPTZ DEFAULT NOW(),
    is_active               BOOLEAN DEFAULT TRUE,
    tags                    JSONB DEFAULT '[]',
    matched_in_environment  BOOLEAN DEFAULT FALSE,
    matching_wazuh_alerts   JSONB DEFAULT '[]',     -- alert IDs referencing this IOC
    created_at              TIMESTAMPTZ DEFAULT NOW(),

    CONSTRAINT uq_ioc_value_type UNIQUE (ioc_value, ioc_type)
);

CREATE INDEX IF NOT EXISTS idx_ioc_db_value ON ioc_database (ioc_value);
CREATE INDEX IF NOT EXISTS idx_ioc_db_type ON ioc_database (ioc_type);
CREATE INDEX IF NOT EXISTS idx_ioc_db_env_match ON ioc_database (matched_in_environment) WHERE matched_in_environment = TRUE;
CREATE INDEX IF NOT EXISTS idx_ioc_db_malware ON ioc_database (malware_family);
CREATE INDEX IF NOT EXISTS idx_ioc_db_last_seen ON ioc_database (last_seen DESC);


-- =============================================================
-- Threat Landscape Items (unified table for all feed outputs)
-- =============================================================

CREATE TABLE IF NOT EXISTS threat_landscape_items (
    id                  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    item_type           VARCHAR(20) NOT NULL,   -- CVE/IOC/IOC_MATCH/TECHNIQUE/CAMPAIGN/ACTOR
    item_id             VARCHAR(255) NOT NULL,
    title               VARCHAR(500),
    description         TEXT,
    severity            VARCHAR(20),             -- CRITICAL/HIGH/MEDIUM/LOW
    cvss_score          FLOAT,
    source_feed         VARCHAR(100),
    published_at        TIMESTAMPTZ,
    ingested_at         TIMESTAMPTZ DEFAULT NOW(),
    relevance_score     FLOAT DEFAULT 0,         -- 0-100 (stored as *100 for SQL range queries)
    is_relevant         BOOLEAN DEFAULT FALSE,   -- score >= 60
    is_matched_in_env   BOOLEAN DEFAULT FALSE,
    affected_assets     JSONB DEFAULT '[]',
    banking_sector_tags JSONB DEFAULT '{}',
    mitre_techniques    JSONB DEFAULT '[]',
    raw_data            JSONB DEFAULT '{}',

    CONSTRAINT uq_landscape_item UNIQUE (item_type, item_id)
);

CREATE INDEX IF NOT EXISTS idx_landscape_relevance ON threat_landscape_items (relevance_score DESC) WHERE is_relevant = TRUE;
CREATE INDEX IF NOT EXISTS idx_landscape_type ON threat_landscape_items (item_type);
CREATE INDEX IF NOT EXISTS idx_landscape_env_match ON threat_landscape_items (is_matched_in_env) WHERE is_matched_in_env = TRUE;
CREATE INDEX IF NOT EXISTS idx_landscape_ingested ON threat_landscape_items (ingested_at DESC);
CREATE INDEX IF NOT EXISTS idx_landscape_severity ON threat_landscape_items (severity);


-- =============================================================
-- Landscape Alerts (panel items, post-filtering)
-- =============================================================

CREATE TABLE IF NOT EXISTS landscape_alerts (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    item_type       VARCHAR(20) NOT NULL,
    item_id         VARCHAR(255) NOT NULL,
    priority        VARCHAR(20) NOT NULL,
    title           VARCHAR(500),
    detail          TEXT,
    relevance_score FLOAT,
    source          VARCHAR(100),
    detected_at     TIMESTAMPTZ DEFAULT NOW(),
    raw_data        JSONB DEFAULT '{}',

    CONSTRAINT uq_landscape_alert UNIQUE (item_type, item_id)
);

CREATE INDEX IF NOT EXISTS idx_la_priority ON landscape_alerts (priority, relevance_score DESC);
CREATE INDEX IF NOT EXISTS idx_la_detected ON landscape_alerts (detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_la_type ON landscape_alerts (item_type);


-- =============================================================
-- Incidents (open SOC incidents, ranked by Model 3)
-- =============================================================

CREATE TABLE IF NOT EXISTS incidents (
    id                      UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    incident_ref            VARCHAR(20) NOT NULL UNIQUE,    -- e.g. INC-0847
    title                   VARCHAR(500),
    status                  VARCHAR(30) DEFAULT 'open',     -- open/investigating/closed
    threat_score            FLOAT DEFAULT 0,
    ioc_reputation_score    FLOAT DEFAULT 0,
    asset_criticality       INTEGER DEFAULT 5,
    is_lateral_movement     BOOLEAN DEFAULT FALSE,
    is_data_exfiltration    BOOLEAN DEFAULT FALSE,
    has_successful_login    BOOLEAN DEFAULT FALSE,
    cve_match_found         BOOLEAN DEFAULT FALSE,
    banking_sector_relevance BOOLEAN DEFAULT FALSE,
    related_campaign_size   INTEGER DEFAULT 1,
    cluster_id              INTEGER DEFAULT -1,
    mitre_tactic            VARCHAR(100),
    urgency_score           FLOAT DEFAULT 0,               -- unified threat score
    urgency_label           VARCHAR(20),
    top_reason              TEXT,
    first_event_at          TIMESTAMPTZ,
    last_event_at           TIMESTAMPTZ,
    created_at              TIMESTAMPTZ DEFAULT NOW(),
    updated_at              TIMESTAMPTZ DEFAULT NOW(),
    analyst_assigned        VARCHAR(100),
    wazuh_alert_ids         JSONB DEFAULT '[]',
    -- Scoring engine outputs
    score_components        JSONB,
    score_explanation       TEXT,
    alert_category          VARCHAR(50),
    -- LLM outputs
    llm_summary             TEXT,
    llm_actions             JSONB,
    llm_analyst_note        TEXT,
    llm_source              VARCHAR(50),
    -- MISP / feed enrichment
    misp_matched            BOOLEAN DEFAULT FALSE,
    misp_data               JSONB,
    blacklist_hits          JSONB,
    -- SOAR
    shuffle_triggered       BOOLEAN DEFAULT FALSE,
    shuffle_triggered_at    TIMESTAMP,
    -- Correlation keys (added for per-IP/event-type windowed grouping)
    source_ip               VARCHAR(45),
    event_type              VARCHAR(100)
);

-- Idempotent migrations for databases created before these columns existed
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS source_ip  VARCHAR(45);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS event_type VARCHAR(100);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status) WHERE status != 'closed';
CREATE INDEX IF NOT EXISTS idx_incidents_urgency ON incidents (urgency_score DESC) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_incidents_cluster ON incidents (cluster_id);
-- Covering index for the new correlation query
CREATE INDEX IF NOT EXISTS idx_incidents_correlation
    ON incidents (source_ip, event_type, created_at DESC)
    WHERE status != 'closed';


-- =============================================================
-- MISP IOC Cache
-- =============================================================

CREATE TABLE IF NOT EXISTS misp_ioc_cache (
    ioc_value   VARCHAR(255) PRIMARY KEY,
    ioc_type    VARCHAR(50),
    misp_data   JSONB,
    cached_at   TIMESTAMP DEFAULT NOW(),
    expires_at  TIMESTAMP
);


-- =============================================================
-- KPI Snapshots (time-series KPI storage)
-- =============================================================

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


-- =============================================================
-- Entity Behavioral Baselines (ML Model 4 cache)
-- =============================================================

CREATE TABLE IF NOT EXISTS entity_baselines (
    id                          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    entity_id                   VARCHAR(100) NOT NULL,
    entity_type                 VARCHAR(30) NOT NULL,  -- server/workstation/user
    baseline_period_start       TIMESTAMPTZ,
    baseline_period_end         TIMESTAMPTZ,
    login_attempts_per_day      FLOAT,
    failed_login_ratio          FLOAT,
    active_hours_entropy        FLOAT,
    distinct_src_countries      INTEGER,
    distinct_dst_ports          INTEGER,
    avg_session_bytes           FLOAT,
    off_hours_activity_ratio    FLOAT,
    lateral_movement_events     INTEGER,
    last_anomaly_score          FLOAT,
    is_currently_anomalous      BOOLEAN DEFAULT FALSE,
    last_scored_at              TIMESTAMPTZ,
    updated_at                  TIMESTAMPTZ DEFAULT NOW(),

    CONSTRAINT uq_entity_baseline UNIQUE (entity_id, entity_type)
);

CREATE INDEX IF NOT EXISTS idx_baselines_anomalous ON entity_baselines (is_currently_anomalous) WHERE is_currently_anomalous = TRUE;


-- =============================================================
-- ML Training Metadata
-- =============================================================

CREATE TABLE IF NOT EXISTS ml_training_runs (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    model_name      VARCHAR(100) NOT NULL,
    trained_at      TIMESTAMPTZ DEFAULT NOW(),
    n_samples       INTEGER,
    n_clusters      INTEGER,     -- for clusterer
    performance     JSONB,       -- {mae, r2, spearman_rho, etc.}
    model_path      TEXT,
    parameters      JSONB
);


-- =============================================================
-- Analyst Feedback (for Model 3 improvement loop)
-- =============================================================

CREATE TABLE IF NOT EXISTS analyst_feedback (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    incident_ref    VARCHAR(20) REFERENCES incidents(incident_ref),
    analyst         VARCHAR(100),
    action          VARCHAR(50),  -- escalated/closed/false_positive
    priority_label  VARCHAR(20),  -- analyst's assessment
    notes           TEXT,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);


-- =============================================================
-- Helper: updated_at auto-update trigger
-- =============================================================

CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DO $$
BEGIN
    FOR tbl IN SELECT unnest(ARRAY['tip_assets', 'incidents', 'entity_baselines']) LOOP
        EXECUTE format(
            'CREATE TRIGGER trg_updated_at_%1$s
             BEFORE UPDATE ON %1$s
             FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()',
            tbl
        );
    END LOOP;
EXCEPTION WHEN duplicate_object THEN
    NULL;  -- triggers already exist
END $$;


-- =============================================================
-- CTI Vulnerabilities (Part 3 — new tables)
-- =============================================================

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

-- Extend tip_assets for deep Wazuh scan data
ALTER TABLE tip_assets
  ADD COLUMN IF NOT EXISTS packages_deep    JSONB DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS os_info          JSONB DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS open_ports       JSONB DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS hotfixes         JSONB DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS last_deep_scan   TIMESTAMP,
  ADD COLUMN IF NOT EXISTS manual_entry     BOOLEAN DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS criticality_label VARCHAR(10) DEFAULT 'MEDIUM',
  ADD COLUMN IF NOT EXISTS asset_tags       JSONB DEFAULT '[]'::jsonb;
