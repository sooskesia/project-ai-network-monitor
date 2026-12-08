-- =====================================================================
-- CPSC 332 | AI Network Watcher | create.sql
-- MySQL 8.0.16+ (CHECK constraints are enforced from 8.0.16 on)
--
-- Creates the AI Network Watcher database: 12 entity tables from the
-- EER model, plus the DomainBlocklist table for the M:N relationship
-- between Domain and BlocklistSource, plus 2 views for derived
-- attributes.
--
-- Run order: create.sql -> insert.sql -> queries.sql
-- =====================================================================

CREATE DATABASE IF NOT EXISTS ai_network_watcher
    CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE ai_network_watcher;

-- Drop in reverse dependency order so the script can be re-run safely.
DROP VIEW  IF EXISTS DomainStatus;
DROP VIEW  IF EXISTS WindowTraffic;
DROP TABLE IF EXISTS UnusualISPAlert;
DROP TABLE IF EXISTS VolumeAnomalyAlert;
DROP TABLE IF EXISTS TrackerAlert;
DROP TABLE IF EXISTS Alert;
DROP TABLE IF EXISTS TrafficRecord;
DROP TABLE IF EXISTS DomainBlocklist;
DROP TABLE IF EXISTS BlocklistSource;
DROP TABLE IF EXISTS RemoteServer;
DROP TABLE IF EXISTS Domain;
DROP TABLE IF EXISTS Application;
DROP TABLE IF EXISTS AnalysisWindow;
DROP TABLE IF EXISTS AIModel;
DROP TABLE IF EXISTS CaptureSession;


-- ---------------------------------------------------------------------
-- 1. CaptureSession: one row per run of the monitor.
-- ---------------------------------------------------------------------
CREATE TABLE CaptureSession (
    session_id         INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    start_time         DATETIME      NOT NULL,
    end_time           DATETIME      NULL,          -- NULL while the session is running
    network_interface  VARCHAR(32)   NOT NULL,      -- e.g. wlp2s0, eth0
    hostname           VARCHAR(64)   NOT NULL,
    CONSTRAINT pk_capturesession PRIMARY KEY (session_id),
    CONSTRAINT ck_session_times  CHECK (end_time IS NULL OR end_time > start_time)
);


-- ---------------------------------------------------------------------
-- 2. AIModel: the local LLM that produced an analysis.
-- ---------------------------------------------------------------------
CREATE TABLE AIModel (
    model_id    SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
    model_name  VARCHAR(64)       NOT NULL,         -- e.g. qwen3
    version     VARCHAR(32)       NOT NULL,         -- e.g. 4b-instruct
    CONSTRAINT pk_aimodel PRIMARY KEY (model_id),
    CONSTRAINT uq_aimodel_name_version UNIQUE (model_name, version)   -- candidate key
);


-- ---------------------------------------------------------------------
-- 3. AnalysisWindow: WEAK entity owned by CaptureSession.
--    Identifying relationship CONTAINS (CaptureSession 1 : N AnalysisWindow).
--    PK = owner key session_id + partial key window_no.
--    total_bytes is a DERIVED attribute -> computed by view WindowTraffic.
-- ---------------------------------------------------------------------
CREATE TABLE AnalysisWindow (
    session_id  INT UNSIGNED       NOT NULL,
    window_no   SMALLINT UNSIGNED  NOT NULL,        -- partial key, 1, 2, 3, ... per session
    start_time  DATETIME           NOT NULL,
    end_time    DATETIME           NOT NULL,
    model_id    SMALLINT UNSIGNED  NULL,            -- NULL if the AI was offline for this window
    ai_summary  TEXT               NULL,
    CONSTRAINT pk_analysiswindow PRIMARY KEY (session_id, window_no),
    CONSTRAINT fk_window_session FOREIGN KEY (session_id)
        REFERENCES CaptureSession (session_id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_window_model FOREIGN KEY (model_id)
        REFERENCES AIModel (model_id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT ck_window_no    CHECK (window_no >= 1),
    CONSTRAINT ck_window_times CHECK (end_time > start_time)
);


-- ---------------------------------------------------------------------
-- 4. Application: a local process that generates outbound traffic.
-- ---------------------------------------------------------------------
CREATE TABLE Application (
    app_id        INT UNSIGNED NOT NULL AUTO_INCREMENT,
    process_name  VARCHAR(64)  NOT NULL,
    CONSTRAINT pk_application PRIMARY KEY (app_id),
    CONSTRAINT uq_application_name UNIQUE (process_name)          -- candidate key
);


-- ---------------------------------------------------------------------
-- 5. Domain: a remote host name observed in TLS SNI or a DNS query.
--    is_blocklisted is a DERIVED attribute -> computed by view DomainStatus.
-- ---------------------------------------------------------------------
CREATE TABLE Domain (
    domain_id     INT UNSIGNED       NOT NULL AUTO_INCREMENT,
    domain_name   VARCHAR(253)       NOT NULL,       -- 253 = max DNS name length
    observed_via  ENUM('SNI','DNS')  NULL,           -- how it was first seen in traffic;
                                                     -- NULL = known only from a blocklist
    CONSTRAINT pk_domain PRIMARY KEY (domain_id),
    CONSTRAINT uq_domain_name UNIQUE (domain_name)                -- candidate key
);


-- ---------------------------------------------------------------------
-- 6. RemoteServer: a remote IP address with GeoIP enrichment.
-- ---------------------------------------------------------------------
CREATE TABLE RemoteServer (
    server_id   INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    ip_address  VARCHAR(45)   NOT NULL,              -- 45 chars fits IPv6
    country     CHAR(2)       NULL,                  -- ISO 3166-1 alpha-2; NULL if lookup failed
    city        VARCHAR(64)   NULL,
    isp         VARCHAR(100)  NULL,
    CONSTRAINT pk_remoteserver PRIMARY KEY (server_id),
    CONSTRAINT uq_server_ip UNIQUE (ip_address),                  -- candidate key
    CONSTRAINT ck_server_country CHECK (country IS NULL OR country REGEXP '^[A-Z]{2}$')
);


-- ---------------------------------------------------------------------
-- 7. BlocklistSource: a downloaded list of known tracking/ad/malware domains.
-- ---------------------------------------------------------------------
CREATE TABLE BlocklistSource (
    source_id        SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
    name             VARCHAR(100)      NOT NULL,
    category         ENUM('tracking','telemetry','advertising','malware') NOT NULL,
    url              VARCHAR(255)      NOT NULL,
    last_downloaded  DATETIME          NOT NULL,
    CONSTRAINT pk_blocklistsource PRIMARY KEY (source_id),
    CONSTRAINT uq_blocklist_name UNIQUE (name)                    -- candidate key
);


-- ---------------------------------------------------------------------
-- M:N relationship LISTED_ON (Domain M : N BlocklistSource).
-- ---------------------------------------------------------------------
CREATE TABLE DomainBlocklist (
    domain_id   INT UNSIGNED      NOT NULL,
    source_id   SMALLINT UNSIGNED NOT NULL,
    date_added  DATE              NOT NULL,          -- relationship attribute
    CONSTRAINT pk_domainblocklist PRIMARY KEY (domain_id, source_id),
    CONSTRAINT fk_db_domain FOREIGN KEY (domain_id)
        REFERENCES Domain (domain_id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_db_source FOREIGN KEY (source_id)
        REFERENCES BlocklistSource (source_id)
        ON DELETE CASCADE ON UPDATE CASCADE
);


-- ---------------------------------------------------------------------
-- 8. TrafficRecord: aggregated outbound traffic in one window for one
--    (application, domain, server) combination.
--    Relationships: RECORDED_IN (AnalysisWindow 1:N), GENERATED_BY
--    (Application 1:N), SENT_TO_DOMAIN (Domain 1:N), SENT_TO_SERVER
--    (RemoteServer 1:N).
--    domain_id is NULL when only an IP was seen; server_id is NULL when
--    only a domain was seen. At least one of the two must be known.
-- ---------------------------------------------------------------------
CREATE TABLE TrafficRecord (
    record_id     BIGINT UNSIGNED    NOT NULL AUTO_INCREMENT,
    session_id    INT UNSIGNED       NOT NULL,
    window_no     SMALLINT UNSIGNED  NOT NULL,
    app_id        INT UNSIGNED       NOT NULL,
    domain_id     INT UNSIGNED       NULL,
    server_id     INT UNSIGNED       NULL,
    bytes_sent    BIGINT UNSIGNED    NOT NULL,
    packet_count  INT UNSIGNED       NULL,          -- NULL for data from the v1 text logs
    first_seen    DATETIME           NULL,          -- NULL for data from the v1 text logs
    CONSTRAINT pk_trafficrecord PRIMARY KEY (record_id),
    CONSTRAINT uq_traffic_natural UNIQUE (session_id, window_no, app_id, domain_id, server_id),
    CONSTRAINT fk_traffic_window FOREIGN KEY (session_id, window_no)
        REFERENCES AnalysisWindow (session_id, window_no)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_traffic_app FOREIGN KEY (app_id)
        REFERENCES Application (app_id),            -- RESTRICT: shared record
    CONSTRAINT fk_traffic_domain FOREIGN KEY (domain_id)
        REFERENCES Domain (domain_id),              -- RESTRICT: shared record
    CONSTRAINT fk_traffic_server FOREIGN KEY (server_id)
        REFERENCES RemoteServer (server_id),        -- RESTRICT: shared record
    CONSTRAINT ck_traffic_bytes   CHECK (bytes_sent > 0),
    CONSTRAINT ck_traffic_packets CHECK (packet_count IS NULL OR packet_count > 0),
    CONSTRAINT ck_traffic_target  CHECK (domain_id IS NOT NULL OR server_id IS NOT NULL)
);

CREATE INDEX idx_traffic_domain ON TrafficRecord (domain_id);
CREATE INDEX idx_traffic_server ON TrafficRecord (server_id);
CREATE INDEX idx_traffic_app    ON TrafficRecord (app_id);


-- ---------------------------------------------------------------------
-- 9. Alert: SUPERCLASS. Relationship RAISED_IN (AnalysisWindow 1:N Alert).
--    Specialization {TrackerAlert, VolumeAnomalyAlert, UnusualISPAlert}
--    is TOTAL and DISJOINT. alert_type is the defining attribute.
--    Disjointness is enforced: each subclass carries alert_type, which must
--    equal its own type (CHECK) and must match the parent row (composite FK).
--    (MySQL forbids ON UPDATE CASCADE on a column used in a CHECK, so the
--    subclass FKs cascade on delete only; alert_id is never updated.)
-- ---------------------------------------------------------------------
CREATE TABLE Alert (
    alert_id    INT UNSIGNED       NOT NULL AUTO_INCREMENT,
    session_id  INT UNSIGNED       NOT NULL,
    window_no   SMALLINT UNSIGNED  NOT NULL,
    alert_type  ENUM('TRACKER','VOLUME','ISP') NOT NULL,
    severity    ENUM('low','medium','high')    NOT NULL,
    description VARCHAR(255)       NOT NULL,
    raised_at   DATETIME           NOT NULL,
    CONSTRAINT pk_alert PRIMARY KEY (alert_id),
    CONSTRAINT uq_alert_id_type UNIQUE (alert_id, alert_type),     -- target of subclass FKs
    CONSTRAINT fk_alert_window FOREIGN KEY (session_id, window_no)
        REFERENCES AnalysisWindow (session_id, window_no)
        ON DELETE CASCADE ON UPDATE CASCADE
);


-- 10. TrackerAlert: traffic to a blocklisted domain.
--     Relationship FLAGS_DOMAIN (Domain 1:N TrackerAlert).
CREATE TABLE TrackerAlert (
    alert_id    INT UNSIGNED NOT NULL,
    alert_type  ENUM('TRACKER','VOLUME','ISP') NOT NULL DEFAULT 'TRACKER',
    domain_id   INT UNSIGNED NOT NULL,
    CONSTRAINT pk_trackeralert PRIMARY KEY (alert_id),
    CONSTRAINT fk_tracker_alert FOREIGN KEY (alert_id, alert_type)
        REFERENCES Alert (alert_id, alert_type)
        ON DELETE CASCADE,
    CONSTRAINT fk_tracker_domain FOREIGN KEY (domain_id)
        REFERENCES Domain (domain_id),
    CONSTRAINT ck_tracker_type CHECK (alert_type = 'TRACKER')
);


-- 11. VolumeAnomalyAlert: a window whose traffic exceeded a threshold.
CREATE TABLE VolumeAnomalyAlert (
    alert_id         INT UNSIGNED    NOT NULL,
    alert_type       ENUM('TRACKER','VOLUME','ISP') NOT NULL DEFAULT 'VOLUME',
    observed_bytes   BIGINT UNSIGNED NOT NULL,
    threshold_bytes  BIGINT UNSIGNED NOT NULL,
    CONSTRAINT pk_volumealert PRIMARY KEY (alert_id),
    CONSTRAINT fk_volume_alert FOREIGN KEY (alert_id, alert_type)
        REFERENCES Alert (alert_id, alert_type)
        ON DELETE CASCADE,
    CONSTRAINT ck_volume_type   CHECK (alert_type = 'VOLUME'),
    CONSTRAINT ck_volume_values CHECK (observed_bytes > threshold_bytes)
);


-- 12. UnusualISPAlert: traffic to a server in an unexpected country/ISP.
--     Relationship FLAGS_SERVER (RemoteServer 1:N UnusualISPAlert).
--     Country and ISP are read from RemoteServer (not copied here, to stay in 3NF).
CREATE TABLE UnusualISPAlert (
    alert_id    INT UNSIGNED NOT NULL,
    alert_type  ENUM('TRACKER','VOLUME','ISP') NOT NULL DEFAULT 'ISP',
    server_id   INT UNSIGNED NOT NULL,
    CONSTRAINT pk_ispalert PRIMARY KEY (alert_id),
    CONSTRAINT fk_isp_alert FOREIGN KEY (alert_id, alert_type)
        REFERENCES Alert (alert_id, alert_type)
        ON DELETE CASCADE,
    CONSTRAINT fk_isp_server FOREIGN KEY (server_id)
        REFERENCES RemoteServer (server_id),
    CONSTRAINT ck_isp_type CHECK (alert_type = 'ISP')
);


-- ---------------------------------------------------------------------
-- Views for DERIVED attributes (not stored, so they can never go stale).
-- ---------------------------------------------------------------------

-- AnalysisWindow.total_bytes
CREATE VIEW WindowTraffic AS
SELECT w.session_id,
       w.window_no,
       w.start_time,
       w.end_time,
       COALESCE(SUM(t.bytes_sent), 0) AS total_bytes
FROM AnalysisWindow AS w
LEFT JOIN TrafficRecord AS t
       ON t.session_id = w.session_id AND t.window_no = w.window_no
GROUP BY w.session_id, w.window_no, w.start_time, w.end_time;

-- Domain.is_blocklisted
CREATE VIEW DomainStatus AS
SELECT d.domain_id,
       d.domain_name,
       EXISTS (SELECT 1 FROM DomainBlocklist AS db
               WHERE db.domain_id = d.domain_id) AS is_blocklisted
FROM Domain AS d;
