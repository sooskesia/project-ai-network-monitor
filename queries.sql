-- =====================================================================
-- CPSC 332 | AI Network Watcher | queries.sql
-- MySQL 8.0+. Run after create.sql and insert.sql.
--
-- Each block is labeled with the functional requirement (FR) / use case
-- it implements, matching the Requirements Specification in the report.
--   FR1-FR8  : read-only queries (FR1-FR4 written by Daniel Salaita)
--   FR9-FR11 : modifications (FR11 runs inside a transaction and is
--              rolled back, so the script can be re-run on the same data)
-- =====================================================================

USE ai_network_watcher;


-- =====================================================================
-- FR1 - Top destinations
-- Use case: for a given session, list the ten domains that received the
-- most bytes, with the responsible application and destination country.
-- Parameter: target_session_id (session 3 has full domain data).
-- (Author: Daniel Salaita. Server join changed to LEFT JOIN because a
--  domain-only record may have no server.)
-- =====================================================================
WITH parameters AS (
    SELECT 3 AS target_session_id
),
top_domains AS (
    SELECT t.domain_id, SUM(t.bytes_sent) AS domain_total_bytes
    FROM TrafficRecord AS t
    JOIN parameters AS p ON p.target_session_id = t.session_id
    WHERE t.domain_id IS NOT NULL
    GROUP BY t.domain_id
    ORDER BY domain_total_bytes DESC, t.domain_id
    LIMIT 10
)
SELECT d.domain_name, td.domain_total_bytes, a.process_name,
       s.country AS destination_country,
       SUM(t.bytes_sent) AS application_country_bytes
FROM top_domains AS td
JOIN Domain AS d ON d.domain_id = td.domain_id
JOIN TrafficRecord AS t ON t.domain_id = td.domain_id
JOIN parameters AS p ON p.target_session_id = t.session_id
JOIN Application AS a ON a.app_id = t.app_id
LEFT JOIN RemoteServer AS s ON s.server_id = t.server_id
GROUP BY td.domain_id, d.domain_name, td.domain_total_bytes,
         a.app_id, a.process_name, s.country
ORDER BY td.domain_total_bytes DESC, td.domain_id,
         application_country_bytes DESC, a.app_id, s.country;


-- =====================================================================
-- FR2 - Tracker exposure by application
-- Use case: for every application, report how many distinct blocklisted
-- domains it contacted and the total bytes sent to them, most to least.
-- (Author: Daniel Salaita)
-- =====================================================================
WITH tracker_traffic AS (
    SELECT t.app_id, t.domain_id, t.bytes_sent
    FROM TrafficRecord AS t
    WHERE EXISTS (
        SELECT 1
        FROM DomainBlocklist AS db
        WHERE db.domain_id = t.domain_id
    )
)
SELECT a.app_id, a.process_name, COUNT(DISTINCT t.domain_id) AS tracker_domains,
       COALESCE(SUM(t.bytes_sent), 0) AS tracker_bytes
FROM Application AS a
LEFT JOIN tracker_traffic AS t ON t.app_id = a.app_id
GROUP BY a.app_id, a.process_name
ORDER BY tracker_domains DESC, tracker_bytes DESC, a.app_id;


-- =====================================================================
-- FR3 - Window audit report
-- Use case: for a given session, list each analysis window with its AI
-- model, its summary, and the number of alerts of each type.
-- Parameter: target_session_id.
-- (Author: Daniel Salaita)
-- =====================================================================
WITH parameters AS (
    SELECT 3 AS target_session_id
),
alert_counts AS (
    SELECT al.session_id, al.window_no,
           COUNT(ta.alert_id) AS tracker_alerts,
           COUNT(va.alert_id) AS volume_alerts,
           COUNT(ua.alert_id) AS unusual_isp_alerts
    FROM Alert AS al
    JOIN parameters AS p ON p.target_session_id = al.session_id
    LEFT JOIN TrackerAlert AS ta ON ta.alert_id = al.alert_id
    LEFT JOIN VolumeAnomalyAlert AS va ON va.alert_id = al.alert_id
    LEFT JOIN UnusualISPAlert AS ua ON ua.alert_id = al.alert_id
    GROUP BY al.session_id, al.window_no
)
SELECT w.session_id, w.window_no, m.model_name, m.version AS model_version,
       w.ai_summary, COALESCE(ac.tracker_alerts, 0) AS tracker_alerts,
       COALESCE(ac.volume_alerts, 0) AS volume_alerts,
       COALESCE(ac.unusual_isp_alerts, 0) AS unusual_isp_alerts
FROM AnalysisWindow AS w
JOIN parameters AS p ON p.target_session_id = w.session_id
LEFT JOIN AIModel AS m ON m.model_id = w.model_id
LEFT JOIN alert_counts AS ac
       ON ac.session_id = w.session_id AND ac.window_no = w.window_no
ORDER BY w.window_no;


-- =====================================================================
-- FR4 - Unexpected geography
-- Use case: find remote servers located outside a configurable list of
-- expected countries, with the applications that contacted them.
-- Parameter: expected_countries (ISO codes, here US and CA).
-- (Author: Daniel Salaita)
-- =====================================================================
WITH expected_countries AS (
    SELECT 'US' AS country
    UNION ALL
    SELECT 'CA'
)
SELECT DISTINCT s.server_id, s.ip_address, s.country, a.app_id, a.process_name
FROM TrafficRecord AS t
JOIN RemoteServer AS s ON s.server_id = t.server_id
JOIN Application AS a ON a.app_id = t.app_id
WHERE s.country IS NOT NULL
  AND NOT EXISTS (
      SELECT 1
      FROM expected_countries AS ec
      WHERE ec.country = s.country
  )
ORDER BY s.country, s.server_id, a.app_id;


-- =====================================================================
-- FR5 - Multi-category trackers
-- Use case: find domains that appear on blocklists of more than one
-- category, and the applications that contacted them.
-- =====================================================================
SELECT d.domain_name,
       COUNT(DISTINCT bs.category)                         AS category_count,
       GROUP_CONCAT(DISTINCT bs.category ORDER BY bs.category SEPARATOR ', ')
                                                           AS categories,
       GROUP_CONCAT(DISTINCT a.process_name ORDER BY a.process_name SEPARATOR ', ')
                                                           AS contacted_by
FROM Domain AS d
JOIN DomainBlocklist AS db ON db.domain_id = d.domain_id
JOIN BlocklistSource AS bs ON bs.source_id = db.source_id
LEFT JOIN TrafficRecord AS t ON t.domain_id = d.domain_id
LEFT JOIN Application  AS a ON a.app_id    = t.app_id
GROUP BY d.domain_id, d.domain_name
HAVING COUNT(DISTINCT bs.category) > 1
ORDER BY category_count DESC, d.domain_name;


-- =====================================================================
-- FR6 - Volume spikes
-- Use case: for each session, find windows whose total traffic exceeds
-- twice the session's average window traffic.
-- Uses the WindowTraffic view (derived attribute total_bytes) and a
-- correlated nested query for the per-session average.
-- =====================================================================
SELECT wt.session_id,
       wt.window_no,
       wt.start_time,
       wt.total_bytes,
       ROUND((SELECT AVG(w2.total_bytes)
              FROM WindowTraffic AS w2
              WHERE w2.session_id = wt.session_id)) AS session_avg_bytes
FROM WindowTraffic AS wt
WHERE wt.total_bytes > 2 * (SELECT AVG(w2.total_bytes)
                            FROM WindowTraffic AS w2
                            WHERE w2.session_id = wt.session_id)
ORDER BY wt.session_id, wt.window_no;


-- =====================================================================
-- FR7 - Silent applications
-- Use case: list applications that never contacted any blocklisted
-- domain in any session (nested query with NOT EXISTS).
-- =====================================================================
SELECT a.app_id, a.process_name
FROM Application AS a
WHERE NOT EXISTS (
    SELECT 1
    FROM TrafficRecord AS t
    JOIN DomainBlocklist AS db ON db.domain_id = t.domain_id
    WHERE t.app_id = a.app_id
)
ORDER BY a.process_name;


-- =====================================================================
-- FR8 - Session comparison
-- Use case: for each session, report its duration, number of windows,
-- total bytes, and number of alerts.
-- Scalar subqueries keep the three counts independent (no join fan-out).
-- =====================================================================
SELECT cs.session_id,
       cs.start_time,
       cs.end_time,
       SEC_TO_TIME(TIMESTAMPDIFF(SECOND, cs.start_time, cs.end_time)) AS duration,
       (SELECT COUNT(*) FROM AnalysisWindow AS w
         WHERE w.session_id = cs.session_id)                          AS windows,
       (SELECT COALESCE(SUM(t.bytes_sent), 0) FROM TrafficRecord AS t
         WHERE t.session_id = cs.session_id)                          AS total_bytes,
       (SELECT COUNT(*) FROM Alert AS al
         WHERE al.session_id = cs.session_id)                         AS alerts
FROM CaptureSession AS cs
ORDER BY cs.start_time;


-- =====================================================================
-- FR9 - Blocklist refresh (modification)
-- Use case: when a blocklist is re-downloaded, update its last-downloaded
-- date and insert any new domain-to-blocklist associations without
-- creating duplicate domains.
-- The downloaded list is loaded into a temporary staging table first.
-- =====================================================================
DROP TEMPORARY TABLE IF EXISTS BlocklistStaging;
CREATE TEMPORARY TABLE BlocklistStaging (
    domain_name VARCHAR(253) NOT NULL PRIMARY KEY
);

-- Sample of the re-downloaded StevenBlack list: two domains already known
-- (one already linked to this list), plus two new ones.
INSERT INTO BlocklistStaging (domain_name) VALUES
    ('www.google-analytics.com'),      -- already in Domain and already on this list
    ('bat.bing.com'),                  -- already in Domain, on EasyPrivacy only
    ('static.ads-twitter.com'),        -- new domain
    ('analytics.tiktok.com');          -- new domain

-- Step 1: record the refresh time.
UPDATE BlocklistSource
SET last_downloaded = NOW()
WHERE name = 'StevenBlack Unified Hosts';

-- Step 2: add domains not seen before (observed_via stays NULL: known only
-- from the blocklist). NOT EXISTS prevents duplicate domains.
INSERT INTO Domain (domain_name, observed_via)
SELECT s.domain_name, NULL
FROM BlocklistStaging AS s
WHERE NOT EXISTS (SELECT 1 FROM Domain AS d WHERE d.domain_name = s.domain_name);

-- Step 3: link every staged domain to the list, skipping existing links.
INSERT INTO DomainBlocklist (domain_id, source_id, date_added)
SELECT d.domain_id, bs.source_id, CURDATE()
FROM BlocklistStaging AS s
JOIN Domain AS d           ON d.domain_name = s.domain_name
JOIN BlocklistSource AS bs ON bs.name = 'StevenBlack Unified Hosts'
WHERE NOT EXISTS (SELECT 1 FROM DomainBlocklist AS db
                  WHERE db.domain_id = d.domain_id AND db.source_id = bs.source_id);

-- Verify: the refreshed list's domains and when each was added.
SELECT bs.name, bs.last_downloaded, d.domain_name, d.observed_via, db.date_added
FROM BlocklistSource AS bs
JOIN DomainBlocklist AS db ON db.source_id = bs.source_id
JOIN Domain AS d           ON d.domain_id = db.domain_id
WHERE bs.name = 'StevenBlack Unified Hosts'
  AND d.domain_name IN (SELECT domain_name FROM BlocklistStaging)
ORDER BY d.domain_name;

DROP TEMPORARY TABLE BlocklistStaging;


-- =====================================================================
-- FR10 - Alert generation (modification)
-- Use case: for every traffic record in a chosen window that targets a
-- blocklisted domain and has no tracker alert yet, insert a TrackerAlert
-- together with its parent Alert row.
-- Parameters: @sid, @wno (session 3, window 6 has no alerts yet).
-- A temporary table assigns the new alert_ids so the superclass and
-- subclass rows can be inserted with matching keys. Re-running inserts
-- nothing, because already-alerted records are skipped.
-- =====================================================================
SET @sid = 3, @wno = 6;

DROP TEMPORARY TABLE IF EXISTS NewTrackerAlert;
CREATE TEMPORARY TABLE NewTrackerAlert AS
SELECT (SELECT COALESCE(MAX(alert_id), 0) FROM Alert)
         + ROW_NUMBER() OVER (ORDER BY t.record_id)        AS alert_id,
       t.domain_id,
       CASE WHEN (SELECT COUNT(*) FROM DomainBlocklist AS db
                  WHERE db.domain_id = t.domain_id) > 1
            THEN 'high' ELSE 'medium' END                   AS severity,
       CONCAT(a.process_name, ' sent data to blocklisted ', d.domain_name)
                                                            AS description,
       w.end_time                                           AS raised_at
FROM TrafficRecord AS t
JOIN AnalysisWindow AS w ON w.session_id = t.session_id AND w.window_no = t.window_no
JOIN Application AS a    ON a.app_id = t.app_id
JOIN Domain AS d         ON d.domain_id = t.domain_id
WHERE t.session_id = @sid
  AND t.window_no  = @wno
  AND EXISTS (SELECT 1 FROM DomainBlocklist AS db WHERE db.domain_id = t.domain_id)
  AND NOT EXISTS (SELECT 1
                  FROM Alert AS al
                  JOIN TrackerAlert AS ta ON ta.alert_id = al.alert_id
                  WHERE al.session_id = t.session_id
                    AND al.window_no  = t.window_no
                    AND ta.domain_id  = t.domain_id);

INSERT INTO Alert (alert_id, session_id, window_no, alert_type, severity, description, raised_at)
SELECT alert_id, @sid, @wno, 'TRACKER', severity, description, raised_at
FROM NewTrackerAlert;

INSERT INTO TrackerAlert (alert_id, domain_id)
SELECT alert_id, domain_id
FROM NewTrackerAlert;

DROP TEMPORARY TABLE NewTrackerAlert;

-- Verify: tracker alerts now recorded for the chosen window.
SELECT al.alert_id, al.severity, al.description, d.domain_name, al.raised_at
FROM Alert AS al
JOIN TrackerAlert AS ta ON ta.alert_id = al.alert_id
JOIN Domain AS d        ON d.domain_id = ta.domain_id
WHERE al.session_id = @sid AND al.window_no = @wno
ORDER BY al.alert_id;


-- =====================================================================
-- FR11 - Session purge (modification)
-- Use case: delete all sessions older than a given date together with
-- their windows, traffic records and alerts, while keeping the shared
-- Application, Domain and RemoteServer records.
-- Parameter: @cutoff. The ON DELETE CASCADE chain
-- CaptureSession -> AnalysisWindow -> TrafficRecord / Alert -> subclasses
-- removes the dependent rows; shared tables have no cascade from
-- TrafficRecord, so they are untouched.
-- Runs in a transaction and is ROLLED BACK so the demo data stays intact;
-- replace ROLLBACK with COMMIT to make the purge permanent.
-- =====================================================================
SET @cutoff = '2026-12-01 00:00:00';

START TRANSACTION;

-- Before
SELECT 'before' AS stage,
       (SELECT COUNT(*) FROM CaptureSession) AS sessions,
       (SELECT COUNT(*) FROM AnalysisWindow) AS windows,
       (SELECT COUNT(*) FROM TrafficRecord)  AS traffic_records,
       (SELECT COUNT(*) FROM Alert)          AS alerts,
       (SELECT COUNT(*) FROM TrackerAlert)   AS tracker_alerts,
       (SELECT COUNT(*) FROM Application)    AS applications,
       (SELECT COUNT(*) FROM Domain)         AS domains,
       (SELECT COUNT(*) FROM RemoteServer)   AS servers;

DELETE FROM CaptureSession
WHERE start_time < @cutoff;

-- After: session 4 and everything that depends on it is gone;
-- applications, domains and servers are unchanged.
SELECT 'after' AS stage,
       (SELECT COUNT(*) FROM CaptureSession) AS sessions,
       (SELECT COUNT(*) FROM AnalysisWindow) AS windows,
       (SELECT COUNT(*) FROM TrafficRecord)  AS traffic_records,
       (SELECT COUNT(*) FROM Alert)          AS alerts,
       (SELECT COUNT(*) FROM TrackerAlert)   AS tracker_alerts,
       (SELECT COUNT(*) FROM Application)    AS applications,
       (SELECT COUNT(*) FROM Domain)         AS domains,
       (SELECT COUNT(*) FROM RemoteServer)   AS servers;

ROLLBACK;
