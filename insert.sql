-- =====================================================================
-- CPSC 332 | AI Network Watcher | insert.sql
-- Populates the database created by create.sql. Run once, after create.sql.
--
-- DATA SOURCES
--  * Sessions 1-2: REAL data, parsed from the application's v1 text logs
--    (run 1 'clicking all ads' and run 2 'with ad blocker', 2026-12-03).
--    Byte counts are the logged KB values x 1024. Window end_time is the
--    time each report was written; window 1 is assumed to start 60 s earlier.
--    The v1 app did not record the sending process, so those rows use the
--    'unattributed' application. Server ISPs come from public WHOIS
--    registration of each address; city was not looked up (NULL).
--    4 rows for 192.168.1.191 (the monitored laptop itself: inbound
--    traffic the v1 sniffer miscounted as outbound) were excluded.
--    v1 ICMP artifact: session 1 window 3: '172.64.41.4,192.168.1.191' (7.64 KB) merged into 172.64.41.4.
--    v1 ICMP artifact: session 1 window 3: '142.251.152.120,192.168.1.191' (4.6 KB) merged into 142.251.152.120.
--  * Sessions 3-4: ILLUSTRATIVE sample data written to exercise the
--    features the v1 logs could not capture (process names, domains,
--    blocklist matches, GeoIP, alerts). Blocklist memberships are samples.
-- =====================================================================

USE ai_network_watcher;

-- AI models
INSERT INTO AIModel (model_id, model_name, version) VALUES
    (1, 'qwen3', '4b-instruct'),
    (2, 'llama3', '8b');

-- Capture sessions (1-2 real, 3-4 illustrative)
INSERT INTO CaptureSession (session_id, start_time, end_time, network_interface, hostname) VALUES
    (1, '2026-12-03 15:14:35', '2026-12-03 15:22:11', 'wlp0s20f3', 'dev-laptop'),
    (2, '2026-12-03 15:28:03', '2026-12-03 15:29:03', 'wlp0s20f3', 'dev-laptop'),
    (3, '2026-12-07 19:00:00', '2026-12-07 19:06:05', 'wlp0s20f3', 'dev-laptop'),
    (4, '2026-11-20 21:30:00', '2026-11-20 21:32:04', 'wlp0s20f3', 'dev-laptop');

-- Analysis windows (weak entity: PK = session_id + window_no)
INSERT INTO AnalysisWindow (session_id, window_no, start_time, end_time, model_id, ai_summary) VALUES
    (1, 1, '2026-12-03 15:14:35', '2026-12-03 15:15:35', 1, 'Labeled 173.194.26.201, 140.82.114.22, 35.186.224.31, 185.199.108.133, 142.251.156.4 and 151.101.129.91 as ad trackers or data brokers from IP reputation guesses; flagged camo.githubusercontent.com; recommended blocking all flagged destinations.'),
    (1, 2, '2026-12-03 15:15:35', '2026-12-03 15:18:53', 1, 'Named 74.125.166.17, 173.194.26.201 and 142.251.156.4 the top 3 offenders as Google ad and analytics infrastructure; rated all Google 142.251.x.x addresses medium to critical; recommended blocking Google analytics IPs.'),
    (1, 3, '2026-12-03 15:18:53', '2026-12-03 15:22:11', 1, 'Flagged 192.168.1.191 (the local host) for possible data exfiltration; rated 173.194.26.201, 142.251.154.7, 142.251.152.120 and ssl.gstatic.com as ad trackers; called 35.186.224.31 a data broker; recommended isolating the local device.'),
    (2, 1, '2026-12-03 15:28:03', '2026-12-03 15:29:03', 1, 'Rated 104.18.94.41, 142.251.150.119 and 142.251.153.119 high risk as data broker and Google ad or analytics infrastructure; rated 173.194.26.201 low risk as a CDN; recommended blocking the high-risk IPs.'),
    (3, 1, '2026-12-07 19:00:00', '2026-12-07 19:01:00', 1, 'Firefox contacted Google Analytics and DoubleClick (both blocklisted); Spotify and Slack traffic normal.'),
    (3, 2, '2026-12-07 19:01:00', '2026-12-07 19:02:00', 1, 'Facebook tracking pixel (connect.facebook.net) contacted via a server in Ireland; VS Code telemetry observed.'),
    (3, 3, '2026-12-07 19:02:00', '2026-12-07 19:03:00', 1, 'Firefox and VS Code telemetry endpoints contacted; Microsoft telemetry server located in Ireland.'),
    (3, 4, '2026-12-07 19:03:00', '2026-12-07 19:04:00', 1, 'Very large upload by git to github.com (about 50 MB), likely a repository push; flagged as a volume anomaly.'),
    (3, 5, '2026-12-07 19:04:00', '2026-12-07 19:05:00', 1, 'Affiliate tracker tracking.prf.hn contacted via a UK server; Ubuntu crash reporter sent a report.'),
    (3, 6, '2026-12-07 19:05:00', '2026-12-07 19:06:00', 1, 'Ad exchange ib.adnxs.com (Netherlands), Bing tracking and Sentry error telemetry observed.'),
    (4, 1, '2026-11-20 21:30:00', '2026-11-20 21:31:00', 2, 'Google Analytics contacted by Firefox; otherwise ordinary video streaming.'),
    (4, 2, '2026-11-20 21:31:00', '2026-11-20 21:32:00', 2, 'Only YouTube streaming traffic; no trackers observed.');

-- Applications (app 1 = traffic from v1 logs, which recorded no process)
INSERT INTO Application (app_id, process_name) VALUES
    (1, 'unattributed'),
    (2, 'firefox'),
    (3, 'spotify'),
    (4, 'code'),
    (5, 'slack'),
    (6, 'discord'),
    (7, 'whoopsie'),
    (8, 'snapd'),
    (9, 'git'),
    (10, 'ollama');

-- Domains (1-3 from the real logs, the rest illustrative)
INSERT INTO Domain (domain_id, domain_name, observed_via) VALUES
    (1, 'camo.githubusercontent.com', 'SNI'),
    (2, 'mozilla.cloudflare-dns.com', 'SNI'),
    (3, 'ssl.gstatic.com', 'SNI'),
    (4, 'www.google-analytics.com', 'SNI'),
    (5, 'googleads.g.doubleclick.net', 'SNI'),
    (6, 'pagead2.googlesyndication.com', 'SNI'),
    (7, 'adservice.google.com', 'DNS'),
    (8, 'connect.facebook.net', 'SNI'),
    (9, 'bat.bing.com', 'SNI'),
    (10, 'tracking.prf.hn', 'SNI'),
    (11, 'ib.adnxs.com', 'SNI'),
    (12, 'c.amazon-adsystem.com', 'DNS'),
    (13, 'incoming.telemetry.mozilla.org', 'SNI'),
    (14, 'mobile.events.data.microsoft.com', 'SNI'),
    (15, 'sentry.io', 'SNI'),
    (16, 'daisy.ubuntu.com', 'DNS'),
    (17, 'www.youtube.com', 'SNI'),
    (18, 'github.com', 'SNI'),
    (19, 'api.spotify.com', 'SNI'),
    (20, 'spclient.wg.spotify.com', 'SNI'),
    (21, 'api.snapcraft.io', 'DNS'),
    (22, 'slack.com', 'SNI'),
    (23, 'discord.com', 'SNI'),
    (24, 'registry.ollama.ai', 'SNI');

-- Remote servers (1-35 from the real logs, the rest illustrative)
INSERT INTO RemoteServer (server_id, ip_address, country, city, isp) VALUES
    (1, '173.194.26.201', 'US', NULL, 'Google LLC'),
    (2, '140.82.114.22', 'US', NULL, 'GitHub, Inc.'),
    (3, '35.186.224.31', 'US', NULL, 'Google LLC'),
    (4, '185.199.108.133', 'US', NULL, 'GitHub, Inc.'),
    (5, '142.251.156.4', 'US', NULL, 'Google LLC'),
    (6, '151.101.129.91', 'US', NULL, 'Fastly, Inc.'),
    (7, '160.79.104.10', 'US', NULL, 'Anthropic, PBC'),
    (8, '185.199.110.133', 'US', NULL, 'GitHub, Inc.'),
    (9, '172.182.252.137', 'US', NULL, 'Microsoft Corporation'),
    (10, '20.172.24.160', 'US', NULL, 'Microsoft Corporation'),
    (11, '185.199.109.215', 'US', NULL, 'GitHub, Inc.'),
    (12, '172.64.41.4', 'US', NULL, 'Cloudflare, Inc.'),
    (13, '35.186.224.24', 'US', NULL, 'Google LLC'),
    (14, '74.125.166.17', 'US', NULL, 'Google LLC'),
    (15, '142.251.41.1', 'US', NULL, 'Google LLC'),
    (16, '209.85.165.105', 'US', NULL, 'Google LLC'),
    (17, '142.251.154.7', 'US', NULL, 'Google LLC'),
    (18, '142.251.34.78', 'US', NULL, 'Google LLC'),
    (19, '142.251.155.155', 'US', NULL, 'Google LLC'),
    (20, '142.251.147.6', 'US', NULL, 'Google LLC'),
    (21, '142.251.214.110', 'US', NULL, 'Google LLC'),
    (22, '142.251.152.120', 'US', NULL, 'Google LLC'),
    (23, '142.251.34.74', 'US', NULL, 'Google LLC'),
    (24, '172.217.75.18', 'US', NULL, 'Google LLC'),
    (25, '142.251.40.106', 'US', NULL, 'Google LLC'),
    (26, '142.251.215.165', 'US', NULL, 'Google LLC'),
    (27, '142.251.150.119', 'US', NULL, 'Google LLC'),
    (28, '104.18.94.41', 'US', NULL, 'Cloudflare, Inc.'),
    (29, '142.251.153.119', 'US', NULL, 'Google LLC'),
    (30, '142.251.150.4', 'US', NULL, 'Google LLC'),
    (31, '104.19.234.32', 'US', NULL, 'Cloudflare, Inc.'),
    (32, '142.251.151.120', 'US', NULL, 'Google LLC'),
    (33, '142.251.156.120', 'US', NULL, 'Google LLC'),
    (34, '104.26.0.110', 'US', NULL, 'Cloudflare, Inc.'),
    (35, '104.16.228.229', 'US', NULL, 'Cloudflare, Inc.'),
    (36, '142.250.72.14', 'US', 'Los Angeles', 'Google LLC'),
    (37, '142.250.68.98', 'US', 'Los Angeles', 'Google LLC'),
    (38, '142.250.176.2', 'US', 'Los Angeles', 'Google LLC'),
    (39, '142.250.68.66', 'US', 'Los Angeles', 'Google LLC'),
    (40, '157.240.22.19', 'IE', 'Dublin', 'Meta Platforms Ireland Ltd.'),
    (41, '13.107.21.200', 'US', 'Redmond', 'Microsoft Corporation'),
    (42, '52.56.120.10', 'GB', 'London', 'Amazon.com, Inc.'),
    (43, '185.89.210.20', 'NL', 'Amsterdam', 'Xandr, Inc.'),
    (44, '52.46.155.211', 'US', 'Ashburn', 'Amazon.com, Inc.'),
    (45, '34.120.208.123', 'US', 'Kansas City', 'Google LLC'),
    (46, '13.69.109.130', 'IE', 'Dublin', 'Microsoft Corporation'),
    (47, '35.188.42.15', 'US', 'Council Bluffs', 'Google LLC'),
    (48, '185.125.188.58', 'GB', 'London', 'Canonical Group Ltd.'),
    (49, '142.250.191.46', 'US', 'Los Angeles', 'Google LLC'),
    (50, '140.82.114.4', 'US', 'Ashburn', 'GitHub, Inc.'),
    (51, '35.186.224.25', 'US', 'Kansas City', 'Google LLC'),
    (52, '104.199.65.124', 'BE', 'Saint-Ghislain', 'Google LLC'),
    (53, '185.125.188.55', 'GB', 'London', 'Canonical Group Ltd.'),
    (54, '54.211.5.20', 'US', 'Ashburn', 'Amazon.com, Inc.'),
    (55, '162.159.135.232', 'US', 'San Francisco', 'Cloudflare, Inc.'),
    (56, '104.21.75.227', 'US', 'San Francisco', 'Cloudflare, Inc.');

-- Blocklist sources
INSERT INTO BlocklistSource (source_id, name, category, url, last_downloaded) VALUES
    (1, 'StevenBlack Unified Hosts', 'advertising', 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts', '2026-12-07 18:59:30'),
    (2, 'EasyPrivacy', 'tracking', 'https://easylist.to/easylist/easyprivacy.txt', '2026-12-07 18:59:31'),
    (3, 'HaGeZi Native Tracker', 'telemetry', 'https://github.com/hagezi/dns-blocklists', '2026-12-07 18:59:32'),
    (4, 'URLhaus Malicious Hosts', 'malware', 'https://urlhaus.abuse.ch/downloads/hostfile/', '2026-12-07 18:59:33');

-- Domain-to-blocklist memberships (M:N LISTED_ON)
INSERT INTO DomainBlocklist (domain_id, source_id, date_added) VALUES
    (4, 1, '2026-12-07'),
    (4, 2, '2026-12-07'),
    (5, 1, '2026-12-07'),
    (5, 2, '2026-12-07'),
    (6, 1, '2026-12-07'),
    (7, 1, '2026-12-07'),
    (8, 1, '2026-12-07'),
    (8, 2, '2026-12-07'),
    (9, 2, '2026-12-07'),
    (10, 1, '2026-12-07'),
    (11, 1, '2026-12-07'),
    (11, 2, '2026-12-07'),
    (12, 1, '2026-12-07'),
    (13, 3, '2026-12-07'),
    (14, 2, '2026-12-07'),
    (14, 3, '2026-12-07'),
    (15, 3, '2026-12-07'),
    (16, 3, '2026-12-07');

-- Traffic records (1-54 real, sessions 1-2; the rest illustrative)
INSERT INTO TrafficRecord (record_id, session_id, window_no, app_id, domain_id, server_id, bytes_sent, packet_count, first_seen) VALUES
    (1, 1, 1, 1, NULL, 1, 403661, NULL, NULL),
    (2, 1, 1, 1, NULL, 2, 45752, NULL, NULL),
    (3, 1, 1, 1, NULL, 3, 31119, NULL, NULL),
    (4, 1, 1, 1, NULL, 4, 23388, NULL, NULL),
    (5, 1, 1, 1, NULL, 5, 21647, NULL, NULL),
    (6, 1, 1, 1, NULL, 6, 17644, NULL, NULL),
    (7, 1, 1, 1, NULL, 7, 14633, NULL, NULL),
    (8, 1, 1, 1, NULL, 8, 12534, NULL, NULL),
    (9, 1, 1, 1, NULL, 9, 9329, NULL, NULL),
    (10, 1, 1, 1, NULL, 10, 9175, NULL, NULL),
    (11, 1, 1, 1, NULL, 11, 7076, NULL, NULL),
    (12, 1, 1, 1, NULL, 12, 5908, NULL, NULL),
    (13, 1, 1, 1, 1, NULL, 5745, NULL, NULL),
    (14, 1, 1, 1, NULL, 13, 4526, NULL, NULL),
    (15, 1, 2, 1, NULL, 1, 1176576, NULL, NULL),
    (16, 1, 2, 1, NULL, 5, 188508, NULL, NULL),
    (17, 1, 2, 1, NULL, 6, 81838, NULL, NULL),
    (18, 1, 2, 1, NULL, 14, 71342, NULL, NULL),
    (19, 1, 2, 1, NULL, 2, 44268, NULL, NULL),
    (20, 1, 2, 1, NULL, 7, 40182, NULL, NULL),
    (21, 1, 2, 1, NULL, 15, 28744, NULL, NULL),
    (22, 1, 2, 1, NULL, 16, 27853, NULL, NULL),
    (23, 1, 2, 1, NULL, 17, 26081, NULL, NULL),
    (24, 1, 2, 1, NULL, 12, 22190, NULL, NULL),
    (25, 1, 2, 1, NULL, 18, 17224, NULL, NULL),
    (26, 1, 2, 1, NULL, 19, 14336, NULL, NULL),
    (27, 1, 2, 1, NULL, 20, 11500, NULL, NULL),
    (28, 1, 2, 1, NULL, 21, 9021, NULL, NULL),
    (29, 1, 3, 1, NULL, 1, 1446154, NULL, NULL),
    (30, 1, 3, 1, NULL, 5, 80056, NULL, NULL),
    (31, 1, 3, 1, NULL, 12, 32931, NULL, NULL),
    (32, 1, 3, 1, NULL, 17, 20142, NULL, NULL),
    (33, 1, 3, 1, NULL, 22, 17070, NULL, NULL),
    (34, 1, 3, 1, NULL, 23, 8540, NULL, NULL),
    (35, 1, 3, 1, 2, NULL, 6943, NULL, NULL),
    (36, 1, 3, 1, NULL, 24, 6615, NULL, NULL),
    (37, 1, 3, 1, NULL, 25, 6236, NULL, NULL),
    (38, 1, 3, 1, NULL, 3, 4690, NULL, NULL),
    (39, 1, 3, 1, 3, NULL, 3881, NULL, NULL),
    (40, 1, 3, 1, NULL, 26, 3338, NULL, NULL),
    (41, 2, 1, 1, NULL, 1, 523807, NULL, NULL),
    (42, 2, 1, 1, NULL, 27, 287498, NULL, NULL),
    (43, 2, 1, 1, NULL, 28, 142254, NULL, NULL),
    (44, 2, 1, 1, NULL, 29, 128737, NULL, NULL),
    (45, 2, 1, 1, NULL, 6, 108708, NULL, NULL),
    (46, 2, 1, 1, NULL, 5, 91587, NULL, NULL),
    (47, 2, 1, 1, NULL, 3, 90214, NULL, NULL),
    (48, 2, 1, 1, NULL, 30, 85842, NULL, NULL),
    (49, 2, 1, 1, NULL, 31, 85484, NULL, NULL),
    (50, 2, 1, 1, NULL, 32, 62781, NULL, NULL),
    (51, 2, 1, 1, NULL, 12, 59003, NULL, NULL),
    (52, 2, 1, 1, NULL, 33, 57672, NULL, NULL),
    (53, 2, 1, 1, NULL, 34, 56187, NULL, NULL),
    (54, 2, 1, 1, NULL, 35, 42865, NULL, NULL),
    (55, 3, 1, 2, 4, 36, 48210, 41, '2026-12-07 19:00:38'),
    (56, 3, 1, 2, 5, 37, 31544, 27, '2026-12-07 19:00:10'),
    (57, 3, 1, 2, 17, 49, 912480, 793, '2026-12-07 19:00:25'),
    (58, 3, 1, 3, 19, 51, 64118, 55, '2026-12-07 19:00:13'),
    (59, 3, 1, 5, 22, 54, 120377, 104, '2026-12-07 19:00:13'),
    (60, 3, 1, 10, 24, 56, 15402, 13, '2026-12-07 19:00:36'),
    (61, 3, 2, 2, 8, 40, 22905, 19, '2026-12-07 19:01:19'),
    (62, 3, 2, 2, 6, 38, 18420, 16, '2026-12-07 19:01:46'),
    (63, 3, 2, 2, 17, 49, 1204993, 1047, '2026-12-07 19:01:10'),
    (64, 3, 2, 4, 14, 46, 9874, 8, '2026-12-07 19:01:07'),
    (65, 3, 2, 3, 20, 52, 210455, 183, '2026-12-07 19:01:39'),
    (66, 3, 2, 6, 23, 55, 88210, 76, '2026-12-07 19:01:41'),
    (67, 3, 3, 2, 13, 45, 41002, 35, '2026-12-07 19:02:21'),
    (68, 3, 3, 4, 14, 46, 12660, 11, '2026-12-07 19:02:20'),
    (69, 3, 3, 2, 17, 49, 1011872, 879, '2026-12-07 19:02:12'),
    (70, 3, 3, 5, 22, 54, 95330, 82, '2026-12-07 19:02:17'),
    (71, 3, 3, 8, 21, 53, 7420, 6, '2026-12-07 19:02:44'),
    (72, 3, 3, 3, 19, 51, 52901, 46, '2026-12-07 19:02:29'),
    (73, 3, 4, 9, 18, 50, 52428800, 45590, '2026-12-07 19:03:21'),
    (74, 3, 4, 2, 17, 49, 880120, 765, '2026-12-07 19:03:48'),
    (75, 3, 4, 2, 7, 39, 5310, 4, '2026-12-07 19:03:49'),
    (76, 3, 4, 5, 15, 47, 3904, 3, '2026-12-07 19:03:06'),
    (77, 3, 5, 2, 10, 42, 14208, 12, '2026-12-07 19:04:17'),
    (78, 3, 5, 7, 16, 48, 186400, 162, '2026-12-07 19:04:48'),
    (79, 3, 5, 2, 17, 49, 760340, 661, '2026-12-07 19:04:24'),
    (80, 3, 5, 2, 12, 44, 11087, 9, '2026-12-07 19:04:45'),
    (81, 3, 5, 3, 20, 52, 175002, 152, '2026-12-07 19:04:24'),
    (82, 3, 6, 2, 11, 43, 26730, 23, '2026-12-07 19:05:37'),
    (83, 3, 6, 2, 9, 41, 8844, 7, '2026-12-07 19:05:11'),
    (84, 3, 6, 6, 15, 47, 6120, 5, '2026-12-07 19:05:13'),
    (85, 3, 6, 2, 17, 49, 1090456, 948, '2026-12-07 19:05:12'),
    (86, 3, 6, 9, 18, 50, 22015, 19, '2026-12-07 19:05:22'),
    (87, 4, 1, 2, 4, 36, 21044, 18, '2026-11-20 21:30:05'),
    (88, 4, 1, 2, 17, 49, 640200, 556, '2026-11-20 21:30:05'),
    (89, 4, 2, 2, 17, 49, 702118, 610, '2026-11-20 21:31:05');

-- Alerts (superclass). Session 3 window 6 deliberately has none; FR10 creates them.
INSERT INTO Alert (alert_id, session_id, window_no, alert_type, severity, description, raised_at) VALUES
    (1, 3, 1, 'TRACKER', 'medium', 'Firefox sent data to blocklisted www.google-analytics.com', '2026-12-07 19:00:58'),
    (2, 3, 1, 'TRACKER', 'medium', 'Firefox sent data to blocklisted googleads.g.doubleclick.net', '2026-12-07 19:00:58'),
    (3, 3, 2, 'TRACKER', 'high', 'Firefox loaded the Facebook tracking pixel connect.facebook.net', '2026-12-07 19:01:58'),
    (4, 3, 2, 'ISP', 'medium', 'connect.facebook.net served from Ireland (outside US/CA)', '2026-12-07 19:01:58'),
    (5, 3, 3, 'TRACKER', 'low', 'Firefox telemetry sent to incoming.telemetry.mozilla.org', '2026-12-07 19:02:58'),
    (6, 3, 3, 'ISP', 'low', 'VS Code telemetry server located in Ireland (outside US/CA)', '2026-12-07 19:02:58'),
    (7, 3, 4, 'VOLUME', 'high', 'Window upload volume more than twice the session average', '2026-12-07 19:03:59'),
    (8, 3, 5, 'TRACKER', 'high', 'Affiliate tracker tracking.prf.hn contacted', '2026-12-07 19:04:58'),
    (9, 3, 5, 'ISP', 'medium', 'tracking.prf.hn served from the United Kingdom (outside US/CA)', '2026-12-07 19:04:58'),
    (10, 4, 1, 'TRACKER', 'medium', 'Firefox sent data to blocklisted www.google-analytics.com', '2026-11-20 21:30:58');

-- TrackerAlert subclass
INSERT INTO TrackerAlert (alert_id, domain_id) VALUES
    (1, 4),
    (2, 5),
    (3, 8),
    (5, 13),
    (8, 10),
    (10, 4);

-- VolumeAnomalyAlert subclass
INSERT INTO VolumeAnomalyAlert (alert_id, observed_bytes, threshold_bytes) VALUES
    (7, 53318134, 20000000);

-- UnusualISPAlert subclass
INSERT INTO UnusualISPAlert (alert_id, server_id) VALUES
    (4, 40),
    (6, 46),
    (9, 42);
