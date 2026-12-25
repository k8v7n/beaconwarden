CREATE TABLE audits (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL,
    scope         TEXT NOT NULL,
    authorized_at TEXT NOT NULL,
    created_at    TEXT NOT NULL
) STRICT;

CREATE TABLE scans (
    id         INTEGER PRIMARY KEY,
    audit_id   INTEGER REFERENCES audits(id) ON DELETE CASCADE,
    source     TEXT NOT NULL,
    adapter    TEXT NOT NULL,
    simulated  INTEGER NOT NULL CHECK (simulated IN (0, 1)),
    started_at TEXT NOT NULL
) STRICT;
CREATE INDEX scans_audit ON scans(audit_id);

-- ssid es BLOB porque un SSID puede contener cualquier byte.
-- ies guarda los Information Elements en bruto para poder reanalizarlos.
CREATE TABLE observations (
    id            INTEGER PRIMARY KEY,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    bssid         TEXT NOT NULL,
    ssid          BLOB NOT NULL,
    frequency_mhz INTEGER NOT NULL,
    rssi_dbm      INTEGER NOT NULL,
    capabilities  INTEGER NOT NULL,
    ies           BLOB NOT NULL
) STRICT;
CREATE INDEX observations_scan ON observations(scan_id);
CREATE INDEX observations_bssid ON observations(bssid);

CREATE TABLE findings (
    id             INTEGER PRIMARY KEY,
    scan_id        INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    bssid          TEXT NOT NULL,
    rule_id        TEXT NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    certainty      TEXT NOT NULL
                   CHECK (certainty IN ('confirmed', 'weak', 'suspicious', 'insufficient')),
    evidence       TEXT NOT NULL,
    recommendation TEXT NOT NULL
) STRICT;
CREATE INDEX findings_scan ON findings(scan_id);

CREATE TABLE notes (
    id         INTEGER PRIMARY KEY,
    audit_id   INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    text       TEXT NOT NULL,
    created_at TEXT NOT NULL
) STRICT;
CREATE INDEX notes_audit ON notes(audit_id);

CREATE TABLE authorized_aps (
    audit_id INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    bssid    TEXT NOT NULL,
    ssid     BLOB NOT NULL,
    PRIMARY KEY (audit_id, bssid)
) STRICT;
