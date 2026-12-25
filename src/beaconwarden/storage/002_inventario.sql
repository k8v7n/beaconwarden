-- Puntos de acceso autorizados por el usuario, tal como se anunciaban al añadirlos.
CREATE TABLE inventory (
    bssid         TEXT PRIMARY KEY,
    ssid          BLOB NOT NULL,
    frequency_mhz INTEGER NOT NULL,
    rssi_dbm      INTEGER NOT NULL,
    capabilities  INTEGER NOT NULL,
    ies           BLOB NOT NULL
) STRICT;
