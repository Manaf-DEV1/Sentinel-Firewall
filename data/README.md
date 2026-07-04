# data/ — runtime data files

## ja4_db.sqlite (NOT included in source bundle)

The JA4 TLS fingerprint database (~100 MB) is runtime data, not source.
It is not shipped in this bundle to keep it small. The firewall will
create an empty one on first run if missing, or you can populate it
later. The JA4Fingerprinter engine degrades gracefully without it
(fewer known-fingerprint matches, no crash).

To regenerate an empty DB:
    sqlite3 data/ja4_db.sqlite "CREATE TABLE IF NOT EXISTS ja4 (hash TEXT PRIMARY KEY, label TEXT);"

The install.sh handles this automatically.
