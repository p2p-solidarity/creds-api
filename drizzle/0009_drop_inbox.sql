-- creds-api #3: the Shoutouts inbox was retired 2026-11-04 (62ac70b) and no
-- code reads or writes this table. Directory, root vault, Pro and nonce
-- tables are untouched.
DROP INDEX IF EXISTS idx_owner;
DROP TABLE IF EXISTS inbox;
