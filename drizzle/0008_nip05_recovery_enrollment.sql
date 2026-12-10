-- Recovery enrollment (2026-12-10). `/id/recover` used to trust an "old record"
-- the applicant brought, which anyone could forge. Recovery now trusts only
-- what the holder enrolled with their live key: JSON {id, pubkey, did, domain}
-- (src/lib/nip05/recovery.ts). NULL = not enrolled, which is every row before
-- this migration. An enrollment whose pubkey is not the row's pubkey is void.
ALTER TABLE nip05_handles ADD COLUMN recovery_enrollment TEXT;
