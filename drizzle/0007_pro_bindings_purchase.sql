-- The identifier the app last sent for this purchase (iOS original transaction
-- id / current Play purchase token), so the notary's license renewal can ask
-- the store again without the app. NULL on rows from before this column.
ALTER TABLE pro_bindings ADD COLUMN purchase TEXT;
