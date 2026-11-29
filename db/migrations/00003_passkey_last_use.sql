-- +goose Up
ALTER TABLE passkey_credentials ADD COLUMN last_used_at TIMESTAMPTZ;

-- +goose Down
ALTER TABLE passkey_credentials DROP COLUMN last_used_at;
