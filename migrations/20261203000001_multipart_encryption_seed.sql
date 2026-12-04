-- ADR 0039: wrapped per-upload whole-object encryption seed. Nullable; only
-- uploads initiated under an encrypted resolution scope carry it. The bytes
-- are the staging KeyWrapping ciphertext of the versioned seed payload bound
-- to the upload identity and frozen resolution fingerprint.
alter table multipart_uploads add column if not exists encryption_seed bytea;
