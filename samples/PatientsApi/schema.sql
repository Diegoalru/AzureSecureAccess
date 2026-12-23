-- Run it once, after creating the encryption keys: see docs/always-encrypted-setup.md.
CREATE TABLE Patients (
    Id INT IDENTITY PRIMARY KEY,
    Name NVARCHAR(100) NOT NULL,
    -- Deterministic: allows searching by the exact value and the unique constraint.
    NationalId NVARCHAR(20) COLLATE Latin1_General_BIN2 ENCRYPTED WITH (
        COLUMN_ENCRYPTION_KEY = ColumnEncryptionKey,
        ENCRYPTION_TYPE = DETERMINISTIC,
        ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256') NOT NULL
        CONSTRAINT UQ_Patients_NationalId UNIQUE,
    -- Randomized: safer, but cannot be used in filters.
    Diagnosis NVARCHAR(200) ENCRYPTED WITH (
        COLUMN_ENCRYPTION_KEY = ColumnEncryptionKey,
        ENCRYPTION_TYPE = RANDOMIZED,
        ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256') NOT NULL);
