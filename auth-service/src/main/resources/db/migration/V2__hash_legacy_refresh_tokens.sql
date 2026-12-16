-- Phase 1 (D10): refresh tokens used to be stored in plain text in TokenHash. From now on only the SHA-256 hash
-- of a refresh token is stored. Every existing token is hashed (so the plain values no longer exist at rest) and
-- revoked: users sign in again once. A value that is already a SHA-256 hex digest is left as it is.
UPDATE `RefreshTokens`
SET `TokenHash` = CASE
        WHEN `TokenHash` REGEXP '^[0-9a-f]{64}$' THEN `TokenHash`
        ELSE LOWER(SHA2(`TokenHash`, 256))
    END,
    `IsRevoked` = 1,
    `RevokedAt` = COALESCE(`RevokedAt`, UTC_TIMESTAMP(6));
