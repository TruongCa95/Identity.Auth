-- Phase 1 (D6): services that may obtain service tokens with client_credentials (POST /oauth2/token).
-- SecretHash is BCrypt; the secret itself is never stored. AllowedScopes is space-separated.
-- No client is created here: register them per environment with a secret from the secret store.
CREATE TABLE IF NOT EXISTS `ServiceClients` (
  `Id` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `ClientId` varchar(100) COLLATE utf8mb4_unicode_ci NOT NULL,
  `SecretHash` varchar(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  `AllowedScopes` varchar(1000) COLLATE utf8mb4_unicode_ci NOT NULL,
  `IsEnabled` tinyint(1) NOT NULL DEFAULT '1',
  `Description` varchar(500) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `CreatedAt` datetime(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  `UpdatedAt` datetime(6) DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`Id`),
  UNIQUE KEY `UK_ServiceClients_ClientId` (`ClientId`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
