-- V7: the business API reads the user directory through the internal API (/internal/directory/**) instead of the
-- Auth tables, so its service client needs the directory.read scope. Adds the scope to an existing 'core-platform'
-- client only; nothing happens where the client is not registered yet (register it with all three scopes, see
-- Core.Platform docs/reference/authorization-operations.md). Safe to re-run: the scope is added once.
UPDATE `ServiceClients`
   SET `AllowedScopes` = CONCAT(TRIM(`AllowedScopes`), ' directory.read')
 WHERE `ClientId` = 'core-platform'
   AND CONCAT(' ', `AllowedScopes`, ' ') NOT LIKE '% directory.read %';
