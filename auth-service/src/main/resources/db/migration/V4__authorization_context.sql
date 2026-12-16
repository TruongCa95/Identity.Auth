-- V4 (Phase 2): permission catalog metadata and per-tenant authorization policy versions.
--
-- Permissions: the catalog columns. Every existing row starts INACTIVE: the legacy codes (timesheet:read, ...)
-- grant nothing in the authorization context. At startup the service syncs the catalog from code
-- (CatalogSynchronizer): it inserts or reactivates exactly the codes the applications implement and deactivates
-- every other code. Role grants (RolePermissions) are never created or changed by this migration or by the sync.
ALTER TABLE `Permissions`
  ADD COLUMN `ModuleCode` varchar(50) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  ADD COLUMN `Kind` varchar(10) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  ADD COLUMN `Scope` varchar(10) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  ADD COLUMN `IsDelegable` tinyint(1) NOT NULL DEFAULT '0',
  ADD COLUMN `IsHighRisk` tinyint(1) NOT NULL DEFAULT '0',
  ADD COLUMN `IsActive` tinyint(1) NOT NULL DEFAULT '0',
  ADD KEY `IX_Permissions_ModuleCode` (`ModuleCode`);

-- One row per tenant. Version grows by one in the same transaction as every change that can alter a decision in
-- that tenant (role permissions, role assignments, user status, tenant status, catalog changes). The business API
-- authorizes a request only under a version it confirmed within the last few seconds.
CREATE TABLE IF NOT EXISTS `AuthorizationPolicyVersions` (
  `TenantId` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `Version` bigint NOT NULL,
  `UpdatedAt` datetime(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`TenantId`),
  CONSTRAINT `FK_AuthorizationPolicyVersions_Tenants` FOREIGN KEY (`TenantId`) REFERENCES `tenants` (`Id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Every existing tenant starts at version 1.
INSERT INTO `AuthorizationPolicyVersions` (`TenantId`, `Version`, `UpdatedAt`)
SELECT `Id`, 1, UTC_TIMESTAMP(6) FROM `tenants`;
