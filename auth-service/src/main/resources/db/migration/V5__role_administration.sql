-- V5 (Phase 3): platform tenants, the ADMIN system role, the permission audit log, and database guards.

-- A platform tenant (its SYSTEM_ADMIN users run the platform). Set at startup from security.platform.tenant-ids,
-- which stays the single source of truth; the column lets the database guards below know it too.
ALTER TABLE `tenants`
  ADD COLUMN `IsPlatform` tinyint(1) NOT NULL DEFAULT '0';

-- Decision (Phase 3, bootstrap): each tenant's ADMIN role is a system role. It always holds every active tenant-scope
-- permission, cannot be edited or deleted, and only a holder of everything can assign it.
UPDATE `roles` SET `IsSystem` = 1 WHERE `Code` = 'ADMIN' AND `IsDeleted` = 0;

-- Every change to roles, grants and role assignments, written in the same transaction as the change and the policy
-- version increment. Codes and ids only: never names, e-mail addresses, passwords or request bodies.
CREATE TABLE IF NOT EXISTS `PermissionAuditLogs` (
  `Id` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `TenantId` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `ActorUserId` char(36) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `Action` varchar(50) COLLATE utf8mb4_unicode_ci NOT NULL,
  `TargetType` varchar(20) COLLATE utf8mb4_unicode_ci NOT NULL,
  `TargetId` char(36) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `Details` varchar(4000) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `PolicyVersion` bigint NOT NULL,
  `CreatedAt` datetime(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`Id`),
  KEY `IX_PermissionAuditLogs_Tenant_CreatedAt` (`TenantId`, `CreatedAt`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Guards that hold even for direct SQL: a user can hold only roles of its own tenant, and a platform permission can
-- be granted only to a role of a platform tenant.
CREATE TRIGGER `TR_UserRoles_SameTenant_Insert` BEFORE INSERT ON `UserRoles` FOR EACH ROW
BEGIN
  IF NOT EXISTS (SELECT 1 FROM `Users` u JOIN `roles` r ON r.`TenantId` = u.`TenantId`
                 WHERE u.`Id` = NEW.`UserId` AND r.`Id` = NEW.`RoleId`) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'A user can only hold roles of its own tenant';
  END IF;
END;

CREATE TRIGGER `TR_UserRoles_SameTenant_Update` BEFORE UPDATE ON `UserRoles` FOR EACH ROW
BEGIN
  IF NOT EXISTS (SELECT 1 FROM `Users` u JOIN `roles` r ON r.`TenantId` = u.`TenantId`
                 WHERE u.`Id` = NEW.`UserId` AND r.`Id` = NEW.`RoleId`) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'A user can only hold roles of its own tenant';
  END IF;
END;

CREATE TRIGGER `TR_RolePermissions_Scope_Insert` BEFORE INSERT ON `RolePermissions` FOR EACH ROW
BEGIN
  IF EXISTS (SELECT 1 FROM `Permissions` p JOIN `roles` r ON r.`Id` = NEW.`RoleId` JOIN `tenants` t ON t.`Id` = r.`TenantId`
             WHERE p.`Id` = NEW.`PermissionId` AND p.`Scope` = 'PLATFORM' AND t.`IsPlatform` = 0) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Platform permissions can only be granted in a platform tenant';
  END IF;
END;

CREATE TRIGGER `TR_RolePermissions_Scope_Update` BEFORE UPDATE ON `RolePermissions` FOR EACH ROW
BEGIN
  IF EXISTS (SELECT 1 FROM `Permissions` p JOIN `roles` r ON r.`Id` = NEW.`RoleId` JOIN `tenants` t ON t.`Id` = r.`TenantId`
             WHERE p.`Id` = NEW.`PermissionId` AND p.`Scope` = 'PLATFORM' AND t.`IsPlatform` = 0) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Platform permissions can only be granted in a platform tenant';
  END IF;
END;
