-- V8 (HR extension, Phase 1): the tenant's organization units and roles held in one unit.
--
-- What: OrgUnitTypes (tenant-defined kinds of unit: center, department, ...), OrgUnits (a tree per tenant: ParentId),
--       UserUnitRoles (a role held in one unit; UserRoles stays the tenant-wide assignment, unchanged) and
--       Permissions.IsUnitScopable (synced from the catalog: only these codes count when a role is held in a unit).
-- Why:  managers must act only on the data of their own units; a role held in a unit also counts in every unit below it
--       (Core.Platform docs/plans/01-center-rbac-plan.md, decision D1-14).
-- Existing data: nothing is changed. Every existing assignment stays tenant-wide, so effective permissions are the same
--       as before until a role is assigned in a unit. No type or unit is created here: the tenant sets them up.
-- Rollback (Flyway has no down): Core.Platform docs/plans/01-center-rbac-rollback-auth.sql.

CREATE TABLE IF NOT EXISTS `OrgUnitTypes` (
  `Id` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `TenantId` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `Code` varchar(30) COLLATE utf8mb4_unicode_ci NOT NULL,
  `Name` varchar(100) COLLATE utf8mb4_unicode_ci NOT NULL,
  `DisplayOrder` int NOT NULL DEFAULT '0',
  `IsDeleted` tinyint(1) NOT NULL DEFAULT '0',
  PRIMARY KEY (`Id`),
  UNIQUE KEY `UK_OrgUnitTypes_Tenant_Code` (`TenantId`, `Code`),
  CONSTRAINT `FK_OrgUnitTypes_Tenants` FOREIGN KEY (`TenantId`) REFERENCES `tenants` (`Id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `OrgUnits` (
  `Id` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `TenantId` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `ParentId` char(36) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `TypeId` char(36) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `Code` varchar(30) COLLATE utf8mb4_unicode_ci NOT NULL,
  `Name` varchar(150) COLLATE utf8mb4_unicode_ci NOT NULL,
  `Status` varchar(20) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'ACTIVE',
  `CreatedAt` datetime(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  `CreatedBy` varchar(100) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `UpdatedAt` datetime(6) DEFAULT NULL,
  `UpdatedBy` varchar(100) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `IsDeleted` tinyint(1) NOT NULL DEFAULT '0',
  PRIMARY KEY (`Id`),
  UNIQUE KEY `UK_OrgUnits_Tenant_Code` (`TenantId`, `Code`),
  KEY `IX_OrgUnits_ParentId` (`ParentId`),
  CONSTRAINT `FK_OrgUnits_Tenants` FOREIGN KEY (`TenantId`) REFERENCES `tenants` (`Id`),
  CONSTRAINT `FK_OrgUnits_Parent` FOREIGN KEY (`ParentId`) REFERENCES `OrgUnits` (`Id`),
  CONSTRAINT `FK_OrgUnits_Types` FOREIGN KEY (`TypeId`) REFERENCES `OrgUnitTypes` (`Id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `UserUnitRoles` (
  `UserId` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `RoleId` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `OrgUnitId` char(36) COLLATE utf8mb4_unicode_ci NOT NULL,
  `AssignedAt` datetime(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  `AssignedBy` varchar(100) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  PRIMARY KEY (`UserId`, `RoleId`, `OrgUnitId`),
  KEY `IX_UserUnitRoles_RoleId` (`RoleId`),
  KEY `IX_UserUnitRoles_OrgUnitId` (`OrgUnitId`),
  CONSTRAINT `FK_UserUnitRoles_Users` FOREIGN KEY (`UserId`) REFERENCES `Users` (`Id`) ON DELETE CASCADE,
  CONSTRAINT `FK_UserUnitRoles_Roles` FOREIGN KEY (`RoleId`) REFERENCES `roles` (`Id`) ON DELETE CASCADE,
  CONSTRAINT `FK_UserUnitRoles_OrgUnits` FOREIGN KEY (`OrgUnitId`) REFERENCES `OrgUnits` (`Id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE `Permissions`
  ADD COLUMN `IsUnitScopable` tinyint(1) NOT NULL DEFAULT '0';

-- Guards that hold even for direct SQL: everything named by a row belongs to the same tenant.
CREATE TRIGGER `TR_UserUnitRoles_SameTenant_Insert` BEFORE INSERT ON `UserUnitRoles` FOR EACH ROW
BEGIN
  IF NOT EXISTS (SELECT 1 FROM `Users` u JOIN `roles` r ON r.`TenantId` = u.`TenantId`
                 JOIN `OrgUnits` c ON c.`TenantId` = u.`TenantId`
                 WHERE u.`Id` = NEW.`UserId` AND r.`Id` = NEW.`RoleId` AND c.`Id` = NEW.`OrgUnitId`) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'A user can only hold roles of its own tenant in units of its own tenant';
  END IF;
END;

CREATE TRIGGER `TR_UserUnitRoles_SameTenant_Update` BEFORE UPDATE ON `UserUnitRoles` FOR EACH ROW
BEGIN
  IF NOT EXISTS (SELECT 1 FROM `Users` u JOIN `roles` r ON r.`TenantId` = u.`TenantId`
                 JOIN `OrgUnits` c ON c.`TenantId` = u.`TenantId`
                 WHERE u.`Id` = NEW.`UserId` AND r.`Id` = NEW.`RoleId` AND c.`Id` = NEW.`OrgUnitId`) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'A user can only hold roles of its own tenant in units of its own tenant';
  END IF;
END;

-- A unit's parent and type belong to the same tenant (a cycle is refused by the application, which sees the tree).
CREATE TRIGGER `TR_OrgUnits_SameTenant_Insert` BEFORE INSERT ON `OrgUnits` FOR EACH ROW
BEGIN
  IF (NEW.`ParentId` IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `OrgUnits` p WHERE p.`Id` = NEW.`ParentId` AND p.`TenantId` = NEW.`TenantId`))
     OR (NEW.`TypeId` IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `OrgUnitTypes` t WHERE t.`Id` = NEW.`TypeId` AND t.`TenantId` = NEW.`TenantId`)) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'A unit parent and type must belong to the same tenant';
  END IF;
END;

CREATE TRIGGER `TR_OrgUnits_SameTenant_Update` BEFORE UPDATE ON `OrgUnits` FOR EACH ROW
BEGIN
  IF (NEW.`ParentId` IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `OrgUnits` p WHERE p.`Id` = NEW.`ParentId` AND p.`TenantId` = NEW.`TenantId`))
     OR (NEW.`TypeId` IS NOT NULL AND NOT EXISTS (SELECT 1 FROM `OrgUnitTypes` t WHERE t.`Id` = NEW.`TypeId` AND t.`TenantId` = NEW.`TenantId`)) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'A unit parent and type must belong to the same tenant';
  END IF;
END;
