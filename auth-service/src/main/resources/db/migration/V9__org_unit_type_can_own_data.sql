-- V9 (HR extension, Phase 1, decision D1-14): which kinds of unit may own data.
--
-- What: OrgUnitTypes.CanOwnData. Classes, students and staff assignments can be attached only to a unit whose type has
--       it set (for example "Trung tam" yes, "Phong ban" no). The tenant sets it on the unit type screen.
-- Why:  keep data out of units it does not belong to (a class under a back-office department).
-- Existing data: every type starts as 0 (no type is created by migrations). Data already attached keeps its unit;
--       only new attachments are checked.
-- Rollback: Core.Platform docs/plans/01-center-rbac-rollback-auth.sql (dropping the V8 tables drops the column too).

ALTER TABLE `OrgUnitTypes`
  ADD COLUMN `CanOwnData` tinyint(1) NOT NULL DEFAULT '0' AFTER `DisplayOrder`;
