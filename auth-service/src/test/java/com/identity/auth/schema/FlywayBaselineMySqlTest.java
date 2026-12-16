package com.identity.auth.schema;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.junit.jupiter.api.Test;

import com.identity.auth.support.MySqlTestDatabase;

/**
 * F2 (D17): the Flyway baseline reproduces the live Auth schema, and adopting an existing database changes
 * nothing. Runs against real MySQL (see {@link MySqlTestDatabase}); skipped when none is available.
 */
class FlywayBaselineMySqlTest {

    private static final Set<String> AUTH_TABLES = Set.of("tenants", "users", "roles", "permissions", "userroles",
            "rolepermissions", "refreshtokens", "passwordresettokens");

    /** The same flags as application.yaml, so the test exercises the production configuration. */
    private static Flyway flyway(MySqlTestDatabase db) {
        return configure(db).load();
    }

    /** Up to and including one version: the baseline tests compare V1..V3 with the live schema they were taken from. */
    private static Flyway flyway(MySqlTestDatabase db, String target) {
        return configure(db).target(target).load();
    }

    private static org.flywaydb.core.api.configuration.FluentConfiguration configure(MySqlTestDatabase db) {
        return Flyway.configure()
                .dataSource(db.jdbcUrl(), db.user(), db.password())
                .locations("classpath:db/migration")
                .table("auth_flyway_schema_history")
                .baselineOnMigrate(true)
                .baselineVersion("0")
                .validateOnMigrate(true)
                .cleanDisabled(true);
    }

    @Test
    void freshDatabaseGetsExactlyTheLiveAuthSchema() throws Exception {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            MigrateResult result = flyway(db, "3").migrate();

            assertThat(result.success).isTrue();
            assertThat(result.migrationsExecuted).isEqualTo(3);
            assertThat(describeAuthSchema(db)).containsExactlyElementsOf(reference());
            assertThat(describe(db, Set.of("serviceclients"))).isNotEmpty();
        }
    }

    @Test
    void existingDatabaseIsAdoptedWithoutChangesOrDataLoss() throws Exception {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            // An existing environment: Auth tables created outside Flyway, data present, and a table owned by the
            // .NET service in the same schema.
            db.execute(v1Statements());
            db.execute("CREATE TABLE `TimeSheets` (`Id` char(36) NOT NULL PRIMARY KEY)",
                    "INSERT INTO `tenants` (`Id`, `Name`, `Slug`) VALUES ('t-1', 'Tenant one', 'tenant-one')");
            List<String> before = describeAuthSchema(db);

            MigrateResult result = flyway(db, "3").migrate();

            assertThat(result.success).isTrue();
            assertThat(describeAuthSchema(db)).containsExactlyElementsOf(before).containsExactlyElementsOf(reference());
            assertThat(count(db, "SELECT COUNT(*) FROM `tenants` WHERE `Id` = 't-1'")).isEqualTo(1);
            assertThat(count(db, "SELECT COUNT(*) FROM `TimeSheets`")).isZero();
            assertThat(count(db, "SELECT COUNT(*) FROM auth_flyway_schema_history WHERE version = '0' AND type = 'BASELINE'"))
                    .isEqualTo(1);
            assertThat(count(db, "SELECT COUNT(*) FROM auth_flyway_schema_history WHERE version IN ('1', '2', '3') AND success = 1"))
                    .isEqualTo(3);

            // A second start is a no-op.
            assertThat(flyway(db, "3").migrate().migrationsExecuted).isZero();
        }
    }

    @Test
    void editedBaselineIsRejected() {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            flyway(db).migrate();
            db.execute("UPDATE auth_flyway_schema_history SET checksum = checksum + 1 WHERE version = '1'");

            assertThatThrownBy(() -> flyway(db).migrate()).hasMessageContaining("checksum");
        }
    }

    @Test
    void cleanIsDisabled() {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            flyway(db).migrate();
            assertThatThrownBy(() -> flyway(db).clean()).hasMessageContaining("clean");
            assertThat(count(db, "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()"))
                    .isGreaterThanOrEqualTo(AUTH_TABLES.size());
        }
    }

    @Test
    void legacyPlainTextRefreshTokensAreHashedAndRevoked_D10() throws Exception {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            // A database as it was before Phase 1: the refresh token itself in TokenHash, still active.
            db.execute(v1Statements());
            db.execute(
                    "INSERT INTO `tenants` (`Id`, `Name`, `Slug`) VALUES ('t-1', 'Tenant one', 'tenant-one')",
                    "INSERT INTO `Users` (`Id`, `TenantId`, `Username`, `Email`, `PasswordHash`) VALUES ('u-1', 't-1', 'alice', 'alice@example.com', 'x')",
                    "INSERT INTO `RefreshTokens` (`Id`, `UserId`, `TokenHash`, `FamilyId`, `ExpiresAt`) VALUES "
                            + "('legacy-plain-token', 'u-1', 'legacy-plain-token', 'f-1', UTC_TIMESTAMP(6) + INTERVAL 7 DAY)");

            assertThat(flyway(db).migrate().success).isTrue();

            assertThat(count(db, "SELECT COUNT(*) FROM `RefreshTokens` WHERE `TokenHash` = 'legacy-plain-token'")).isZero();
            assertThat(count(db, "SELECT COUNT(*) FROM `RefreshTokens` WHERE `TokenHash` = "
                    + "LOWER(SHA2('legacy-plain-token', 256)) AND `IsRevoked` = 1 AND `RevokedAt` IS NOT NULL")).isEqualTo(1);
        }
    }

    @Test
    void serviceClientsTableHoldsOnlyASecretHash_D6() throws Exception {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            flyway(db).migrate();
            assertThat(describe(db, Set.of("serviceclients"))).containsExactlyElementsOf(List.of(
                    "serviceclients | AllowedScopes | varchar(1000) | NO | <null> |  | utf8mb4_unicode_ci",
                    "serviceclients | ClientId | varchar(100) | NO | <null> |  | utf8mb4_unicode_ci",
                    "serviceclients | CreatedAt | datetime(6) | NO | CURRENT_TIMESTAMP(6) | DEFAULT_GENERATED | ",
                    "serviceclients | Description | varchar(500) | YES | <null> |  | utf8mb4_unicode_ci",
                    "serviceclients | Id | char(36) | NO | <null> |  | utf8mb4_unicode_ci",
                    "serviceclients | IsEnabled | tinyint(1) | NO | 1 |  | ",
                    "serviceclients | PRIMARY | 0 | Id",
                    "serviceclients | SecretHash | varchar(255) | NO | <null> |  | utf8mb4_unicode_ci",
                    "serviceclients | UK_ServiceClients_ClientId | 0 | ClientId",
                    "serviceclients | UpdatedAt | datetime(6) | YES | CURRENT_TIMESTAMP(6) | DEFAULT_GENERATED on update CURRENT_TIMESTAMP(6) | "));
            assertThat(count(db, "SELECT COUNT(*) FROM `ServiceClients`")).isZero();
        }
    }

    // ------------------------------------------------------------------ Phase 2 (V4)

    @Test
    void authorizationContextSchema_V4() throws Exception {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            assertThat(flyway(db, "4").migrate().migrationsExecuted).isEqualTo(4);
            assertThat(describe(db, Set.of("permissions"))).contains(
                    "permissions | IsActive | tinyint(1) | NO | 0 |  | ",
                    "permissions | IsDelegable | tinyint(1) | NO | 0 |  | ",
                    "permissions | IsHighRisk | tinyint(1) | NO | 0 |  | ",
                    "permissions | Kind | varchar(10) | YES | <null> |  | utf8mb4_unicode_ci",
                    "permissions | ModuleCode | varchar(50) | YES | <null> |  | utf8mb4_unicode_ci",
                    "permissions | Scope | varchar(10) | YES | <null> |  | utf8mb4_unicode_ci",
                    "permissions | IX_Permissions_ModuleCode | 1 | ModuleCode");
            assertThat(describe(db, Set.of("authorizationpolicyversions"))).containsExactlyElementsOf(List.of(
                    "authorizationpolicyversions | FK_AuthorizationPolicyVersions_Tenants | TenantId | tenants | Id | CASCADE",
                    "authorizationpolicyversions | PRIMARY | 0 | TenantId",
                    "authorizationpolicyversions | TenantId | char(36) | NO | <null> |  | utf8mb4_unicode_ci",
                    "authorizationpolicyversions | UpdatedAt | datetime(6) | NO | CURRENT_TIMESTAMP(6) | DEFAULT_GENERATED | ",
                    "authorizationpolicyversions | Version | bigint | NO | <null> |  | "));
        }
    }

    @Test
    void existingTenantsStartAtVersionOneAndLegacyCodesGrantNothing_V4() throws Exception {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            db.execute(v1Statements());
            db.execute(
                    "INSERT INTO `tenants` (`Id`, `Name`, `Slug`) VALUES ('t-1', 'One', 'one'), ('t-2', 'Two', 'two')",
                    "INSERT INTO `roles` (`Id`, `TenantId`, `Code`, `Name`) VALUES ('r-1', 't-1', 'ADMIN', 'Admin')",
                    "INSERT INTO `Permissions` (`Id`, `Code`, `Resource`, `Action`) VALUES ('p-1', 'timesheet:read', 'timesheet', 'read')",
                    "INSERT INTO `RolePermissions` (`RoleId`, `PermissionId`) VALUES ('r-1', 'p-1')");

            assertThat(flyway(db).migrate().success).isTrue();

            assertThat(count(db, "SELECT COUNT(*) FROM `AuthorizationPolicyVersions` WHERE `Version` = 1")).isEqualTo(2);
            assertThat(count(db, "SELECT `IsActive` FROM `Permissions` WHERE `Code` = 'timesheet:read'")).isZero();
            assertThat(count(db, "SELECT COUNT(*) FROM `RolePermissions`")).as("grants are never touched").isEqualTo(1);
        }
    }

    /**
     * The service reads the version first and the grants afterwards in one REPEATABLE READ transaction. A change
     * (grant + version increment) committed in between is invisible to both reads, so a context can never carry a
     * newer version than its data.
     */
    @Test
    void aContextNeverCarriesANewerVersionThanItsGrants() throws Exception {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            flyway(db).migrate();
            db.execute(
                    "INSERT INTO `tenants` (`Id`, `Name`, `Slug`) VALUES ('t-1', 'One', 'one')",
                    "INSERT INTO `AuthorizationPolicyVersions` (`TenantId`, `Version`) VALUES ('t-1', 1)",
                    "INSERT INTO `roles` (`Id`, `TenantId`, `Code`, `Name`) VALUES ('r-1', 't-1', 'TEACHER', 'Teacher')",
                    "INSERT INTO `Permissions` (`Id`, `Code`, `Resource`, `Action`, `IsActive`, `Scope`) "
                            + "VALUES ('p-1', 'TIMESHEET.VIEW', 'TIMESHEET', 'VIEW', 1, 'TENANT')");

            try (Connection reader = db.connect(); Connection writer = db.connect()) {
                reader.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
                reader.setAutoCommit(false);
                long version = single(reader, "SELECT Version FROM AuthorizationPolicyVersions WHERE TenantId = 't-1'");

                writer.setAutoCommit(false);
                try (var s = writer.createStatement()) {
                    s.executeUpdate("INSERT INTO RolePermissions (RoleId, PermissionId) VALUES ('r-1', 'p-1')");
                    // The statement the service uses (SpringDataPolicyVersionRepository.increment).
                    s.executeUpdate("INSERT INTO AuthorizationPolicyVersions (TenantId, Version, UpdatedAt) VALUES ('t-1', 1, UTC_TIMESTAMP(6)) "
                            + "ON DUPLICATE KEY UPDATE Version = Version + 1, UpdatedAt = UTC_TIMESTAMP(6)");
                }
                writer.commit();

                long grants = single(reader, "SELECT COUNT(*) FROM RolePermissions WHERE RoleId = 'r-1'");
                reader.commit();

                assertThat(version).isEqualTo(1);
                assertThat(grants).as("the grant committed after the version read is not in this snapshot").isZero();
                assertThat(count(db, "SELECT Version FROM AuthorizationPolicyVersions WHERE TenantId = 't-1'")).isEqualTo(2);
            }
        }
    }

    // ------------------------------------------------------------------ Phase 3 (V5)

    @Test
    void existingAdminRolesBecomeTheSystemRole_V5() throws Exception {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            flyway(db, "4").migrate();
            db.execute(
                    "INSERT INTO `tenants` (`Id`, `Name`, `Slug`) VALUES ('t-1', 'One', 'one')",
                    "INSERT INTO `roles` (`Id`, `TenantId`, `Code`, `Name`) VALUES ('r-a', 't-1', 'ADMIN', 'A'), ('r-t', 't-1', 'TEACHER', 'T')");
            assertThat(flyway(db).migrate().migrationsExecuted).isEqualTo(1);

            assertThat(count(db, "SELECT `IsSystem` FROM `roles` WHERE `Id` = 'r-a'")).isEqualTo(1);
            assertThat(count(db, "SELECT `IsSystem` FROM `roles` WHERE `Id` = 'r-t'")).isZero();
            assertThat(count(db, "SELECT `IsPlatform` FROM `tenants` WHERE `Id` = 't-1'")).isZero();
            assertThat(describe(db, Set.of("permissionauditlogs"))).contains(
                    "permissionauditlogs | Details | varchar(4000) | YES | <null> |  | utf8mb4_unicode_ci",
                    "permissionauditlogs | PolicyVersion | bigint | NO | <null> |  | ");
        }
    }

    /** The guards hold for direct SQL too: no application code is involved here. */
    @Test
    void aUserCanHoldOnlyRolesOfItsOwnTenant_V5() throws Exception {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            flyway(db).migrate();
            db.execute(
                    "INSERT INTO `tenants` (`Id`, `Name`, `Slug`) VALUES ('t-1', 'One', 'one'), ('t-2', 'Two', 'two')",
                    "INSERT INTO `roles` (`Id`, `TenantId`, `Code`, `Name`) VALUES ('r-1', 't-1', 'TEACHER', 'T'), ('r-2', 't-2', 'ADMIN', 'A')",
                    "INSERT INTO `Users` (`Id`, `TenantId`, `Username`, `Email`, `PasswordHash`) VALUES ('u-1', 't-1', 'alice', 'a@x', 'h')",
                    "INSERT INTO `UserRoles` (`UserId`, `RoleId`) VALUES ('u-1', 'r-1')");

            assertThatThrownBy(() -> db.execute("INSERT INTO `UserRoles` (`UserId`, `RoleId`) VALUES ('u-1', 'r-2')"))
                    .hasStackTraceContaining("A user can only hold roles of its own tenant");
            assertThatThrownBy(() -> db.execute("UPDATE `UserRoles` SET `RoleId` = 'r-2' WHERE `UserId` = 'u-1'"))
                    .hasStackTraceContaining("A user can only hold roles of its own tenant");
            assertThat(count(db, "SELECT COUNT(*) FROM `UserRoles` WHERE `RoleId` = 'r-2'")).isZero();
        }
    }

    @Test
    void platformPermissionsCanOnlyBeGrantedInAPlatformTenant_V5() throws Exception {
        try (MySqlTestDatabase db = MySqlTestDatabase.create()) {
            flyway(db).migrate();
            db.execute(
                    "INSERT INTO `tenants` (`Id`, `Name`, `Slug`, `IsPlatform`) VALUES ('t-1', 'One', 'one', 0), ('t-p', 'Platform', 'platform', 1)",
                    "INSERT INTO `roles` (`Id`, `TenantId`, `Code`, `Name`) VALUES ('r-1', 't-1', 'ADMIN', 'A'), ('r-p', 't-p', 'SYSTEM_ADMIN', 'S')",
                    "INSERT INTO `Permissions` (`Id`, `Code`, `Resource`, `Action`, `IsActive`, `Scope`) VALUES "
                            + "('p-p', 'PLATFORM.TENANT_VIEW', 'PLATFORM', 'TENANT_VIEW', 1, 'PLATFORM'), "
                            + "('p-t', 'TIMESHEET.VIEW', 'TIMESHEET', 'VIEW', 1, 'TENANT')");

            assertThatThrownBy(() -> db.execute("INSERT INTO `RolePermissions` (`RoleId`, `PermissionId`) VALUES ('r-1', 'p-p')"))
                    .hasStackTraceContaining("Platform permissions can only be granted in a platform tenant");
            db.execute("INSERT INTO `RolePermissions` (`RoleId`, `PermissionId`) VALUES ('r-1', 'p-t')",
                    "INSERT INTO `RolePermissions` (`RoleId`, `PermissionId`) VALUES ('r-p', 'p-p')");
            assertThatThrownBy(() -> db.execute("UPDATE `RolePermissions` SET `PermissionId` = 'p-p' WHERE `RoleId` = 'r-1'"))
                    .hasStackTraceContaining("Platform permissions can only be granted in a platform tenant");
            assertThat(count(db, "SELECT COUNT(*) FROM `RolePermissions`")).isEqualTo(2);
        }
    }

    private static long single(Connection connection, String sql) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql); ResultSet rs = statement.executeQuery()) {
            rs.next();
            return rs.getLong(1);
        }
    }

    // ------------------------------------------------------------------ helpers

    private static List<String> reference() throws IOException {
        try (InputStream in = FlywayBaselineMySqlTest.class.getResourceAsStream("/schema/auth-schema.reference.txt")) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
                    .filter(line -> !line.isBlank() && !line.startsWith("#"))
                    .sorted()
                    .toList();
        }
    }

    private static String[] v1Statements() throws IOException {
        try (InputStream in = FlywayBaselineMySqlTest.class.getResourceAsStream("/db/migration/V1__auth_baseline.sql")) {
            String script = new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
                    .filter(line -> !line.startsWith("--"))
                    .collect(Collectors.joining("\n"));
            return Arrays.stream(script.split(";")).map(String::trim).filter(s -> !s.isEmpty()).toArray(String[]::new);
        }
    }

    /** Columns, indexes and foreign keys of the Auth tables, in the reference file's format. */
    private static List<String> describeAuthSchema(MySqlTestDatabase db) throws SQLException {
        return describe(db, AUTH_TABLES);
    }

    private static List<String> describe(MySqlTestDatabase db, Set<String> tables) throws SQLException {
        String[] queries = {
            "SELECT TABLE_NAME, CONCAT_WS(' | ', COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, IFNULL(COLUMN_DEFAULT,'<null>'), "
                + "EXTRA, IFNULL(COLLATION_NAME,'')) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()",
            "SELECT TABLE_NAME, CONCAT_WS(' | ', INDEX_NAME, NON_UNIQUE, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX)) "
                + "FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() GROUP BY TABLE_NAME, INDEX_NAME, NON_UNIQUE",
            "SELECT k.TABLE_NAME, CONCAT_WS(' | ', k.CONSTRAINT_NAME, GROUP_CONCAT(k.COLUMN_NAME ORDER BY k.ORDINAL_POSITION), "
                + "LOWER(k.REFERENCED_TABLE_NAME), GROUP_CONCAT(k.REFERENCED_COLUMN_NAME ORDER BY k.ORDINAL_POSITION), r.DELETE_RULE) "
                + "FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r "
                + "ON r.CONSTRAINT_SCHEMA = k.TABLE_SCHEMA AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME "
                + "WHERE k.TABLE_SCHEMA = DATABASE() GROUP BY k.TABLE_NAME, k.CONSTRAINT_NAME, k.REFERENCED_TABLE_NAME, r.DELETE_RULE"
        };
        List<String> rows = new ArrayList<>();
        try (Connection connection = db.connect()) {
            for (String sql : queries) {
                try (PreparedStatement statement = connection.prepareStatement(sql); ResultSet rs = statement.executeQuery()) {
                    while (rs.next()) {
                        String table = rs.getString(1).toLowerCase(Locale.ROOT);
                        if (tables.contains(table)) {
                            rows.add(table + " | " + rs.getString(2));
                        }
                    }
                }
            }
        }
        rows.sort(null);
        return rows;
    }

    private static long count(MySqlTestDatabase db, String sql) {
        try (Connection connection = db.connect(); PreparedStatement statement = connection.prepareStatement(sql);
             ResultSet rs = statement.executeQuery()) {
            rs.next();
            return rs.getLong(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }
}
