package com.identity.auth.infrastructure.security.authz;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The user directory the business API reads through the internal API (instead of the Auth tables): who a user is,
 * who belongs to a tenant, who holds a role or a permission. Everything is limited to one tenant. Only what the
 * business API needs to address people is returned (id, username, e-mail, names), never credentials or status flags.
 */
@Service
public class DirectoryService {

    /** One user, as the business API's directory needs it. */
    public record DirectoryEntry(String id, String username, String email, String firstName, String lastName) {
    }

    /** One role of the tenant (announcements can be addressed to its holders). */
    public record DirectoryRole(String code, String name) {
    }

    private static final String COLUMNS = "u.Id, u.Username, u.Email, u.FirstName, u.LastName";
    /** Enabled, not deleted users of the tenant: the people notifications and lists are about. */
    private static final String ENABLED = "u.TenantId = ? AND u.IsDeleted = FALSE AND u.IsEnabled = TRUE";
    private static final RowMapper<DirectoryEntry> ENTRY = (rs, i) -> new DirectoryEntry(
            rs.getString("Id"), rs.getString("Username"), rs.getString("Email"), rs.getString("FirstName"), rs.getString("LastName"));

    private final JdbcTemplate jdbc;
    private final AuthorizationContextService contexts;

    public DirectoryService(JdbcTemplate jdbc, AuthorizationContextService contexts) {
        this.jdbc = jdbc;
        this.contexts = contexts;
    }

    /** Every enabled user of the tenant, by username. */
    @Transactional(readOnly = true)
    public List<DirectoryEntry> users(String tenantId) {
        return jdbc.query("SELECT " + COLUMNS + " FROM Users u WHERE " + ENABLED + " ORDER BY u.Username", ENTRY, tenantId);
    }

    /** A user of the tenant, also when disabled (a notification about their own month still reaches them); not when deleted. */
    @Transactional(readOnly = true)
    public Optional<DirectoryEntry> user(String tenantId, String userId) {
        return jdbc.query("SELECT " + COLUMNS + " FROM Users u WHERE u.TenantId = ? AND u.Id = ? AND u.IsDeleted = FALSE",
                ENTRY, tenantId, userId).stream().findFirst();
    }

    /** The enabled users among {@code ids} that belong to the tenant (ids of other tenants are ignored). */
    @Transactional(readOnly = true)
    public List<DirectoryEntry> usersByIds(String tenantId, Collection<String> ids) {
        if (ids.isEmpty()) {
            return List.of();
        }
        List<Object> args = new ArrayList<>();
        args.add(tenantId);
        args.addAll(ids);
        return jdbc.query("SELECT " + COLUMNS + " FROM Users u WHERE " + ENABLED + " AND u.Id IN (" + placeholders(ids.size())
                + ") ORDER BY u.Username", ENTRY, args.toArray());
    }

    /** Enabled users of the tenant holding at least one of the role codes (through a non-deleted role of the tenant). */
    @Transactional(readOnly = true)
    public List<DirectoryEntry> usersWithRoles(String tenantId, Collection<String> roleCodes) {
        if (roleCodes.isEmpty()) {
            return List.of();
        }
        List<Object> args = new ArrayList<>();
        args.add(tenantId);
        args.addAll(roleCodes);
        return jdbc.query("SELECT DISTINCT " + COLUMNS + " FROM Users u "
                        + "JOIN UserRoles ur ON ur.UserId = u.Id JOIN roles r ON r.Id = ur.RoleId "
                        + "WHERE " + ENABLED + " AND r.TenantId = u.TenantId AND r.IsDeleted = FALSE "
                        + "AND r.Code IN (" + placeholders(roleCodes.size()) + ") ORDER BY u.Username",
                ENTRY, args.toArray());
    }

    /** Users the permission matrix lets do {@code permission}; the rule is {@link AuthorizationContextService#holdersOf}. */
    @Transactional(readOnly = true)
    public List<DirectoryEntry> usersWithPermission(String tenantId, String permission, boolean includeAdministrators) {
        return usersByIds(tenantId, contexts.holdersOf(tenantId, permission, includeAdministrators));
    }

    /** The tenant's non-deleted roles, by name. */
    @Transactional(readOnly = true)
    public List<DirectoryRole> roles(String tenantId) {
        return jdbc.query("SELECT Code, Name FROM roles WHERE TenantId = ? AND IsDeleted = FALSE ORDER BY Name",
                (rs, i) -> new DirectoryRole(rs.getString("Code"), rs.getString("Name")), tenantId);
    }

    private static String placeholders(int count) {
        return String.join(", ", Collections.nCopies(count, "?"));
    }
}
