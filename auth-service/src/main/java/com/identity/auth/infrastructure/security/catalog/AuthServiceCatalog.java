package com.identity.auth.infrastructure.security.catalog;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Phase F4: the Auth service's own authorization catalog, defined in code (naming D22: dotted UPPER case).
 * Tenant endpoints check these codes ({@code @access.can(...)}); reads that describe the caller's own tenant need
 * only membership ({@code @access.isTenantMember()}); platform endpoints need a platform SYSTEM_ADMIN
 * ({@code @access.isSystemAdmin()}). The .NET modules define their catalogs the same way
 * (BuildingBlocks/Authorization/Catalog).
 */
public final class AuthServiceCatalog {

    public enum Kind { ACCESS, ACTION }

    public enum Scope { TENANT, PLATFORM }

    public record Module(String code, String name) {
        public String accessPermission() {
            return code + ".ACCESS";
        }
    }

    public record Permission(String code, String moduleCode, Kind kind, Scope scope, boolean delegable, String description) {
    }

    public static final String USER_ADMIN = "USER_ADMIN";
    public static final String AUTHZ_ADMIN = "AUTHZ_ADMIN";
    public static final String ORG_ADMIN = "ORG_ADMIN";
    public static final String PLATFORM = "PLATFORM";

    public static final List<Module> MODULES = List.of(
            new Module(USER_ADMIN, "Tenant user administration"),
            new Module(AUTHZ_ADMIN, "Tenant roles and permissions"),
            new Module(ORG_ADMIN, "Tenant organization units"),
            new Module(PLATFORM, "Platform administration (platform tenant only)"));

    public static final List<Permission> PERMISSIONS = List.of(
            tenant("USER_ADMIN.ACCESS", USER_ADMIN, Kind.ACCESS, "Open user administration."),
            tenant("USER_ADMIN.VIEW", USER_ADMIN, Kind.ACTION, "List the tenant's users."),
            tenant("USER_ADMIN.CREATE", USER_ADMIN, Kind.ACTION, "Create a user in the tenant."),
            tenant("USER_ADMIN.UPDATE", USER_ADMIN, Kind.ACTION, "Edit a user, including role assignment."),
            tenant("USER_ADMIN.STATUS", USER_ADMIN, Kind.ACTION, "Enable or disable a user."),
            tenant("USER_ADMIN.PASSWORD_RESET", USER_ADMIN, Kind.ACTION, "Set a new password for a user."),
            tenant("USER_ADMIN.DELETE", USER_ADMIN, Kind.ACTION, "Delete a user."),
            tenant("AUTHZ_ADMIN.ACCESS", AUTHZ_ADMIN, Kind.ACCESS, "Open role and permission administration."),
            tenant("AUTHZ_ADMIN.ROLE_VIEW", AUTHZ_ADMIN, Kind.ACTION, "List the tenant's roles."),
            tenant("AUTHZ_ADMIN.ROLE_CREATE", AUTHZ_ADMIN, Kind.ACTION, "Create a role."),
            tenant("AUTHZ_ADMIN.ROLE_UPDATE", AUTHZ_ADMIN, Kind.ACTION, "Edit a role and its permissions."),
            tenant("AUTHZ_ADMIN.PERMISSION_VIEW", AUTHZ_ADMIN, Kind.ACTION, "List the permission catalog."),
            tenant("AUTHZ_ADMIN.ROLE_DELETE", AUTHZ_ADMIN, Kind.ACTION, "Delete a role nobody holds."),
            tenant("AUTHZ_ADMIN.AUDIT_VIEW", AUTHZ_ADMIN, Kind.ACTION, "View the history of permission changes."),
            tenant("ORG_ADMIN.ACCESS", ORG_ADMIN, Kind.ACCESS, "Open organization unit administration."),
            tenant("ORG_ADMIN.UNIT_VIEW", ORG_ADMIN, Kind.ACTION, "List the tenant's organization units, including inactive ones."),
            tenant("ORG_ADMIN.UNIT_MANAGE", ORG_ADMIN, Kind.ACTION, "Create, rename, move, activate or deactivate a unit, and manage the kinds of unit."),
            platform("PLATFORM.ACCESS", Kind.ACCESS, "Open platform administration."),
            platform("PLATFORM.TENANT_VIEW", Kind.ACTION, "List tenants and view one tenant."),
            platform("PLATFORM.TENANT_CREATE", Kind.ACTION, "Create a tenant."),
            platform("PLATFORM.TENANT_UPDATE", Kind.ACTION, "Edit a tenant."),
            platform("PLATFORM.TENANT_STATUS", Kind.ACTION, "Activate or deactivate a tenant."),
            platform("PLATFORM.TENANT_USER_VIEW", Kind.ACTION, "List a tenant's users."),
            platform("PLATFORM.TENANT_USER_CREATE", Kind.ACTION, "Create a user in a tenant."),
            platform("PLATFORM.TENANT_USER_STATUS", Kind.ACTION, "Enable or disable a tenant's user."),
            platform("PLATFORM.TENANT_USER_PASSWORD_RESET", Kind.ACTION, "Set a new password for a tenant's user."));

    private static final Pattern PERMISSION_CODE = Pattern.compile("^[A-Z][A-Z0-9_]*\\.[A-Z][A-Z0-9_]*$");

    private AuthServiceCatalog() {
    }

    /** Every rule violation; empty when the catalog is valid. */
    public static List<String> validate() {
        List<String> errors = new ArrayList<>();
        Set<String> codes = new HashSet<>();
        Set<String> moduleCodes = MODULES.stream().map(Module::code).collect(Collectors.toSet());

        for (Permission p : PERMISSIONS) {
            if (!codes.add(p.code())) errors.add("Permission " + p.code() + " is defined more than once.");
            if (!PERMISSION_CODE.matcher(p.code()).matches()) errors.add("Permission " + p.code() + " is not <MODULE>.<ACTION>.");
            if (!moduleCodes.contains(p.moduleCode()) || !p.code().startsWith(p.moduleCode() + "."))
                errors.add("Permission " + p.code() + " does not belong to its module " + p.moduleCode() + ".");
            if (PLATFORM.equals(p.moduleCode()) != (p.scope() == Scope.PLATFORM))
                errors.add("Permission " + p.code() + ": platform scope must match the PLATFORM module.");
            if (p.scope() == Scope.PLATFORM && p.delegable()) errors.add("Platform permission " + p.code() + " must not be delegable.");
        }
        for (Module m : MODULES) {
            List<Permission> access = PERMISSIONS.stream()
                    .filter(p -> p.moduleCode().equals(m.code()) && p.kind() == Kind.ACCESS).toList();
            if (access.size() != 1 || !access.get(0).code().equals(m.accessPermission()))
                errors.add("Module " + m.code() + " must define exactly one access permission, " + m.accessPermission() + ".");
        }
        return errors;
    }

    private static Permission tenant(String code, String module, Kind kind, String description) {
        return new Permission(code, module, kind, Scope.TENANT, true, description);
    }

    private static Permission platform(String code, Kind kind, String description) {
        return new Permission(code, PLATFORM, kind, Scope.PLATFORM, false, description);
    }
}
