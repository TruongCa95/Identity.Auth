package com.identity.auth.infrastructure.security;

import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.TenantEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.security.authz.AuthorizationContextService;
import com.identity.auth.infrastructure.security.authz.CatalogSynchronizer;
import com.identity.auth.infrastructure.security.authz.PermissionCatalog;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Authorization checks for the admin and platform endpoints, evaluated against the database on every call.
 * <p>
 * The token only proves who the caller is (user id + tenant). Whether that user still exists, is enabled and holds
 * a role is read from the Users/Roles tables, so a role claim in a token can never grant access by itself.
 * Used from {@code @PreAuthorize("@access.…")}.
 */
@Component("access")
public class CurrentUserAccess {

    public static final String SYSTEM_ADMIN = "SYSTEM_ADMIN";

    /** Role codes a tenant administrator may never create or assign. */
    public static final Set<String> RESERVED_ROLE_CODES = Set.of(SYSTEM_ADMIN);

    private final SpringDataUserCredentialRepository userRepository;
    private final SpringDataTenantRepository tenantRepository;
    private final Set<String> platformTenantIds;
    private final AuthorizationContextService contexts;
    private final CatalogSynchronizer catalog;

    public CurrentUserAccess(SpringDataUserCredentialRepository userRepository,
                             SpringDataTenantRepository tenantRepository,
                             @Value("${security.platform.tenant-ids:}") String platformTenantIds,
                             AuthorizationContextService contexts,
                             CatalogSynchronizer catalog) {
        this.userRepository = userRepository;
        this.tenantRepository = tenantRepository;
        this.contexts = contexts;
        this.catalog = catalog;
        this.platformTenantIds = Arrays.stream(platformTenantIds.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    /** The authenticated user token's subject and tenant, if the request carries a valid token. */
    public Optional<TokenPrincipal> principal() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.isAuthenticated()
                && authentication.getPrincipal() instanceof TokenPrincipal principal) {
            return Optional.of(principal);
        }
        return Optional.empty();
    }

    /** The tenant of the authenticated caller. Never taken from headers or parameters. */
    public String requireTenantId() {
        return principal().map(TokenPrincipal::tenantId)
                .orElseThrow(() -> new AccessDeniedException("Authentication required"));
    }

    /**
     * The caller's active account: found by the token's subject (user id), belonging to the token's tenant, not
     * deleted, enabled and unlocked, in a tenant that is still active. Usernames are never used to find the caller.
     */
    @Transactional(readOnly = true)
    public Optional<UserAccountEntity> currentUser() {
        return principal().flatMap(p -> userRepository.findById(p.userId())
                        .filter(u -> p.tenantId().equals(u.getTenantId())))
                .filter(u -> !u.isDeleted() && u.isEnabled() && !u.isLocked())
                .filter(u -> tenantRepository.findById(u.getTenantId()).map(TenantEntity::isActive).orElse(false));
    }

    /** Any active user of the token's tenant. */
    @Transactional(readOnly = true)
    public boolean isTenantMember() {
        return currentUser().isPresent();
    }

    /**
     * Phase 3: an active user of the token's tenant whose effective permissions (read from the database now) include
     * the permission and, for an action, its module's access permission. Only tenant-scope catalog codes qualify.
     */
    @Transactional(readOnly = true)
    public boolean can(String permission) {
        PermissionCatalog.Entry entry = catalog.catalog().entries().get(permission);
        if (entry == null || !"TENANT".equals(entry.scope())) {
            return false;
        }
        return currentUser().map(u -> {
            Set<String> held = Set.copyOf(contexts.contextFor(u.getId(), u.getTenantId()).permissions());
            return held.contains(permission) && ("ACCESS".equals(entry.kind()) || held.contains(entry.moduleCode() + ".ACCESS"));
        }).orElse(false);
    }

    /**
     * An active user holding SYSTEM_ADMIN in one of the configured platform tenants. A SYSTEM_ADMIN role that
     * exists in any other tenant is ignored, so a tenant can never promote one of its users to platform level.
     */
    @Transactional(readOnly = true)
    public boolean isSystemAdmin() {
        return currentUser()
                .filter(u -> platformTenantIds.contains(u.getTenantId()))
                .map(u -> holdsRole(u, SYSTEM_ADMIN))
                .orElse(false);
    }

    public static boolean isReservedRoleCode(String roleCode) {
        return roleCode != null && RESERVED_ROLE_CODES.stream().anyMatch(r -> r.equalsIgnoreCase(roleCode.trim()));
    }

    private static boolean holdsRole(UserAccountEntity user, String roleCode) {
        return user.getRoles().stream().anyMatch(r -> isActiveRoleOfTenant(r, user.getTenantId(), roleCode));
    }

    private static boolean isActiveRoleOfTenant(RoleEntity role, String tenantId, String roleCode) {
        return !role.isDeleted()
                && tenantId.equals(role.getTenantId())
                && roleCode.equalsIgnoreCase(role.getCode());
    }
}
