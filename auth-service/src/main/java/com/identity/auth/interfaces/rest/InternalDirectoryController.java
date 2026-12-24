package com.identity.auth.interfaces.rest;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.identity.auth.infrastructure.security.authz.DirectoryService;
import com.identity.auth.infrastructure.security.authz.OrgUnitMessages;

/**
 * Internal user directory for the business API: service tokens only (the internal chain), scope {@code directory.read}.
 * It replaces the business API's direct reads of the Auth tables, so "who holds a permission" has one definition
 * ({@code AuthorizationContextService}) and the Auth database can later be split off. Every call is limited to one
 * tenant; responses are never cached by intermediaries.
 * <ul>
 *   <li>{@code GET  /internal/directory/tenants/{tenantId}/users}: enabled users; or, with {@code permission} (and
 *       optionally {@code includeAdministrators=true}, and {@code orgUnitId} to count what is held in that unit),
 *       those who hold it; or, with {@code roles=A,B} (and optionally {@code orgUnitId}: roles held tenant-wide or in that unit or above it,
 *       unlocked users only), those holding one of the roles.</li>
 *   <li>{@code POST /internal/directory/tenants/{tenantId}/users/lookup {ids}}: the enabled users among the ids.</li>
 *   <li>{@code GET  /internal/directory/tenants/{tenantId}/users/{userId}}: one user, also when disabled (404 if none).</li>
 *   <li>{@code GET  /internal/directory/tenants/{tenantId}/roles}: the tenant's roles.</li>
 *   <li>{@code GET  /internal/directory/tenants/{tenantId}/org-units}: the tenant's organization units, with their status and place in the tree.</li>
 * </ul>
 */
@RestController
@RequestMapping("/internal/directory/tenants/{tenantId}")
public class InternalDirectoryController {

    private static final Pattern ID = Pattern.compile("^[A-Za-z0-9-]{1,36}$");
    private static final Pattern PERMISSION = Pattern.compile("^[A-Z][A-Z0-9_]*\\.[A-Z][A-Z0-9_]*$");
    private static final Pattern ROLE = Pattern.compile("^[A-Za-z0-9_.-]{1,50}$");
    private static final int MAX_IDS = 1000;
    private static final int MAX_ROLES = 50;

    public record LookupRequest(List<String> ids) {
    }

    private final DirectoryService directory;

    public InternalDirectoryController(DirectoryService directory) {
        this.directory = directory;
    }

    @GetMapping("/users")
    @PreAuthorize("@serviceAccess.hasScope('directory.read')")
    public ResponseEntity<?> users(@PathVariable String tenantId,
                                   @RequestParam(required = false) String permission,
                                   @RequestParam(defaultValue = "false") boolean includeAdministrators,
                                   @RequestParam(required = false) String roles,
                                   @RequestParam(required = false) String orgUnitId) {
        requireId(tenantId);
        if (permission != null && roles != null) {
            throw new IllegalArgumentException("Use either permission or roles, not both");
        }
        if (orgUnitId != null && permission == null && roles == null) {
            throw new IllegalArgumentException(OrgUnitMessages.DIRECTORY_UNIT_NEEDS_FILTER);
        }
        if (permission != null) {
            if (!PERMISSION.matcher(permission).matches()) {
                throw new IllegalArgumentException("Invalid permission code");
            }
            if (orgUnitId != null) {
                requireId(orgUnitId);
            }
            return ok(directory.usersWithPermission(tenantId, permission, includeAdministrators, orgUnitId));
        }
        if (roles != null) {
            Set<String> codes = Arrays.stream(roles.split(",")).map(String::trim).filter(s -> !s.isEmpty())
                    .collect(Collectors.toCollection(LinkedHashSet::new));
            if (codes.size() > MAX_ROLES || !codes.stream().allMatch(c -> ROLE.matcher(c).matches())) {
                throw new IllegalArgumentException("Invalid role codes");
            }
            if (orgUnitId == null) {
                return ok(directory.usersWithRoles(tenantId, codes));
            }
            requireId(orgUnitId);
            if (!directory.orgUnitExists(tenantId, orgUnitId)) {
                throw new NoSuchElementException(OrgUnitMessages.UNIT_NOT_FOUND);
            }
            return ok(directory.usersWithRoles(tenantId, codes, orgUnitId));
        }
        return ok(directory.users(tenantId));
    }

    @PostMapping("/users/lookup")
    @PreAuthorize("@serviceAccess.hasScope('directory.read')")
    public ResponseEntity<?> lookup(@PathVariable String tenantId, @RequestBody(required = false) LookupRequest request) {
        requireId(tenantId);
        Set<String> ids = request == null || request.ids() == null ? Set.of() : new LinkedHashSet<>(request.ids());
        if (ids.size() > MAX_IDS || !ids.stream().allMatch(id -> id != null && ID.matcher(id).matches())) {
            throw new IllegalArgumentException("Invalid user ids");
        }
        return ok(directory.usersByIds(tenantId, ids));
    }

    @GetMapping("/users/{userId}")
    @PreAuthorize("@serviceAccess.hasScope('directory.read')")
    public ResponseEntity<?> user(@PathVariable String tenantId, @PathVariable String userId) {
        requireId(tenantId);
        requireId(userId);
        return directory.user(tenantId, userId)
                .<ResponseEntity<?>>map(InternalDirectoryController::ok)
                .orElseGet(() -> ResponseEntity.status(404).cacheControl(CacheControl.noStore()).body(Map.of("error", "not_found")));
    }

    @GetMapping("/roles")
    @PreAuthorize("@serviceAccess.hasScope('directory.read')")
    public ResponseEntity<?> roles(@PathVariable String tenantId) {
        requireId(tenantId);
        return ok(directory.roles(tenantId));
    }

    @GetMapping("/org-units")
    @PreAuthorize("@serviceAccess.hasScope('directory.read')")
    public ResponseEntity<?> orgUnits(@PathVariable String tenantId) {
        requireId(tenantId);
        return ok(directory.orgUnits(tenantId));
    }

    private static void requireId(String value) {
        if (value == null || !ID.matcher(value).matches()) {
            throw new IllegalArgumentException("Invalid id");
        }
    }

    private static ResponseEntity<?> ok(Object body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}
