package com.identity.auth.interfaces.rest;

import java.util.Map;
import java.util.regex.Pattern;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.identity.auth.infrastructure.security.AccessTokenVerifier;
import com.identity.auth.infrastructure.security.JwtAuthenticationFilter.Kind;
import com.identity.auth.infrastructure.security.TokenPrincipal;
import com.identity.auth.infrastructure.security.authz.AuthorizationContextService;
import com.identity.auth.infrastructure.security.authz.AuthorizationContextService.AuthorizationContext;
import com.identity.auth.infrastructure.security.authz.PolicyVersionService;
import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;

/**
 * Internal authorization API for the business API (Phase 2). Service tokens only (the internal chain), each endpoint
 * with its own scope. Responses hold codes and ids only, and are never cached by intermediaries.
 * <ul>
 *   <li>{@code GET /internal/authz/tenants/{tenantId}/version}: the tenant's policy version.</li>
 *   <li>{@code POST /internal/authz/context {subjectToken}}: the context of the user who presented the token. The
 *       caller passes the user's own business-API access token, verified here with every check the business API
 *       applies, so a service can ask only about users that are actually calling it, never about an arbitrary id.</li>
 * </ul>
 */
@RestController
@RequestMapping("/internal/authz")
public class InternalAuthorizationController {

    private static final Pattern TENANT_ID = Pattern.compile("^[A-Za-z0-9-]{1,36}$");

    public record ContextRequest(String subjectToken) {
    }

    private final AuthorizationContextService contexts;
    private final PolicyVersionService versions;
    private final AccessTokenVerifier verifier;
    private final String businessAudience;

    public InternalAuthorizationController(AuthorizationContextService contexts,
                                           PolicyVersionService versions,
                                           RsaKeyProvider rsaKeyProvider,
                                           @Value("${jwt.issuer:https://auth.company.com}") String issuer,
                                           @Value("${jwt.audiences.business:core-platform-api}") String businessAudience) {
        this.contexts = contexts;
        this.versions = versions;
        this.verifier = new AccessTokenVerifier(rsaKeyProvider, issuer);
        this.businessAudience = businessAudience;
    }

    @GetMapping("/tenants/{tenantId}/version")
    @PreAuthorize("@serviceAccess.hasScope('authz.version.read')")
    public ResponseEntity<Map<String, Object>> version(@PathVariable String tenantId) {
        if (!TENANT_ID.matcher(tenantId).matches()) {
            return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", "invalid_tenant"));
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(Map.of("tenantId", tenantId, "version", versions.current(tenantId)));
    }

    @PostMapping("/context")
    @PreAuthorize("@serviceAccess.hasScope('authz.context.read')")
    public ResponseEntity<?> context(@RequestBody(required = false) ContextRequest request) {
        TokenPrincipal subject;
        try {
            if (request == null || request.subjectToken() == null || request.subjectToken().isBlank()) {
                throw new IllegalArgumentException("No subject token");
            }
            subject = (TokenPrincipal) verifier.verify(request.subjectToken(), businessAudience, Kind.USER);
        } catch (RuntimeException e) {
            // Expired, wrongly signed, wrong audience or shape: the business API must treat the caller as unauthenticated.
            return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", "invalid_subject_token"));
        }
        AuthorizationContext context = contexts.contextFor(subject.userId(), subject.tenantId());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(context);
    }
}
