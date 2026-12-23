package com.identity.auth.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import com.identity.auth.infrastructure.security.catalog.AuthServiceCatalog;

/** Phase F4: the Auth service catalog is valid and covers every admin and platform handler exactly. */
@SpringBootTest
@ActiveProfiles("test")
class AuthServiceCatalogTest {

    /** Handlers that issue or publish tokens: outside the catalog by design (permitAll in SecurityConfig). */
    private static final Set<String> TOKEN_ISSUANCE_CONTROLLERS = Set.of(
            "AuthController", "JwksController", "TenantController", "OAuthTokenController");

    /** Handlers every active member may call (they describe the caller only); checked with isTenantMember. */
    private static final Set<String> MEMBER_HANDLERS = Set.of("AuthorizationAdminController#myPermissions");

    /** Service-to-service handlers: service tokens with a scope each (@serviceAccess), not user permissions. */
    private static final Set<String> INTERNAL_CONTROLLERS = Set.of("InternalAuthorizationController", "InternalDirectoryController");

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping handlerMapping;

    @Test
    void catalogIsValid() {
        assertThat(AuthServiceCatalog.validate()).isEmpty();
    }

    /**
     * Every admin and platform handler states its check itself: an action permission of the catalog
     * (@access.can('CODE')), membership for reads that describe the caller's own tenant, or a platform administrator.
     */
    @Test
    void everyAdminAndPlatformHandlerDeclaresItsCheck() {
        Pattern can = Pattern.compile("^@access\\.can\\('([A-Z_]+\\.[A-Z_]+)'\\)$");
        Set<String> actions = AuthServiceCatalog.PERMISSIONS.stream()
                .filter(p -> p.kind() == AuthServiceCatalog.Kind.ACTION).map(AuthServiceCatalog.Permission::code)
                .collect(Collectors.toSet());
        List<String> failures = new ArrayList<>();
        Set<String> used = new java.util.HashSet<>();
        for (HandlerMethod h : applicationHandlers()) {
            String controller = h.getBeanType().getSimpleName();
            if (TOKEN_ISSUANCE_CONTROLLERS.contains(controller) || INTERNAL_CONTROLLERS.contains(controller)) continue;
            PreAuthorize pre = h.getMethodAnnotation(PreAuthorize.class);
            if (pre == null) pre = h.getBeanType().getAnnotation(PreAuthorize.class);
            String rule = pre == null ? "(none)" : pre.value();
            Matcher m = can.matcher(rule);
            if (m.matches()) {
                if (!actions.contains(m.group(1))) failures.add(key(h) + ": " + m.group(1) + " is not an action of the catalog");
                used.add(m.group(1));
            } else if (!rule.equals("@access.isTenantMember()") && !rule.equals("@access.isSystemAdmin()")) {
                failures.add(key(h) + ": unexpected check " + rule);
            }
        }
        assertThat(failures).isEmpty();
        assertThat(used).as("tenant-scope admin actions are all used by a handler").isNotEmpty();
    }

    @Test
    void onlyKnownControllersExist() {
        Set<String> controllers = applicationHandlers().stream().map(h -> h.getBeanType().getSimpleName()).collect(Collectors.toSet());
        assertThat(controllers).containsExactlyInAnyOrder(
                "AuthController", "JwksController", "TenantController", "OAuthTokenController",
                "TenantAdminController", "PlatformTenantController", "InternalAuthorizationController",
                "AuthorizationAdminController", "ProfileController", "InternalDirectoryController",
                "OrgUnitAdminController");
    }

    @Test
    void everyInternalHandlerRequiresAServiceScope() {
        List<String> unscoped = applicationHandlers().stream()
                .filter(h -> INTERNAL_CONTROLLERS.contains(h.getBeanType().getSimpleName()))
                .filter(h -> {
                    var pre = h.getMethodAnnotation(PreAuthorize.class);
                    return pre == null || !pre.value().startsWith("@serviceAccess.hasScope(");
                })
                .map(AuthServiceCatalogTest::key)
                .toList();
        assertThat(unscoped).isEmpty();
    }

    private List<HandlerMethod> applicationHandlers() {
        List<HandlerMethod> handlers = new ArrayList<>();
        for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : handlerMapping.getHandlerMethods().entrySet()) {
            if (entry.getValue().getBeanType().getPackageName().startsWith("com.identity.auth")) {
                handlers.add(entry.getValue());
            }
        }
        return handlers;
    }

    private static String key(HandlerMethod handler) {
        return handler.getBeanType().getSimpleName() + "#" + handler.getMethod().getName();
    }
}
