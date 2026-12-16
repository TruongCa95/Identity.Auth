package com.identity.auth.interfaces.rest;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import com.identity.auth.infrastructure.security.service.ClientCredentialsService;
import com.identity.auth.infrastructure.security.service.ClientCredentialsService.Grant;
import com.identity.auth.infrastructure.security.service.ClientCredentialsService.OAuthError;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;

/**
 * OAuth 2.0 token endpoint for services ({@code client_credentials} only). Clients authenticate with HTTP Basic
 * ({@code client_secret_basic}); credentials in the body and bearer tokens are refused.
 */
@RestController
@Tag(name = "Service tokens", description = "OAuth 2.0 client credentials for service-to-service calls")
public class OAuthTokenController {

    private final ClientCredentialsService clientCredentialsService;

    public OAuthTokenController(ClientCredentialsService clientCredentialsService) {
        this.clientCredentialsService = clientCredentialsService;
    }

    @PostMapping(path = "/oauth2/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    @Operation(summary = "Issue a service token (client_credentials, client_secret_basic)")
    public ResponseEntity<Map<String, Object>> token(
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody(required = false) MultiValueMap<String, String> form) {
        if (form != null && (form.containsKey("client_secret") || form.containsKey("client_assertion"))) {
            throw new OAuthError(400, "invalid_request", "Use HTTP Basic client authentication");
        }
        String[] credentials = basicCredentials(authorization);
        Grant grant = clientCredentialsService.issue(credentials[0], credentials[1],
                single(form, "grant_type"), single(form, "scope"));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", grant.token().value());
        body.put("token_type", "Bearer");
        body.put("expires_in", grant.token().expiresInSeconds());
        body.put("scope", String.join(" ", new java.util.TreeSet<>(grant.scopes())));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).header("Pragma", "no-cache").body(body);
    }

    @ExceptionHandler(OAuthError.class)
    public ResponseEntity<Map<String, String>> oauthError(OAuthError error) {
        ResponseEntity.BodyBuilder response = ResponseEntity.status(error.getStatus())
                .cacheControl(CacheControl.noStore()).header("Pragma", "no-cache");
        if (error.getStatus() == 401) {
            response.header(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"auth-service\"");
        }
        return response.body(Map.of("error", error.getCode(), "error_description", error.getMessage()));
    }

    /** {@code [clientId, secret]} from {@code Authorization: Basic}, form-url-decoded (RFC 6749 section 2.3.1). */
    private static String[] basicCredentials(String authorization) {
        if (authorization == null || !authorization.regionMatches(true, 0, "Basic ", 0, 6)) {
            throw new OAuthError(401, "invalid_client", "Client authentication failed");
        }
        try {
            String decoded = new String(Base64.getDecoder().decode(authorization.substring(6).trim()),
                    StandardCharsets.UTF_8);
            int colon = decoded.indexOf(':');
            if (colon < 1) {
                throw new OAuthError(401, "invalid_client", "Client authentication failed");
            }
            return new String[] {
                    URLDecoder.decode(decoded.substring(0, colon), StandardCharsets.UTF_8),
                    URLDecoder.decode(decoded.substring(colon + 1), StandardCharsets.UTF_8)
            };
        } catch (IllegalArgumentException e) {
            throw new OAuthError(401, "invalid_client", "Client authentication failed");
        }
    }

    private static String single(MultiValueMap<String, String> form, String name) {
        if (form == null || !form.containsKey(name)) {
            return null;
        }
        if (form.get(name).size() != 1) {
            throw new OAuthError(400, "invalid_request", name + " must be given once");
        }
        return form.getFirst(name);
    }
}
