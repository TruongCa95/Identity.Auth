package com.identity.auth.interfaces.rest;

import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

@RestController
@Tag(name = "JWKS", description = "JSON Web Key Set Endpoint for Public Key Discovery")
public class JwksController {

    private final RsaKeyProvider rsaKeyProvider;
    private final String issuer;

    public JwksController(
            RsaKeyProvider rsaKeyProvider,
            @Value("${jwt.issuer:https://auth.company.com}") String issuer) {
        this.rsaKeyProvider = rsaKeyProvider;
        this.issuer = issuer;
    }

    @GetMapping("/.well-known/jwks.json")
    @Operation(summary = "Get JSON Web Key Set for JWT Signature Verification")
    public Map<String, Object> getJwks() {
        return rsaKeyProvider.getJwks();
    }

    @GetMapping("/.well-known/openid-configuration")
    @Operation(summary = "Get OpenID Connect Configuration")
    public Map<String, Object> getOpenIdConfiguration() {
        Map<String, Object> config = new HashMap<>();
        config.put("issuer", issuer);
        config.put("jwks_uri", "http://localhost:8080/.well-known/jwks.json");
        config.put("response_types_supported", new String[]{"token", "id_token"});
        config.put("subject_types_supported", new String[]{"public"});
        config.put("id_token_signing_alg_values_supported", new String[]{"RS256"});
        return config;
    }
}

