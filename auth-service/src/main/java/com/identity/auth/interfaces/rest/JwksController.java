package com.identity.auth.interfaces.rest;

import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@Tag(name = "JWKS", description = "JSON Web Key Set Endpoint for Public Key Discovery")
public class JwksController {

    private final RsaKeyProvider rsaKeyProvider;

    public JwksController(RsaKeyProvider rsaKeyProvider) {
        this.rsaKeyProvider = rsaKeyProvider;
    }

    @GetMapping("/.well-known/jwks.json")
    @Operation(summary = "Get JSON Web Key Set for JWT Signature Verification")
    public Map<String, Object> getJwks() {
        return rsaKeyProvider.getJwks();
    }
}
