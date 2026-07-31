package com.identity.auth.interfaces.rest;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.application.dto.TenantResponse;
import com.identity.auth.application.usecase.GetTenantsUseCase;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/tenants")
@Tag(name = "Tenants", description = "Public Tenant Discovery API for Client Applications")
public class TenantController {

    private final GetTenantsUseCase getTenantsUseCase;

    public TenantController(GetTenantsUseCase getTenantsUseCase) {
        this.getTenantsUseCase = getTenantsUseCase;
    }

    @GetMapping
    @Operation(summary = "Get list of active tenant organizations")
    public ResponseEntity<ApiResponse<List<TenantResponse>>> getActiveTenants() {
        List<TenantResponse> tenants = getTenantsUseCase.getActiveTenants();
        return ResponseEntity.ok(ApiResponse.success("Active tenants retrieved successfully", tenants));
    }
}
