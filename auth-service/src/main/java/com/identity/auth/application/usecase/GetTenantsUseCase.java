package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.TenantResponse;

import java.util.List;

public interface GetTenantsUseCase {
    List<TenantResponse> getActiveTenants();
}
