package com.identity.auth.application.usecase;

import com.identity.auth.application.dto.TenantResponse;
import com.identity.auth.domain.port.out.TenantRepository;

import java.util.List;
import java.util.stream.Collectors;

public class GetTenantsUseCaseImpl implements GetTenantsUseCase {

    private final TenantRepository tenantRepository;

    public GetTenantsUseCaseImpl(TenantRepository tenantRepository) {
        this.tenantRepository = tenantRepository;
    }

    @Override
    public List<TenantResponse> getActiveTenants() {
        return tenantRepository.findAllActive().stream()
                .map(t -> new TenantResponse(t.getId(), t.getName()))
                .collect(Collectors.toList());
    }
}
