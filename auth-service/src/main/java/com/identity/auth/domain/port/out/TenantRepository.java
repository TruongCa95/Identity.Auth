package com.identity.auth.domain.port.out;

import com.identity.auth.domain.model.Tenant;

import java.util.List;
import java.util.Optional;

public interface TenantRepository {
    List<Tenant> findAllActive();
    Optional<Tenant> findById(String id);
}
