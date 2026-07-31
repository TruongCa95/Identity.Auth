package com.identity.auth.infrastructure.persistence.adapter;

import com.identity.auth.domain.model.Tenant;
import com.identity.auth.domain.port.out.TenantRepository;
import com.identity.auth.infrastructure.persistence.repository.SpringDataTenantRepository;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@Component
public class JpaTenantRepositoryAdapter implements TenantRepository {

    private final SpringDataTenantRepository repository;

    public JpaTenantRepositoryAdapter(SpringDataTenantRepository repository) {
        this.repository = repository;
    }

    @Override
    public List<Tenant> findAllActive() {
        return repository.findActiveTenants().stream()
                .map(entity -> new Tenant(entity.getId(), entity.getName(), entity.isActive()))
                .collect(Collectors.toList());
    }

    @Override
    public Optional<Tenant> findById(String id) {
        return repository.findById(id)
                .map(entity -> new Tenant(entity.getId(), entity.getName(), entity.isActive()));
    }
}
