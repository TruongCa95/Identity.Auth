package com.identity.auth.infrastructure.security.authz;

import java.time.Instant;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import com.identity.auth.infrastructure.persistence.repository.SpringDataPolicyVersionRepository;

/**
 * The per-tenant authorization policy version (Phase 2, §4.3). Increments only inside the transaction of the change
 * it stands for ({@link Propagation#MANDATORY}): calling it outside a transaction is a programming error and throws,
 * so a change can never commit without its version, nor a version without its change.
 */
@Service
public class PolicyVersionService {

    private final SpringDataPolicyVersionRepository repository;

    public PolicyVersionService(SpringDataPolicyVersionRepository repository) {
        this.repository = repository;
    }

    /** Call in the same transaction as a change to role permissions, role assignments, user or tenant status. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void changed(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("A policy change needs its tenant");
        }
        repository.increment(tenantId, Instant.now());
    }

    /** Call in the same transaction as a change that can alter decisions in every tenant (the catalog). */
    @Transactional(propagation = Propagation.MANDATORY)
    public void changedEverywhere() {
        Instant now = Instant.now();
        repository.incrementExisting(now);
        repository.insertMissing(now);
    }

    /**
     * Locks the tenant's version for the rest of the transaction and checks that the administrator edited what is
     * current: when {@code expectedVersion} is given and differs, someone else changed the tenant's authorization
     * meanwhile and nothing is saved (409). Call before the change, then {@link #changed(String)} after it.
     *
     * @return the version before the change
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public long lockAndCheck(String tenantId, Long expectedVersion) {
        repository.ensure(tenantId, Instant.now());
        long current = repository.lockedVersion(tenantId);
        if (expectedVersion != null && expectedVersion != current) {
            throw new PolicyConflictException(current);
        }
        return current;
    }

    /** The version as seen by the caller's transaction (0 when the tenant has never changed). */
    @Transactional(readOnly = true, propagation = Propagation.SUPPORTS)
    public long current(String tenantId) {
        return repository.currentVersion(tenantId);
    }
}
