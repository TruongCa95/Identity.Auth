package com.identity.auth.infrastructure.security.authz;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import com.identity.auth.infrastructure.persistence.entity.PermissionEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataPermissionRepository;

/**
 * Makes the Permissions table match the code's catalog, once at startup, before any request is served:
 * <ul>
 *   <li>every catalog code exists, is active and carries its module, kind, scope and description;</li>
 *   <li>every other code (the legacy ones) is inactive, so it grants nothing.</li>
 * </ul>
 * It never creates, changes or removes a grant (RolePermissions): what a role holds is decided only by an
 * administrator or by the signed mapping. When anything changed, every tenant's policy version goes up in the same
 * transaction, so cached contexts are refreshed.
 */
@Component
public class CatalogSynchronizer implements SmartInitializingSingleton {

    private static final Logger log = LoggerFactory.getLogger(CatalogSynchronizer.class);

    private final SpringDataPermissionRepository permissions;
    private final PolicyVersionService versions;
    private final TransactionTemplate transaction;
    private final PermissionCatalog catalog;

    public CatalogSynchronizer(SpringDataPermissionRepository permissions,
                               PolicyVersionService versions,
                               PlatformTransactionManager transactionManager) {
        this.permissions = permissions;
        this.versions = versions;
        this.transaction = new TransactionTemplate(transactionManager);
        this.catalog = PermissionCatalog.load();
    }

    public PermissionCatalog catalog() {
        return catalog;
    }

    @Override
    public void afterSingletonsInstantiated() {
        sync();
    }

    /** @return how many rows changed (0 when the table already matched). */
    public int sync() {
        Integer changed = transaction.execute(status -> {
            Map<String, PermissionEntity> byCode = new HashMap<>();
            permissions.findAll().forEach(p -> byCode.put(p.getCode(), p));
            int inserted = 0;
            int updated = 0;
            int deactivated = 0;

            for (PermissionCatalog.Entry entry : catalog.entries().values()) {
                PermissionEntity row = byCode.get(entry.code());
                if (row == null) {
                    String action = entry.code().substring(entry.code().indexOf('.') + 1);
                    row = new PermissionEntity(UUID.randomUUID().toString(), entry.code(), entry.moduleCode(), action);
                    apply(row, entry);
                    permissions.save(row);
                    inserted++;
                } else if (apply(row, entry)) {
                    permissions.save(row);
                    updated++;
                }
            }
            for (PermissionEntity row : byCode.values()) {
                if (!catalog.contains(row.getCode()) && row.isActive()) {
                    row.setActive(false);
                    permissions.save(row);
                    deactivated++;
                }
            }

            int total = inserted + updated + deactivated;
            if (total > 0) {
                permissions.flush();
                versions.changedEverywhere();
                log.info("Permission catalog synced: {} inserted, {} updated, {} deactivated ({} catalog codes).",
                        inserted, updated, deactivated, catalog.entries().size());
            }
            return total;
        });
        return changed == null ? 0 : changed;
    }

    /** Copies the catalog fields onto the row; true when anything changed. */
    private static boolean apply(PermissionEntity row, PermissionCatalog.Entry entry) {
        boolean same = row.isActive() && !row.isDeleted()
                && Objects.equals(row.getModuleCode(), entry.moduleCode())
                && Objects.equals(row.getKind(), entry.kind())
                && Objects.equals(row.getScope(), entry.scope())
                && row.isDelegable() == entry.delegable()
                && row.isHighRisk() == entry.highRisk()
                && row.isUnitScopable() == entry.unitScopable()
                && Objects.equals(row.getDescription(), entry.description());
        if (same) return false;
        row.setActive(true);
        row.setDeleted(false);
        row.setModuleCode(entry.moduleCode());
        row.setKind(entry.kind());
        row.setScope(entry.scope());
        row.setDelegable(entry.delegable());
        row.setHighRisk(entry.highRisk());
        row.setUnitScopable(entry.unitScopable());
        row.setDescription(entry.description());
        return true;
    }
}
