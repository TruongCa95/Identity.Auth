package com.identity.auth.infrastructure.security.authz;

import java.util.Arrays;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Copies {@code security.platform.tenant-ids} (the source of truth) onto {@code tenants.IsPlatform} once at startup,
 * so the database guards and the authorization context know which tenants are platform tenants. Every tenant whose
 * flag changes gets a new policy version in the same transaction.
 */
@Component
public class PlatformTenantSynchronizer implements SmartInitializingSingleton {

    private static final Logger log = LoggerFactory.getLogger(PlatformTenantSynchronizer.class);

    private final JdbcTemplate jdbc;
    private final PolicyVersionService versions;
    private final TransactionTemplate transaction;
    private final List<String> platformTenantIds;

    public PlatformTenantSynchronizer(JdbcTemplate jdbc, PolicyVersionService versions,
                                      PlatformTransactionManager transactionManager,
                                      @Value("${security.platform.tenant-ids:}") String platformTenantIds) {
        this.jdbc = jdbc;
        this.versions = versions;
        this.transaction = new TransactionTemplate(transactionManager);
        this.platformTenantIds = Arrays.stream(platformTenantIds.split(","))
                .map(String::trim).filter(s -> !s.isEmpty()).toList();
    }

    @Override
    public void afterSingletonsInstantiated() {
        sync();
    }

    /** @return the number of tenants whose flag changed */
    public int sync() {
        Integer changed = transaction.execute(status -> {
            List<String> wrong = jdbc.query("SELECT Id, IsPlatform FROM tenants",
                    (rs, i) -> rs.getBoolean(2) != platformTenantIds.contains(rs.getString(1)) ? rs.getString(1) : null)
                    .stream().filter(java.util.Objects::nonNull).toList();
            for (String id : wrong) {
                jdbc.update("UPDATE tenants SET IsPlatform = ? WHERE Id = ?", platformTenantIds.contains(id), id);
                versions.changed(id);
            }
            return wrong.size();
        });
        if (changed != null && changed > 0) {
            log.info("Platform tenant flags synced from configuration: {} tenant(s) changed.", changed);
        }
        return changed == null ? 0 : changed;
    }
}
