package com.identity.auth.infrastructure.security.authz;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import org.springframework.core.io.ClassPathResource;

import com.identity.auth.infrastructure.security.catalog.AuthServiceCatalog;

import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * Every permission code the running applications implement: the Auth service's own catalog
 * ({@link AuthServiceCatalog}) plus the business API's, exported from its code to
 * {@code authz/core-platform-catalog.json} (kept identical by the business API's tests). Only these codes can be
 * active, and so only these can ever grant anything.
 */
public final class PermissionCatalog {

    public static final String BUSINESS_CATALOG = "authz/core-platform-catalog.json";

    private static final Pattern CODE = Pattern.compile("^[A-Z][A-Z0-9_]*\\.[A-Z][A-Z0-9_]*$");
    private static final Set<String> KINDS = Set.of("ACCESS", "ACTION");
    private static final Set<String> SCOPES = Set.of("TENANT", "PLATFORM");

    /** One catalog permission, as stored in the Permissions table. */
    /** @param unitScopable counts when a role is held in one unit (HR extension); tenant-wide only otherwise */
    public record Entry(String code, String moduleCode, String kind, String scope, boolean delegable, boolean highRisk,
                        String description, boolean unitScopable) {
    }

    /** The exported business catalog file. */
    public record BusinessCatalogFile(String source, List<ModuleFile> modules, List<PermissionFile> permissions) {
    }

    public record ModuleFile(String code, String name) {
    }

    /** @param unitScopable absent in catalogs exported before the HR extension: then tenant-wide only */
    public record PermissionFile(String code, String module, String kind, String scope, boolean delegable,
                                 boolean highRisk, String description, Boolean unitScopable) {
        public boolean isUnitScopable() {
            return Boolean.TRUE.equals(unitScopable);
        }
    }

    private final Map<String, Entry> entries;
    private final Map<String, String> moduleNames;

    private PermissionCatalog(Map<String, Entry> entries, Map<String, String> moduleNames) {
        this.entries = entries;
        this.moduleNames = moduleNames;
    }

    /** Module code → display name, business modules first, in code order. */
    public Map<String, String> moduleNames() {
        return moduleNames;
    }

    public static PermissionCatalog load() {
        BusinessCatalogFile business;
        try (InputStream in = new ClassPathResource(BUSINESS_CATALOG).getInputStream()) {
            business = JsonMapper.builder()
                    .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                    .build()
                    .readValue(in, BusinessCatalogFile.class);
        } catch (IOException e) {
            throw new IllegalStateException("The business permission catalog " + BUSINESS_CATALOG + " cannot be read", e);
        }
        return of(business);
    }

    static PermissionCatalog of(BusinessCatalogFile business) {
        List<String> errors = new ArrayList<>(AuthServiceCatalog.validate());
        Map<String, Entry> entries = new LinkedHashMap<>();

        for (AuthServiceCatalog.Permission p : AuthServiceCatalog.PERMISSIONS) {
            entries.put(p.code(), new Entry(p.code(), p.moduleCode(), p.kind().name(), p.scope().name(), p.delegable(),
                    false, p.description(), false));
        }

        Set<String> ownModules = new HashSet<>();
        AuthServiceCatalog.MODULES.forEach(m -> ownModules.add(m.code()));
        Set<String> businessModules = new HashSet<>();
        if (business == null || business.modules() == null || business.permissions() == null) {
            throw new IllegalStateException("The business permission catalog is empty");
        }
        for (ModuleFile m : business.modules()) {
            if (ownModules.contains(m.code())) errors.add("Module " + m.code() + " is defined by both catalogs.");
            if (!businessModules.add(m.code())) errors.add("Module " + m.code() + " is defined twice.");
        }
        for (PermissionFile p : business.permissions()) {
            if (p.code() == null || !CODE.matcher(p.code()).matches()) errors.add("Permission " + p.code() + " is not <MODULE>.<ACTION>.");
            else if (!p.code().startsWith(p.module() + ".")) errors.add("Permission " + p.code() + " does not belong to " + p.module() + ".");
            if (!businessModules.contains(p.module())) errors.add("Permission " + p.code() + " names unknown module " + p.module() + ".");
            if (!KINDS.contains(p.kind())) errors.add("Permission " + p.code() + " has unknown kind " + p.kind() + ".");
            if (!SCOPES.contains(p.scope())) errors.add("Permission " + p.code() + " has unknown scope " + p.scope() + ".");
            if ("PLATFORM".equals(p.scope())) errors.add("Business permission " + p.code() + " cannot be a platform permission.");
            if (entries.put(p.code(), new Entry(p.code(), p.module(), p.kind(), p.scope(), p.delegable(), p.highRisk(),
                    p.description(), p.isUnitScopable())) != null) {
                errors.add("Permission " + p.code() + " is defined more than once.");
            }
        }
        for (String module : businessModules) {
            long access = business.permissions().stream()
                    .filter(p -> module.equals(p.module()) && "ACCESS".equals(p.kind())).count();
            if (access != 1 || !entries.containsKey(module + ".ACCESS"))
                errors.add("Module " + module + " must define exactly one access permission, " + module + ".ACCESS.");
        }
        if (!errors.isEmpty()) {
            throw new IllegalStateException("Invalid permission catalog:\n" + String.join("\n", errors));
        }
        Map<String, String> names = new LinkedHashMap<>();
        business.modules().stream().sorted(java.util.Comparator.comparing(ModuleFile::code))
                .forEach(m -> names.put(m.code(), m.name()));
        AuthServiceCatalog.MODULES.forEach(m -> names.put(m.code(), m.name()));
        return new PermissionCatalog(Map.copyOf(entries), java.util.Collections.unmodifiableMap(names));
    }

    public Map<String, Entry> entries() {
        return entries;
    }

    public boolean contains(String code) {
        return entries.containsKey(code);
    }
}
