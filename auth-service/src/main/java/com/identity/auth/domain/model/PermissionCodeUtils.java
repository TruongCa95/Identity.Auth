package com.identity.auth.domain.model;

import java.util.Locale;

public final class PermissionCodeUtils {

    private PermissionCodeUtils() {
    }

    public static String buildCode(String resource, String tab, String action) {
        return String.format(Locale.ROOT, "%s:%s:%s",
                normalize(resource),
                normalize(tab),
                normalize(action));
    }

    public static String buildDisplayName(String resource, String tab, String action) {
        return String.format(Locale.ROOT, "%s - %s - %s",
                capitalize(normalize(resource)),
                capitalize(normalize(tab)),
                capitalize(normalize(action)));
    }

    public static String normalize(String value) {
        if (value == null) {
            return "";
        }
        return value.trim().toLowerCase(Locale.ROOT);
    }

    public static String capitalize(String value) {
        if (value == null || value.isBlank()) {
            return "";
        }
        return value.substring(0, 1).toUpperCase(Locale.ROOT) + value.substring(1);
    }
}
