package com.identity.auth.infrastructure.security.authz;

import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * One tenant's organization tree, as parent links: who is above or below whom. Immutable. A role held in a unit counts
 * in that unit and in every unit below it, so "below" and "above" are the only questions the authorization rules ask.
 * Units that are not in the tree (deleted, or of another tenant) have no relatives.
 */
public final class OrgUnitTree {

    private final Map<String, String> parentOf;
    private final Map<String, Set<String>> childrenOf = new HashMap<>();

    /** @param parentOf unit id → parent id (null for a top-level unit); every unit of the tenant is a key */
    public OrgUnitTree(Map<String, String> parentOf) {
        this.parentOf = Map.copyOf(withoutNulls(parentOf));
        parentOf.forEach((id, parent) -> {
            if (parent != null) childrenOf.computeIfAbsent(parent, k -> new HashSet<>()).add(id);
        });
    }

    /** {@code Map.copyOf} refuses null values: a top-level unit is stored with an empty parent. */
    private static Map<String, String> withoutNulls(Map<String, String> source) {
        Map<String, String> copy = new HashMap<>();
        source.forEach((id, parent) -> copy.put(id, parent == null ? "" : parent));
        return copy;
    }

    public boolean contains(String unitId) {
        return parentOf.containsKey(unitId);
    }

    /** The unit and every unit below it, at any depth. Empty for an unknown unit. */
    public Set<String> selfAndDescendants(String unitId) {
        Set<String> result = new LinkedHashSet<>();
        if (!contains(unitId)) return result;
        Deque<String> pending = new ArrayDeque<>();
        pending.add(unitId);
        while (!pending.isEmpty()) {
            String next = pending.poll();
            if (result.add(next)) pending.addAll(childrenOf.getOrDefault(next, Set.of()));
        }
        return result;
    }

    /** The unit and every unit above it up to the top. Empty for an unknown unit. */
    public Set<String> selfAndAncestors(String unitId) {
        Set<String> result = new LinkedHashSet<>();
        String current = unitId;
        while (current != null && !current.isEmpty() && contains(current) && result.add(current)) {
            current = parentOf.get(current);
        }
        return result;
    }

    /** Whether making {@code newParentId} the parent of {@code unitId} would put a unit below itself. */
    public boolean wouldCreateCycle(String unitId, String newParentId) {
        return newParentId != null && selfAndDescendants(unitId).contains(newParentId);
    }

    /** Every unit of the tree below or equal to any of the given units. */
    public Set<String> selfAndDescendants(Collection<String> unitIds) {
        Set<String> result = new LinkedHashSet<>();
        unitIds.forEach(id -> result.addAll(selfAndDescendants(id)));
        return result;
    }
}
