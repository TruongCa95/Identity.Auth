package com.identity.auth.domain.model;

public class Tenant {
    private final String id;
    private final String name;
    private final boolean active;

    public Tenant(String id, String name, boolean active) {
        this.id = id;
        this.name = name;
        this.active = active;
    }

    public String getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public boolean isActive() {
        return active;
    }
}
