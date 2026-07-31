package com.identity.auth.application.dto;

public class TenantResponse {
    private final String id;
    private final String name;

    public TenantResponse(String id, String name) {
        this.id = id;
        this.name = name;
    }

    public String getId() {
        return id;
    }

    public String getName() {
        return name;
    }
}
