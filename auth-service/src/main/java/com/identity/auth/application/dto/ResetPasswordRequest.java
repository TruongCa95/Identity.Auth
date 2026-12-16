package com.identity.auth.application.dto;

public class ResetPasswordRequest {
    private String tenantId;
    private String username;
    private String email;

    public ResetPasswordRequest() {
    }

    public ResetPasswordRequest(String tenantId, String username, String email) {
        this.tenantId = tenantId;
        this.username = username;
        this.email = email;
    }

    public String getTenantId() {
        return tenantId;
    }

    public void setTenantId(String tenantId) {
        this.tenantId = tenantId;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }
}
