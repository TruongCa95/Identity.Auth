package com.identity.auth.application.dto;

/** Login: the tenant is required (D4: an account belongs to one tenant). {@code audience} is optional. */
public class LoginRequest {
    private String tenantId;
    private String username;
    private String password;
    private String audience;

    public LoginRequest() {
    }

    public LoginRequest(String tenantId, String username, String password) {
        this.tenantId = tenantId;
        this.username = username;
        this.password = password;
    }

    public LoginRequest(String tenantId, String username, String password, String audience) {
        this(tenantId, username, password);
        this.audience = audience;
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

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    public String getAudience() {
        return audience;
    }

    public void setAudience(String audience) {
        this.audience = audience;
    }
}
