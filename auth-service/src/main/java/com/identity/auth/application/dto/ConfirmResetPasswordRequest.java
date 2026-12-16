package com.identity.auth.application.dto;

public class ConfirmResetPasswordRequest {
    private String tenantId;
    private String username;
    private String otp;
    private String newPassword;

    public ConfirmResetPasswordRequest() {
    }

    public ConfirmResetPasswordRequest(String tenantId, String username, String otp, String newPassword) {
        this.tenantId = tenantId;
        this.username = username;
        this.otp = otp;
        this.newPassword = newPassword;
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

    public String getOtp() {
        return otp;
    }

    public void setOtp(String otp) {
        this.otp = otp;
    }

    public String getNewPassword() {
        return newPassword;
    }

    public void setNewPassword(String newPassword) {
        this.newPassword = newPassword;
    }
}
