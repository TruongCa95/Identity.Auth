package com.identity.auth.domain.model;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PermissionCodeUtilsTest {

    @Test
    void buildsCodeFromModuleTabAndAction() {
        assertEquals("timesheet:approval:approve", PermissionCodeUtils.buildCode("timesheet", "approval", "approve"));
    }

    @Test
    void normalizesInputValues() {
        assertEquals("timesheet:approval:approve", PermissionCodeUtils.buildCode(" Timesheet ", " Approval ", " approve "));
    }

    @Test
    void buildsReadableDisplayName() {
        assertEquals("Timesheet - Approval - Approve", PermissionCodeUtils.buildDisplayName("timesheet", "approval", "approve"));
    }
}
