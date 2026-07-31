package com.identity.auth.domain.port.out;

import com.identity.auth.domain.model.UserAccount;

public interface TokenGenerator {
    String generateAccessToken(UserAccount userAccount);
}
