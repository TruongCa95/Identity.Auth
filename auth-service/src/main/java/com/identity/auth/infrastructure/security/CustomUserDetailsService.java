package com.identity.auth.infrastructure.security;

import com.identity.auth.domain.port.out.UserCredentialRepository;
import com.identity.auth.domain.model.UserAccount;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class CustomUserDetailsService implements UserDetailsService {
    private final UserCredentialRepository userCredentialRepository;

    public CustomUserDetailsService(UserCredentialRepository userCredentialRepository) {
        this.userCredentialRepository = userCredentialRepository;
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        UserAccount user = userCredentialRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        List<String> authorities = new java.util.ArrayList<>();
        authorities.add("ROLE_" + user.getRole());
        if (user.getPermissions() != null) {
            authorities.addAll(user.getPermissions());
        }

        return new CustomUserDetails(user.getUsername(), user.getPasswordHash(), true, authorities);
    }
}
