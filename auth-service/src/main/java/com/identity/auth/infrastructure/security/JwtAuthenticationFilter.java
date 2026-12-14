package com.identity.auth.infrastructure.security;

import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    /** Request attribute set when the bearer token was valid but expired. */
    public static final String EXPIRED_ATTRIBUTE = "jwt.expired";

    private final RsaKeyProvider rsaKeyProvider;

    public JwtAuthenticationFilter(RsaKeyProvider rsaKeyProvider) {
        this.rsaKeyProvider = rsaKeyProvider;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7);
            try {
                Claims claims = Jwts.parser()
                        .verifyWith(rsaKeyProvider.getPublicKey())
                        .build()
                        .parseSignedClaims(token)
                        .getPayload();

                String username = claims.getSubject();
                Object roleObj = claims.get("role");
                java.util.List<String> rolesList = new java.util.ArrayList<>();
                if (roleObj instanceof java.util.List<?>) {
                    for (Object r : (java.util.List<?>) roleObj) {
                        if (r != null) rolesList.add("ROLE_" + r.toString());
                    }
                } else if (roleObj != null) {
                    rolesList.add("ROLE_" + roleObj.toString());
                }

                CustomUserDetails userDetails = new CustomUserDetails(
                        username,
                        "",
                        true,
                        rolesList
                );

                UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                        userDetails, null, userDetails.getAuthorities()
                );
                SecurityContextHolder.getContext().setAuthentication(authentication);
            } catch (ExpiredJwtException e) {
                // Expected once the short-lived access token runs out: the client must call /refresh.
                // Leave the request unauthenticated (public endpoints such as /refresh still work) and let
                // the entry point answer 401 on protected ones. No stack trace: this is not a server error.
                request.setAttribute(EXPIRED_ATTRIBUTE, Boolean.TRUE);
                logger.debug("JWT expired: " + e.getMessage());
            } catch (JwtException | IllegalArgumentException e) {
                // Malformed, wrongly signed or empty token: the caller is simply unauthenticated.
                logger.warn("JWT rejected: " + e.getMessage());
            } catch (Exception e) {
                logger.error("JWT authentication failed: " + e.getMessage(), e);
            }
        }
        filterChain.doFilter(request, response);
    }
}
