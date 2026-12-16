package com.identity.auth.infrastructure.security;

import java.io.IOException;
import java.util.List;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Authenticates a request from its bearer token, for one security chain. The checks are those of
 * {@link AccessTokenVerifier} with this chain's audience and kind of caller; anything else leaves the request
 * unauthenticated (401). Role and permission claims are never read here.
 * <p>
 * Not a Spring bean on purpose: a bean filter would also be registered for every request by the servlet container.
 */
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    public enum Kind { USER, SERVICE }

    /** Request attribute set when the bearer token was valid but expired. */
    public static final String EXPIRED_ATTRIBUTE = "jwt.expired";

    private final AccessTokenVerifier verifier;
    private final String audience;
    private final Kind kind;

    public JwtAuthenticationFilter(RsaKeyProvider rsaKeyProvider, String issuer, String audience, Kind kind) {
        this.verifier = new AccessTokenVerifier(rsaKeyProvider, issuer);
        this.audience = audience;
        this.kind = kind;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            try {
                Object principal = verifier.verify(authHeader.substring(7), audience, kind);
                SecurityContextHolder.getContext().setAuthentication(
                        new UsernamePasswordAuthenticationToken(principal, null, List.of()));
            } catch (ExpiredJwtException e) {
                // Expected once the short-lived access token runs out: the client must refresh.
                request.setAttribute(EXPIRED_ATTRIBUTE, Boolean.TRUE);
                logger.debug("JWT expired");
            } catch (JwtException | IllegalArgumentException e) {
                // Malformed, wrongly signed or typed, wrong issuer/audience/key or wrong kind: unauthenticated.
                // The token itself is never logged.
                logger.warn("JWT rejected: " + e.getClass().getSimpleName());
            } catch (Exception e) {
                logger.error("JWT authentication failed: " + e.getClass().getSimpleName());
            }
        }
        filterChain.doFilter(request, response);
    }
}
