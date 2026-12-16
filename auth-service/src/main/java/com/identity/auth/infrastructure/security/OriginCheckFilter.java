package com.identity.auth.infrastructure.security;

import java.io.IOException;
import java.util.List;
import java.util.Set;

import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Refresh and logout act on the HttpOnly refresh cookie, which the browser attaches on its own. Besides
 * {@code SameSite=Strict}, they are accepted only from a page of an allowed origin: the {@code Origin} header must be
 * present and match the CORS allow-list, otherwise 403. Not a Spring bean: it belongs to one security chain.
 */
public class OriginCheckFilter extends OncePerRequestFilter {

    static final Set<String> COOKIE_ENDPOINTS = Set.of("/api/auth/refresh", "/api/auth/logout");

    private final CorsConfiguration allowedOrigins;

    public OriginCheckFilter(List<String> allowedOriginPatterns) {
        this.allowedOrigins = new CorsConfiguration();
        this.allowedOrigins.setAllowedOriginPatterns(allowedOriginPatterns);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        return !COOKIE_ENDPOINTS.contains(path) || "OPTIONS".equalsIgnoreCase(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String origin = request.getHeader("Origin");
        if (origin == null || origin.isBlank() || "null".equals(origin) || allowedOrigins.checkOrigin(origin) == null) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType("application/json");
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write(
                    "{\"status\":403,\"error\":\"Forbidden\",\"message\":\"Request origin is not allowed\"}");
            return;
        }
        chain.doFilter(request, response);
    }
}
