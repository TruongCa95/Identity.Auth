package com.identity.auth.infrastructure.security.ratelimit;

import java.io.IOException;

import org.springframework.web.filter.OncePerRequestFilter;

import com.identity.auth.infrastructure.security.ratelimit.RateLimiter.Bucket;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Per-IP limits on the unauthenticated endpoints that check secrets (login, client credentials, password reset).
 * The IP is the connection's remote address; forwarded headers are only honoured if the server is configured to
 * trust its proxy ({@code server.forward-headers-strategy}). Not a Spring bean: it belongs to one security chain.
 */
public class RateLimitFilter extends OncePerRequestFilter {

    private final RateLimiter rateLimiter;

    public RateLimitFilter(RateLimiter rateLimiter) {
        this.rateLimiter = rateLimiter;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Bucket bucket = bucketFor(request);
        if (bucket != null) {
            try {
                rateLimiter.consume(bucket, request.getRemoteAddr());
            } catch (RateLimitExceededException e) {
                writeTooManyRequests(response, e.getRetryAfterSeconds());
                return;
            }
        }
        chain.doFilter(request, response);
    }

    private static Bucket bucketFor(HttpServletRequest request) {
        if (!"POST".equalsIgnoreCase(request.getMethod())) {
            return null;
        }
        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (path.equals("/api/auth/login")) {
            return Bucket.LOGIN_IP;
        }
        if (path.equals("/oauth2/token")) {
            return Bucket.TOKEN_IP;
        }
        if (path.startsWith("/api/auth/reset-password/")) {
            return Bucket.RESET_IP;
        }
        return null;
    }

    public static void writeTooManyRequests(HttpServletResponse response, long retryAfterSeconds) throws IOException {
        response.setStatus(429);
        response.setHeader("Retry-After", String.valueOf(retryAfterSeconds));
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write(
                "{\"status\":429,\"error\":\"Too Many Requests\",\"message\":\"Too many attempts. Please try again later.\"}");
    }
}
