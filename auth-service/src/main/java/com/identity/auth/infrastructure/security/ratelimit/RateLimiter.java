package com.identity.auth.infrastructure.security.ratelimit;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * In-memory fixed-window rate limits (one instance; no shared store by design, see the Phase 1 notes). Each rule is
 * configured as {@code limit/windowSeconds}. Windows are kept per bucket and key (client IP or tenant+username).
 */
@Component
public class RateLimiter {

    public enum Bucket {
        /** Login requests per client IP. */
        LOGIN_IP,
        /** Failed logins per tenant + username. */
        LOGIN_FAILURE,
        /** {@code /oauth2/token} requests per client IP. */
        TOKEN_IP,
        /** Password-reset requests and confirmations per client IP. */
        RESET_IP,
        /** Failed reset confirmations (wrong one-time code) per tenant + username. */
        RESET_FAILURE
    }

    record Rule(int limit, Duration window) {
        static Rule parse(String value) {
            String[] parts = value.trim().split("/");
            if (parts.length != 2) {
                throw new IllegalArgumentException("Rate limit must be 'limit/windowSeconds': " + value);
            }
            int limit = Integer.parseInt(parts[0].trim());
            long seconds = Long.parseLong(parts[1].trim());
            if (limit < 1 || seconds < 1) {
                throw new IllegalArgumentException("Rate limit must be positive: " + value);
            }
            return new Rule(limit, Duration.ofSeconds(seconds));
        }
    }

    private static final class Window {
        private final Instant start;
        private int count;

        private Window(Instant start) {
            this.start = start;
        }
    }

    private static final int CLEANUP_THRESHOLD = 10_000;

    private final Map<Bucket, Rule> rules = new EnumMap<>(Bucket.class);
    private final Map<String, Window> windows = new ConcurrentHashMap<>();
    private final Clock clock;

    @Autowired
    public RateLimiter(@Value("${security.rate-limit.login-per-ip:20/60}") String loginPerIp,
                       @Value("${security.rate-limit.login-failures-per-account:5/60}") String loginFailures,
                       @Value("${security.rate-limit.token-per-ip:30/60}") String tokenPerIp,
                       @Value("${security.rate-limit.reset-per-ip:10/300}") String resetPerIp,
                       @Value("${security.rate-limit.reset-failures-per-account:5/300}") String resetFailures) {
        this(Clock.systemUTC(), Map.of(
                Bucket.LOGIN_IP, Rule.parse(loginPerIp),
                Bucket.LOGIN_FAILURE, Rule.parse(loginFailures),
                Bucket.TOKEN_IP, Rule.parse(tokenPerIp),
                Bucket.RESET_IP, Rule.parse(resetPerIp),
                Bucket.RESET_FAILURE, Rule.parse(resetFailures)));
    }

    RateLimiter(Clock clock, Map<Bucket, Rule> rules) {
        this.clock = clock;
        this.rules.putAll(rules);
        for (Bucket bucket : Bucket.values()) {
            if (!this.rules.containsKey(bucket)) {
                throw new IllegalArgumentException("No rate limit for " + bucket);
            }
        }
    }

    /** Counts one request; throws when the window's limit is already used up. */
    public void consume(Bucket bucket, String key) {
        Instant now = clock.instant();
        Rule rule = rules.get(bucket);
        Window window = windows.compute(id(bucket, key), (k, w) -> {
            Window current = w == null || expired(w, rule, now) ? new Window(now) : w;
            current.count++;
            return current;
        });
        if (window.count > rule.limit()) {
            throw new RateLimitExceededException(retryAfter(window, rule, now));
        }
        cleanupIfLarge(now);
    }

    /** Throws if the key has used up its limit (for failure buckets: checked before the attempt). */
    public void check(Bucket bucket, String key) {
        Instant now = clock.instant();
        Rule rule = rules.get(bucket);
        Window window = windows.get(id(bucket, key));
        if (window != null && !expired(window, rule, now) && window.count >= rule.limit()) {
            throw new RateLimitExceededException(retryAfter(window, rule, now));
        }
    }

    /** Records one failure without throwing. */
    public void recordFailure(Bucket bucket, String key) {
        Instant now = clock.instant();
        Rule rule = rules.get(bucket);
        windows.compute(id(bucket, key), (k, w) -> {
            Window current = w == null || expired(w, rule, now) ? new Window(now) : w;
            current.count++;
            return current;
        });
        cleanupIfLarge(now);
    }

    public void reset(Bucket bucket, String key) {
        windows.remove(id(bucket, key));
    }

    /** A key for per-account buckets. The username is compared case-insensitively, like MySQL does. */
    public static String accountKey(String tenantId, String username) {
        return (tenantId == null ? "" : tenantId.trim()) + "\u0000"
                + (username == null ? "" : username.trim().toLowerCase(java.util.Locale.ROOT));
    }

    private static String id(Bucket bucket, String key) {
        return bucket.name() + "\u0000" + (key == null ? "" : key);
    }

    private static boolean expired(Window window, Rule rule, Instant now) {
        return !now.isBefore(window.start.plus(rule.window()));
    }

    private static long retryAfter(Window window, Rule rule, Instant now) {
        long seconds = Duration.between(now, window.start.plus(rule.window())).toSeconds();
        return Math.max(1, seconds + 1);
    }

    private void cleanupIfLarge(Instant now) {
        if (windows.size() > CLEANUP_THRESHOLD) {
            Duration longest = rules.values().stream().map(Rule::window).max(Duration::compareTo).orElseThrow();
            windows.entrySet().removeIf(e -> !now.isBefore(e.getValue().start.plus(longest)));
        }
    }
}
