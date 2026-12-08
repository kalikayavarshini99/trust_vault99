package com.trustvault.identity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/**
 * Sliding-window login throttle: blocks after 5 failed attempts in 15 minutes per normalized email + IP.
 */
@Component
public class LoginThrottle {

    public static final int MAX_FAILURES = 5;
    public static final Duration WINDOW = Duration.ofMinutes(15);
    private static final int MAX_TRACKED_KEYS = 10_000;

    private final Clock clock;
    private final Map<AttemptKey, Deque<Instant>> failures = new ConcurrentHashMap<>();

    public LoginThrottle(Clock clock) {
        this.clock = clock;
    }

    public boolean isBlocked(String rawEmail, String ip) {
        AttemptKey key = AttemptKey.of(rawEmail, ip);
        Deque<Instant> timestamps = failures.get(key);
        if (timestamps == null) {
            return false;
        }
        Instant cutoff = Instant.now(clock).minus(WINDOW);
        synchronized (timestamps) {
            prune(timestamps, cutoff);
            return timestamps.size() >= MAX_FAILURES;
        }
    }

    public void recordFailure(String rawEmail, String ip) {
        if (failures.size() >= MAX_TRACKED_KEYS) {
            evictExpired();
        }
        AttemptKey key = AttemptKey.of(rawEmail, ip);
        Instant now = Instant.now(clock);
        Instant cutoff = now.minus(WINDOW);
        Deque<Instant> timestamps = failures.computeIfAbsent(key, ignored -> new ArrayDeque<>());
        synchronized (timestamps) {
            prune(timestamps, cutoff);
            timestamps.addLast(now);
        }
    }

    public void reset(String rawEmail, String ip) {
        failures.remove(AttemptKey.of(rawEmail, ip));
    }

    private void evictExpired() {
        Instant cutoff = Instant.now(clock).minus(WINDOW);
        failures.entrySet().removeIf(entry -> {
            Deque<Instant> q = entry.getValue();
            synchronized (q) {
                prune(q, cutoff);
                return q.isEmpty();
            }
        });
    }

    private static void prune(Deque<Instant> timestamps, Instant cutoff) {
        while (!timestamps.isEmpty() && !timestamps.peekFirst().isAfter(cutoff)) {
            timestamps.removeFirst();
        }
    }

    private record AttemptKey(String email, String ip) {
        static AttemptKey of(String rawEmail, String ip) {
            String normalizedEmail = VaultUserDetailsService.normalizeEmail(rawEmail);
            String safeIp = ip == null ? "unknown" : ip.trim();
            return new AttemptKey(normalizedEmail, safeIp);
        }
    }
}
