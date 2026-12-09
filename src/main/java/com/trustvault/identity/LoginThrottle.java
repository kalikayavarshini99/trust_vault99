package com.trustvault.identity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.bson.types.ObjectId;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.mapping.Document;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.stereotype.Component;

/**
 * MongoDB-backed sliding-window login throttle: blocks after 5 failed attempts
 * in 15 minutes per normalized email + IP across restarts and instances.
 */
@Component
public class LoginThrottle {

    public static final int MAX_FAILURES = 5;
    public static final Duration WINDOW = Duration.ofMinutes(15);
    public static final String ATTR_NO_THROTTLE_RECORD = "TV_NO_THROTTLE_RECORD";

    private final MongoTemplate mongoTemplate;
    private final Clock clock;

    public LoginThrottle(MongoTemplate mongoTemplate, Clock clock) {
        this.mongoTemplate = mongoTemplate;
        this.clock = clock;
    }

    public boolean isBlocked(String rawEmail, String ip) {
        return checkThrottle(rawEmail, ip).blocked();
    }

    public ThrottleStatus checkThrottle(String rawEmail, String ip) {
        LoginThrottleEntry entry = mongoTemplate.findOne(keyQuery(rawEmail, ip), LoginThrottleEntry.class);
        if (entry == null) {
            return new ThrottleStatus(false, false);
        }
        if (entry.getAttempts() == null || entry.getAttempts().isEmpty()) {
            return new ThrottleStatus(false, true);
        }
        Instant cutoff = Instant.now(clock).minus(WINDOW);
        long activeFailures = entry.getAttempts().stream()
                .filter(ts -> ts != null && ts.isAfter(cutoff))
                .count();
        return new ThrottleStatus(activeFailures >= MAX_FAILURES, true);
    }

    public record ThrottleStatus(boolean blocked, boolean hasRecord) {
    }

    public synchronized void recordFailure(String rawEmail, String ip) {
        String email = VaultUserDetailsService.normalizeEmail(rawEmail);
        String safeIp = normalizeIp(ip);
        Instant now = Instant.now(clock);
        Instant cutoff = now.minus(WINDOW);

        Query query = Query.query(Criteria.where("email").is(email).and("ip").is(safeIp));
        LoginThrottleEntry existing = mongoTemplate.findOne(query, LoginThrottleEntry.class);

        List<Instant> pruned = new ArrayList<>();
        if (existing != null && existing.getAttempts() != null) {
            for (Instant ts : existing.getAttempts()) {
                if (ts != null && ts.isAfter(cutoff)) {
                    pruned.add(ts);
                }
            }
        }
        pruned.add(now);

        Update update = new Update()
                .setOnInsert("email", email)
                .setOnInsert("ip", safeIp)
                .set("attempts", pruned)
                .set("expiresAt", now.plus(WINDOW));
        try {
            mongoTemplate.upsert(query, update, LoginThrottleEntry.class);
        } catch (DuplicateKeyException ignored) {
            mongoTemplate.updateFirst(query, update, LoginThrottleEntry.class);
        }
    }

    public void reset(String rawEmail, String ip) {
        mongoTemplate.remove(keyQuery(rawEmail, ip), LoginThrottleEntry.class);
    }

    private static Query keyQuery(String rawEmail, String ip) {
        return Query.query(Criteria.where("email")
                .is(VaultUserDetailsService.normalizeEmail(rawEmail))
                .and("ip")
                .is(normalizeIp(ip)));
    }

    private static String normalizeIp(String ip) {
        return (ip == null || ip.isBlank()) ? "unknown" : ip.trim();
    }

    @Document("login_throttle")
    public static class LoginThrottleEntry {

        @Id
        private ObjectId id;
        private String email;
        private String ip;
        private List<Instant> attempts;
        private Instant expiresAt;

        public LoginThrottleEntry() {
        }

        public ObjectId getId() {
            return id;
        }

        public String getEmail() {
            return email;
        }

        public String getIp() {
            return ip;
        }

        public List<Instant> getAttempts() {
            return attempts;
        }

        public Instant getExpiresAt() {
            return expiresAt;
        }
    }
}
