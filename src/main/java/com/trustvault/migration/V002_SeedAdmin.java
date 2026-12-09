package com.trustvault.migration;

import com.trustvault.common.util.PublicIdGenerator;
import com.trustvault.config.VaultProperties;
import com.trustvault.identity.User;
import com.trustvault.identity.UserRole;
import com.trustvault.identity.VaultUserDetailsService;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Seeds the initial ADMIN user from TV_ADMIN_EMAIL and TV_ADMIN_PASSWORD
 * only if no ADMIN account currently exists.
 */
@Component
public class V002_SeedAdmin implements Migration {

    private static final Logger log = LoggerFactory.getLogger(V002_SeedAdmin.class);

    private final VaultProperties properties;
    private final PasswordEncoder passwordEncoder;
    private final Clock clock;

    public V002_SeedAdmin(VaultProperties properties, PasswordEncoder passwordEncoder, Clock clock) {
        this.properties = properties;
        this.passwordEncoder = passwordEncoder;
        this.clock = clock;
    }

    @Override
    public String version() {
        return "V002";
    }

    @Override
    public String description() {
        return "Seed initial ADMIN user from TV_ADMIN_EMAIL and TV_ADMIN_PASSWORD if no admin exists";
    }

    @Override
    public String checksum() {
        return "v002-seed-admin-v1";
    }

    @Override
    public void up(MongoTemplate mongoTemplate) {
        boolean adminExists = mongoTemplate.exists(
                Query.query(Criteria.where("role").is(UserRole.ADMIN)),
                User.class);
        if (adminExists) {
            log.info("ADMIN account already exists; skipping V002 seed.");
            return;
        }

        String adminEmail = VaultUserDetailsService.normalizeEmail(properties.getAdmin().getEmail());
        String adminPassword = properties.getAdmin().getPassword();
        if (adminEmail.isBlank() || adminPassword == null || adminPassword.length() < 10) {
            throw new IllegalStateException(
                    "V002_SeedAdmin requires TV_ADMIN_EMAIL and TV_ADMIN_PASSWORD (min 10 chars).");
        }

        String encodedPassword = Objects.requireNonNull(
                passwordEncoder.encode(adminPassword),
                "Admin password encoding failed");
        User admin = new User(
                PublicIdGenerator.newUserId(),
                adminEmail,
                encodedPassword,
                "TrustVault Admin",
                UserRole.ADMIN,
                Instant.now(clock));
        mongoTemplate.insert(admin);
        log.info("Seeded initial ADMIN account publicId={}", admin.getPublicId());
    }
}
