package com.trustvault.migration;

import java.time.Duration;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.stereotype.Component;

/**
 * Adds unique and TTL indexes for persistent login throttling.
 */
@Component
public class V006_LoginThrottleIndexes implements Migration {

    @Override
    public String version() {
        return "V006";
    }

    @Override
    public String description() {
        return "Create unique and TTL indexes for login_throttle";
    }

    @Override
    public String checksum() {
        return "v006-login-throttle-indexes-v1";
    }

    @Override
    public void up(MongoTemplate mongoTemplate) {
        mongoTemplate.indexOps("login_throttle")
                .createIndex(new Index()
                        .on("email", Sort.Direction.ASC)
                        .on("ip", Sort.Direction.ASC)
                        .unique()
                        .named("idx_throttle_email_ip"));
        mongoTemplate.indexOps("login_throttle")
                .createIndex(new Index()
                        .on("expiresAt", Sort.Direction.ASC)
                        .expire(Duration.ZERO)
                        .named("idx_throttle_expires_at"));
    }
}
