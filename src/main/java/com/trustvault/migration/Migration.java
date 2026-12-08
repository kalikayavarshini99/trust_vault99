package com.trustvault.migration;

import org.springframework.data.mongodb.core.MongoTemplate;

/**
 * Contract for ordered, idempotent database migrations executed before HTTP traffic starts.
 */
public interface Migration {

    String version();

    String description();

    String checksum();

    void up(MongoTemplate mongoTemplate);
}
