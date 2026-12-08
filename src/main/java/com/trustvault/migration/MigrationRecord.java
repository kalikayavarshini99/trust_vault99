package com.trustvault.migration;

import java.time.Instant;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * Persisted audit record of an applied database migration in schema_migrations.
 */
@Document("schema_migrations")
public class MigrationRecord {

    @Id
    private ObjectId id;
    private String version;
    private String description;
    private String checksum;
    private Instant appliedAt;

    public MigrationRecord() {
    }

    public MigrationRecord(String version, String description, String checksum, Instant appliedAt) {
        this.version = version;
        this.description = description;
        this.checksum = checksum;
        this.appliedAt = appliedAt;
    }

    public ObjectId getId() {
        return id;
    }

    public String getVersion() {
        return version;
    }

    public String getDescription() {
        return description;
    }

    public String getChecksum() {
        return checksum;
    }

    public Instant getAppliedAt() {
        return appliedAt;
    }
}
