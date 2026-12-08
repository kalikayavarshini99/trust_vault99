package com.trustvault.migration;

import java.time.Clock;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.stereotype.Component;

/**
 * Executes ordered migrations via SmartInitializingSingleton so all indexes and seed state
 * are verified before the web server starts accepting HTTP requests.
 */
@Component
public class MigrationRunner implements SmartInitializingSingleton {

    private static final Logger log = LoggerFactory.getLogger(MigrationRunner.class);

    private final MongoTemplate mongoTemplate;
    private final List<Migration> migrations;
    private final Clock clock;

    public MigrationRunner(MongoTemplate mongoTemplate, List<Migration> migrations, Clock clock) {
        this.mongoTemplate = mongoTemplate;
        this.migrations = migrations.stream()
                .sorted(Comparator.comparing(Migration::version))
                .toList();
        this.clock = clock;
    }

    @Override
    public void afterSingletonsInstantiated() {
        runPendingMigrations();
    }

    public synchronized void runPendingMigrations() {
        mongoTemplate.indexOps("schema_migrations")
                .createIndex(new Index().on("version", Sort.Direction.ASC).unique().named("idx_migrations_version"));

        for (Migration migration : migrations) {
            MigrationRecord existing = mongoTemplate.findOne(
                    Query.query(Criteria.where("version").is(migration.version())),
                    MigrationRecord.class);

            if (existing != null) {
                if (!migration.checksum().equals(existing.getChecksum())) {
                    throw new IllegalStateException(
                            "Migration checksum mismatch for version " + migration.version());
                }
                log.debug("Migration {} already applied; skipping.", migration.version());
                continue;
            }

            log.info("Applying migration {}: {}", migration.version(), migration.description());
            migration.up(mongoTemplate);
            mongoTemplate.insert(new MigrationRecord(
                    migration.version(),
                    migration.description(),
                    migration.checksum(),
                    Instant.now(clock)));
            log.info("Applied migration {}", migration.version());
        }
    }
}
