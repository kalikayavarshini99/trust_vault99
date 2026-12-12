package com.trustvault.migration;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.mongodb.MongoTransactionManager;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.IndexInfo;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.support.TransactionTemplate;

@SpringBootTest
@ActiveProfiles("test")
class MigrationRunnerTest {

    @Autowired
    private MigrationRunner migrationRunner;

    @Autowired
    private MongoTemplate mongoTemplate;

    @Autowired
    private MongoTransactionManager transactionManager;

    @Test
    void migrationsRunOnceAreIdempotentAndCreateRequiredUniqueIndexes() {
        List<MigrationRecord> initial = mongoTemplate.findAll(MigrationRecord.class);
        assertThat(initial)
                .extracting(MigrationRecord::getVersion)
                .containsExactly("V001", "V002", "V003", "V004", "V005", "V006", "V007", "V008");

        migrationRunner.runPendingMigrations();

        List<MigrationRecord> afterRerun = mongoTemplate.findAll(MigrationRecord.class);
        assertThat(afterRerun).hasSize(8);

        assertUniqueIndex("users", "idx_users_email");
        assertUniqueIndex("users", "idx_users_public_id");
        assertUniqueIndex("documents", "idx_documents_public_id");
        assertUniqueIndex("grants", "idx_grants_public_id");
        assertUniqueIndex("grants", "idx_grants_doc_grantee_active");
        assertUniqueIndex("ledger_events", "idx_ledger_seq");
        assertUniqueIndex("schema_migrations", "idx_migrations_version");
        assertUniqueIndex("login_throttle", "idx_throttle_email_ip");
        assertIndexExists("login_throttle", "idx_throttle_expires_at");
        assertIndexExists("grants", "idx_grants_granted_by_status");
        assertIndexExists("ledger_events", "idx_ledger_doc_at");
        assertIndexExists("ledger_events", "idx_ledger_action_seq");
        assertIndexExists("grants", "idx_grants_grantee_status_at");
        assertIndexExists("grants", "idx_grants_granted_by_status_at");
        assertIndexExists("documents", "idx_documents_status");
        assertIndexExists("login_history", "idx_login_history_user_at");
        assertIndexExists("login_history", "idx_login_history_ttl");
        assertUniqueIndex("starred_documents", "idx_starred_user_doc");
        assertIndexExists("starred_documents", "idx_starred_user_at");
        assertIndexExists("documents", "idx_documents_owner_status_trashed");
        assertIndexExists("documents", "idx_documents_status_purge_after");
    }

    @Test
    void mongoTransactionsWorkAgainstEmbeddedReplicaSet() {
        TransactionTemplate tx = new TransactionTemplate(transactionManager);
        String result = tx.execute(status -> "tx-ok");
        assertThat(result).isEqualTo("tx-ok");
    }

    private void assertUniqueIndex(String collection, String indexName) {
        List<IndexInfo> indexes = mongoTemplate.indexOps(collection).getIndexInfo();
        assertThat(indexes)
                .filteredOn(idx -> indexName.equals(idx.getName()))
                .singleElement()
                .satisfies(idx -> assertThat(idx.isUnique()).isTrue());
    }

    private void assertIndexExists(String collection, String indexName) {
        List<IndexInfo> indexes = mongoTemplate.indexOps(collection).getIndexInfo();
        assertThat(indexes)
                .filteredOn(idx -> indexName.equals(idx.getName()))
                .singleElement();
    }
}
