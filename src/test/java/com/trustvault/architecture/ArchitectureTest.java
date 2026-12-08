package com.trustvault.architecture;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import com.trustvault.vault.DocumentRepository;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.springframework.data.repository.Repository;

import static org.assertj.core.api.Assertions.assertThat;

class ArchitectureTest {

    private final JavaClasses classes = new ClassFileImporter()
            .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
            .importPackages("com.trustvault");

    @Test
    void controllersNeverDependOnRepositories() {
        noClasses()
                .that().resideInAPackage("..web..")
                .should().dependOnClassesThat().areAssignableTo(Repository.class)
                .check(classes);
    }

    @Test
    void onlyVaultAndAccessUseDocumentRepository() {
        noClasses()
                .that().resideOutsideOfPackages("..vault..", "..access..")
                .should().dependOnClassesThat().areAssignableTo(DocumentRepository.class)
                .check(classes);
    }

    @Test
    void onlyLedgerAndIndexMigrationReferenceLedgerEventsCollection() throws IOException {
        Path mainJava = Path.of("src/main/java/com/trustvault");
        List<Path> offendingFiles;
        try (Stream<Path> walk = Files.walk(mainJava)) {
            offendingFiles = walk
                    .filter(p -> p.toString().endsWith(".java"))
                    .filter(p -> !p.toString().replace('\\', '/').contains("/ledger/"))
                    .filter(p -> !p.getFileName().toString().equals("V001_Indexes.java"))
                    .filter(p -> {
                        try {
                            return Files.readString(p).contains("\"ledger_events\"");
                        } catch (IOException e) {
                            throw new RuntimeException(e);
                        }
                    })
                    .toList();
        }
        assertThat(offendingFiles).isEmpty();
    }
}
