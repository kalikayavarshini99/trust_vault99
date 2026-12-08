package com.trustvault.config;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;
import org.junit.jupiter.api.Test;

class VaultPropertiesValidationTest {

    private static final String VALID_KEY = Base64.getEncoder().encodeToString(new byte[32]);
    private static final String VALID_URI = "mongodb+srv://user:secret@cluster.example.mongodb.net/trustvault_prod";

    private VaultProperties validProperties() {
        VaultProperties props = new VaultProperties();
        props.setLedgerKey(VALID_KEY);
        props.getAdmin().setEmail("security-admin@trustvault.org");
        props.getAdmin().setPassword("StrongAdminPass123!");
        return props;
    }

    @Test
    void validProdConfigurationPasses() {
        assertThatCode(() -> VaultProperties.StartupValidator.validateProd(validProperties(), VALID_URI))
                .doesNotThrowAnyException();
    }

    @Test
    void missingOrPlaceholderMongoUriFailsFast() {
        VaultProperties props = validProperties();
        assertThatThrownBy(() -> VaultProperties.StartupValidator.validateProd(props, ""))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("MONGODB_URI");
        assertThatThrownBy(() -> VaultProperties.StartupValidator.validateProd(
                props, "mongodb+srv://<username>:<password>@cluster/db"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("MONGODB_URI");
    }

    @Test
    void weakOrInvalidLedgerKeyFailsFastWithoutLeakingKey() {
        VaultProperties shortKey = validProperties();
        String tooShort = Base64.getEncoder().encodeToString(new byte[16]);
        shortKey.setLedgerKey(tooShort);

        assertThatThrownBy(() -> VaultProperties.StartupValidator.validateProd(shortKey, VALID_URI))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("TV_LEDGER_KEY")
                .hasMessageNotContaining(tooShort);

        VaultProperties badBase64 = validProperties();
        badBase64.setLedgerKey("not-valid-base64!!!");
        assertThatThrownBy(() -> VaultProperties.StartupValidator.validateProd(badBase64, VALID_URI))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("TV_LEDGER_KEY")
                .hasMessageNotContaining("not-valid-base64");
    }

    @Test
    void weakAdminCredentialsFailFastWithoutLeakingPassword() {
        VaultProperties badEmail = validProperties();
        badEmail.getAdmin().setEmail("admin@example.com");
        assertThatThrownBy(() -> VaultProperties.StartupValidator.validateProd(badEmail, VALID_URI))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("TV_ADMIN_EMAIL");

        VaultProperties shortPass = validProperties();
        shortPass.getAdmin().setPassword("short");
        assertThatThrownBy(() -> VaultProperties.StartupValidator.validateProd(shortPass, VALID_URI))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("TV_ADMIN_PASSWORD")
                .hasMessageNotContaining("short");
    }
}
