package com.darkedges.bank;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The bank issues and verifies nothing itself, so it doesn't start without its tenants of the shared issuer and verifier. */
class SharedServicesSettingsTest {

    private final BankSecurity security = new BankSecurity();
    private static final String TOKEN = "https://as.example/token";

    @Test void everySettingIsRequiredAndTheMessageNamesIt() {
        assertThatThrownBy(() -> security.sharedIssuer("", TOKEN, "bank", "secret", "https://bank.example", List.of()))
                .hasMessageContaining("BANK_CREDENTIALS_ISSUER");
        assertThatThrownBy(() -> security.sharedIssuer("https://issuer.example", "", "bank", "secret", "https://bank.example", List.of()))
                .hasMessageContaining("BANK_CREDENTIALS_TOKEN_URL");
        assertThatThrownBy(() -> security.sharedVerifier("", TOKEN, "bank", "secret")).hasMessageContaining("BANK_CREDENTIALS_VERIFIER");
        assertThatThrownBy(() -> security.sharedVerifier("https://verifier.example", TOKEN, "", "secret"))
                .hasMessageContaining("BANK_CREDENTIALS_CLIENT_ID");
        assertThatThrownBy(() -> security.sharedVerifier("https://verifier.example", TOKEN, "bank", " "))
                .hasMessageContaining("BANK_CREDENTIALS_CLIENT_SECRET");
    }

    @Test void withThemAllBothAreMade() {
        assertThatCode(() -> {
            security.sharedIssuer("https://issuer.example/", TOKEN, "bank", "secret", "https://bank.example", List.of());
            security.sharedVerifier("https://verifier.example", TOKEN, "bank", "secret");
        }).doesNotThrowAnyException();
    }
}
