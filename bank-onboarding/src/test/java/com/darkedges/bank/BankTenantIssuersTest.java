package com.darkedges.bank;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Which passport issuers the bank accepts: tenants of the multi-tenant platform issuer among them, each only for its own type. */
class BankTenantIssuersTest {

    private static final String PLATFORM = "https://issuer.zkp.au", TENANT = "https://issuer.zkp.au/t/bank";

    @Test void severalIssuersAreAcceptedEachOnlyForItsOwnPassportType() {
        var trust = PassportTrust.from(new MockEnvironment().withProperty("bank.passport-issuers[0].issuer", TENANT + "/")
                .withProperty("bank.passport-issuers[1].issuer", PLATFORM));
        assertThat(trust.issuers()).containsExactly(TENANT, PLATFORM);
        assertThat(trust.accepts(TENANT, TENANT + "/vct/PassportCredential")).isTrue();
        assertThat(trust.accepts(PLATFORM, PLATFORM + "/vct/PassportCredential")).isTrue();
        assertThat(trust.accepts(TENANT, PLATFORM + "/vct/PassportCredential")).isFalse();
        assertThat(trust.accepts("https://issuer.zkp.au/t/other", "https://issuer.zkp.au/t/other/vct/PassportCredential")).isFalse();
        assertThat(trust.accepts(null, PLATFORM + "/vct/PassportCredential")).isFalse();
    }

    @Test void theSingleIssuerSettingStillWorks() {
        assertThat(PassportTrust.from(new MockEnvironment().withProperty("bank.passport-issuer", PLATFORM)).issuers()).containsExactly(PLATFORM);
    }

    @Test void aMissingRepeatedOrMalformedIssuerStopsTheBank() {
        assertThatThrownBy(() -> PassportTrust.from(new MockEnvironment())).hasMessageContaining("identifier");
        assertThatThrownBy(() -> PassportTrust.from(new MockEnvironment().withProperty("bank.passport-issuers[0].issuer", PLATFORM)
                .withProperty("bank.passport-issuers[1].issuer", PLATFORM + "/"))).hasMessageContaining("twice");
        assertThatThrownBy(() -> PassportTrust.from(new MockEnvironment().withProperty("bank.passport-issuer", "issuer.zkp.au")))
                .hasMessageContaining("URL");
        assertThatThrownBy(() -> PassportTrust.from(new MockEnvironment().withProperty("bank.passport-issuer", PLATFORM + "?x=1")))
                .hasMessageContaining("no query");
    }
}
