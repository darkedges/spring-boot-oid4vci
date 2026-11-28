package com.darkedges.bank;

import org.springframework.jdbc.core.JdbcTemplate;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** A bank for tests of its own rules: the shared issuer and verifier are mocks. */
final class Banks {
    private Banks() {}

    static BankController bank(JdbcTemplate db, String base, String passportIssuer) {
        var verifier = mock(SharedVerifier.class);
        try {
            when(verifier.create(anyString(), anyString(), any(), any()))
                    .thenReturn(new SharedVerifier.Transaction("transaction", "https://verifier.example/request", "openid4vp://?request_uri=x"));
        } catch (Exception impossible) {
            throw new IllegalStateException(impossible);
        }
        return new BankController(db, base, PassportTrust.of(passportIssuer), "Example Bank", mock(SharedIssuer.class), verifier);
    }
}
