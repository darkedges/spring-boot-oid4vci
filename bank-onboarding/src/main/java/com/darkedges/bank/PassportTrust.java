package com.darkedges.bank;

import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

import java.util.*;

/**
 * The passport issuers the bank accepts: the platform issuer is multi-tenant, so a passport can come from {@code https://issuer.zkp.au},
 * a tenant such as {@code https://issuer.zkp.au/t/bank}, or a customer's own domain. The shared verifier checks the signature, against
 * the keys the bank's tenant there trusts ({@code trustedIssuers}); the bank decides which of those issuers may vouch for a passport.
 *
 * <pre>
 * bank.passport-issuers[0].issuer = https://issuer.zkp.au/t/bank      (BANK_PASSPORT_ISSUERS_0_ISSUER)
 * </pre>
 * Without a list, {@code bank.passport-issuer} ({@code PASSPORT_ISSUER}) is the one accepted issuer.
 */
public final class PassportTrust {

    /** One configured issuer, as bound from bank.passport-issuers. */
    public static class Entry {
        private String issuer;
        public String getIssuer() { return issuer; }
        public void setIssuer(String issuer) { this.issuer = issuer; }
    }

    private final List<String> issuers;

    private PassportTrust(List<String> configured) {
        if (configured.isEmpty()) throw new IllegalArgumentException("Trust at least one passport issuer (bank.passport-issuers, or PASSPORT_ISSUER)");
        List<String> normalized = new ArrayList<>();
        for (String issuer : configured) {
            String one = normalize(issuer);
            if (normalized.contains(one)) throw new IllegalArgumentException("Passport issuer listed twice: " + one);
            normalized.add(one);
        }
        this.issuers = List.copyOf(normalized);
    }

    static PassportTrust of(String... issuers) { return new PassportTrust(Arrays.asList(issuers)); }

    static PassportTrust from(Environment environment) {
        List<Entry> entries = Binder.get(environment).bind("bank.passport-issuers", Bindable.listOf(Entry.class)).orElse(List.of());
        if (entries.isEmpty()) return new PassportTrust(Collections.singletonList(environment.getProperty("bank.passport-issuer")));
        return new PassportTrust(entries.stream().map(Entry::getIssuer).toList());
    }

    static String normalize(String issuer) {
        if (issuer == null || issuer.isBlank()) throw new IllegalArgumentException("A passport issuer needs its identifier");
        // The identifier has to match the credential's iss exactly.
        String trimmed = issuer.trim().replaceAll("/+$", "");
        java.net.URI uri = java.net.URI.create(trimmed);
        if (uri.getScheme() == null || uri.getHost() == null) throw new IllegalArgumentException("A passport issuer identifier is a URL: " + trimmed);
        if (uri.getQuery() != null || uri.getFragment() != null) throw new IllegalArgumentException("A passport issuer identifier has no query or fragment: " + trimmed);
        return trimmed;
    }

    /** The accepted issuers, in configured order. */
    public List<String> issuers() { return issuers; }

    public static String vct(String issuer) { return issuer + "/vct/PassportCredential"; }

    /** A passport's type and issuer agree, and the issuer is accepted. */
    public boolean accepts(String issuer, String vct) { return issuer != null && issuers.contains(issuer) && vct(issuer).equals(vct); }
}
