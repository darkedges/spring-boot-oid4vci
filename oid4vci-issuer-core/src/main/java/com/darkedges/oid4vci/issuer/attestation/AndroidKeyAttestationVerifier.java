package com.darkedges.oid4vci.issuer.attestation;

import com.darkedges.oid4vci.core.error.Oid4vciErrorCode;
import com.darkedges.oid4vci.core.error.Oid4vciException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.time.Clock;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Checks an Android key attestation: a certificate chain in which the phone's secure hardware describes a key it holds.
 *
 * <p>A key is accepted when it was made in secure hardware for this very request, can only sign, needs a strong biometric (never a
 * PIN) for every signature, and belongs to one of the expected apps on a locked phone running the maker's own software.
 *
 * <p>None of the chain's certificates may be revoked: keys that sign attestations have leaked, and could vouch for anything.
 *
 * @see <a href="https://source.android.com/docs/security/features/keystore/attestation">Key and ID attestation</a>
 */
public final class AndroidKeyAttestationVerifier {

    static final String EXTENSION = "1.3.6.1.4.1.11129.2.1.17";

    // Tags of an AuthorizationList.
    private static final int PURPOSE = 1;
    private static final int NO_AUTH_REQUIRED = 503;
    private static final int USER_AUTH_TYPE = 504;
    private static final int AUTH_TIMEOUT = 505;
    private static final int ORIGIN = 702;
    private static final int ROOT_OF_TRUST = 704;
    private static final int APPLICATION_ID = 709;

    private static final BigInteger PURPOSE_SIGN = BigInteger.TWO;
    /** The HardwareAuthenticatorType bit for biometrics. A key that also takes a PIN has bit 1 as well. */
    private static final BigInteger BIOMETRIC_ONLY = BigInteger.TWO;
    private static final BigInteger GENERATED_IN_HARDWARE = BigInteger.ZERO;
    private static final BigInteger VERIFIED_BOOT = BigInteger.ZERO;

    private final Set<PublicKey> roots;
    private final Set<AndroidApp> apps;
    private final AttestationRevocations revocations;
    private final Clock clock;

    /** @param apps the apps whose keys are accepted. With none, every key is refused. */
    public AndroidKeyAttestationVerifier(Set<PublicKey> roots, Set<AndroidApp> apps, AttestationRevocations revocations, Clock clock) {
        this.roots = Set.copyOf(roots);
        this.apps = Set.copyOf(apps);
        this.revocations = revocations;
        this.clock = clock;
    }

    /**
     * @param chain     the key's own certificate first
     * @param challenge what the key must have been made for
     * @return the attested key
     * @throws AttestationRevocations.UnavailableException when it can't be told now whether the chain is revoked
     */
    public ECKey verify(List<X509Certificate> chain, byte[] challenge) {
        if (chain.isEmpty()) throw refused("the certificate chain is empty", null);
        verifyChain(chain);
        try {
            verifyDescription(chain.get(0).getExtensionValue(EXTENSION), challenge);
        } catch (IllegalArgumentException | ArithmeticException e) {
            throw refused("the attestation is malformed", e);
        }
        // Last, so the list is only fetched for an attestation that is otherwise good.
        for (X509Certificate certificate : chain) {
            if (revocations.isRevoked(certificate.getSerialNumber())) throw refused("a certificate in the chain has been revoked", null);
        }
        try {
            return new ECKey.Builder(Curve.P_256, (ECPublicKey) chain.get(0).getPublicKey()).build();
        } catch (ClassCastException | IllegalArgumentException | IllegalStateException e) {
            throw refused("the attested key is not a P-256 key", e);
        }
    }

    private void verifyChain(List<X509Certificate> chain) {
        for (int i = 0; i < chain.size(); i++) {
            X509Certificate certificate = chain.get(i);
            // Only the key's own certificate may describe a key. Otherwise somebody could use an attested key of their own to sign a
            // certificate that says whatever they like.
            if ((certificate.getExtensionValue(EXTENSION) != null) != (i == 0)) {
                throw refused(i == 0 ? "the certificate has no key attestation" : "an attested key issued another certificate", null);
            }
            boolean last = i == chain.size() - 1;
            if (last) {
                // Trusted by key, not by certificate: phones carry a root certificate that expired in May 2026, and Google
                // reissued it with the same key.
                if (!roots.contains(certificate.getPublicKey())) throw refused("the chain does not end at a trusted root", null);
            } else {
                try {
                    certificate.checkValidity(Date.from(clock.instant()));
                } catch (GeneralSecurityException e) {
                    throw refused("a certificate in the chain is not valid now", e);
                }
            }
            try {
                certificate.verify(chain.get(last ? i : i + 1).getPublicKey());
            } catch (GeneralSecurityException e) {
                throw refused("a certificate in the chain is not signed by the next", e);
            }
        }
    }

    private void verifyDescription(byte[] extensionValue, byte[] challenge) {
        DerReader description = new DerReader(new DerReader(extensionValue).next(DerReader.OCTET_STRING).content())
                .next(DerReader.SEQUENCE).reader();
        description.next(DerReader.INTEGER);
        requireSecureHardware(description.next(DerReader.ENUMERATED));
        description.next(DerReader.INTEGER);
        requireSecureHardware(description.next(DerReader.ENUMERATED));
        if (!Arrays.equals(challenge, description.next(DerReader.OCTET_STRING).content())) {
            throw refused("the key was not made for this nonce", null);
        }
        description.next(DerReader.OCTET_STRING);
        Map<Integer, DerReader> software = authorizations(description.next(DerReader.SEQUENCE));
        Map<Integer, DerReader> hardware = authorizations(description.next(DerReader.SEQUENCE));

        // Everything but the app's identity must be what the hardware itself enforces.
        DerReader purposes = required(hardware, PURPOSE, "purpose").next(DerReader.SET).reader();
        if (!PURPOSE_SIGN.equals(purposes.next(DerReader.INTEGER).number()) || purposes.hasNext()) {
            throw refused("the key can do more than sign", null);
        }
        if (!GENERATED_IN_HARDWARE.equals(number(hardware, ORIGIN, "origin", DerReader.INTEGER))) {
            throw refused("the key was not generated in secure hardware", null);
        }
        if (hardware.containsKey(NO_AUTH_REQUIRED) || software.containsKey(NO_AUTH_REQUIRED)
                || !BIOMETRIC_ONLY.equals(number(hardware, USER_AUTH_TYPE, "user authentication", DerReader.INTEGER))) {
            throw refused("the key does not need a strong biometric, and only that", null);
        }
        if (hardware.containsKey(AUTH_TIMEOUT) || software.containsKey(AUTH_TIMEOUT)) {
            throw refused("the key does not need a biometric for every signature", null);
        }
        verifyRootOfTrust(required(hardware, ROOT_OF_TRUST, "root of trust").next(DerReader.SEQUENCE).reader());
        verifyApp(required(software, APPLICATION_ID, "application").next(DerReader.OCTET_STRING).content());
    }

    private static void verifyRootOfTrust(DerReader rootOfTrust) {
        rootOfTrust.next(DerReader.OCTET_STRING);
        boolean locked = rootOfTrust.next(DerReader.BOOLEAN).number().signum() != 0;
        if (!locked || !VERIFIED_BOOT.equals(rootOfTrust.next(DerReader.ENUMERATED).number())) {
            throw refused("the phone is unlocked or runs modified software", null);
        }
    }

    private void verifyApp(byte[] applicationId) {
        DerReader application = new DerReader(applicationId).next(DerReader.SEQUENCE).reader();
        DerReader packages = application.next(DerReader.SET).reader();
        DerReader digests = application.next(DerReader.SET).reader();
        String name = new String(packages.next(DerReader.SEQUENCE).reader().next(DerReader.OCTET_STRING).content(), StandardCharsets.UTF_8);
        String digest = HexFormat.of().formatHex(digests.next(DerReader.OCTET_STRING).content());
        // More than one means apps sharing an identity, or a signing key that was replaced. Neither is expected here.
        if (packages.hasNext() || digests.hasNext() || !apps.contains(new AndroidApp(name, digest))) {
            throw refused("the key belongs to an app that is not accepted: " + name + "=" + digest, null);
        }
    }

    private static void requireSecureHardware(DerReader.Element securityLevel) {
        // 0 is software. 1 is the trusted environment and 2 is StrongBox.
        int level = securityLevel.number().intValueExact();
        if (level != 1 && level != 2) throw refused("the key is not in secure hardware", null);
    }

    private static Map<Integer, DerReader> authorizations(DerReader.Element list) {
        Map<Integer, DerReader> authorizations = new HashMap<>();
        for (DerReader reader = list.reader(); reader.hasNext(); ) {
            DerReader.Element element = reader.next();
            if (!element.contextSpecific() || authorizations.put(element.tag(), element.reader()) != null) {
                throw new IllegalArgumentException("unexpected element in an authorization list");
            }
        }
        return authorizations;
    }

    private static BigInteger number(Map<Integer, DerReader> authorizations, int tag, String name, int type) {
        return required(authorizations, tag, name).next(type).number();
    }

    private static DerReader required(Map<Integer, DerReader> authorizations, int tag, String name) {
        DerReader value = authorizations.get(tag);
        if (value == null) throw refused("the attestation does not state the key's " + name, null);
        return value;
    }

    private static Oid4vciException refused(String reason, Exception cause) {
        String message = "key attestation refused: " + reason;
        return cause == null
                ? new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, message)
                : new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, message, cause);
    }
}
