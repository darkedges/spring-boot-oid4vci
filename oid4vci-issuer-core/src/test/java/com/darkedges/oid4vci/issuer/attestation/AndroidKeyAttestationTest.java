package com.darkedges.oid4vci.issuer.attestation;

import com.darkedges.oid4vci.core.error.Oid4vciException;
import com.darkedges.oid4vci.issuer.InMemoryNonceStore;
import com.darkedges.oid4vci.issuer.IssuerContext;
import com.darkedges.oid4vci.issuer.NonceService;
import com.darkedges.oid4vci.issuer.ProofOfPossessionValidator;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AndroidKeyAttestationTest {

    private static final Instant NOW = Instant.parse("2026-12-22T00:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final String ISSUER = "https://issuer.example";
    private static final byte[] CHALLENGE = "nonce-1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] APP_DIGEST = new byte[32];
    private static final AndroidApp APP = new AndroidApp("com.example.wallet", HexFormat.ofDelimiter(":").formatHex(APP_DIGEST));
    private static final AttestationRevocations NONE_REVOKED = serialNumber -> false;
    private static final KeyPair ROOT = newKey("secp384r1");
    private static final KeyPair INTERMEDIATE = newKey("secp256r1");
    private static final KeyPair LEAF = newKey("secp256r1");

    private final AndroidKeyAttestationVerifier verifier =
            new AndroidKeyAttestationVerifier(Set.of(ROOT.getPublic()), Set.of(APP), NONE_REVOKED, CLOCK);

    /** A key as a phone describes it. A test changes one thing. */
    private static final class Description {
        int attestationLevel = 1;
        int keyLevel = 1;
        byte[] challenge = CHALLENGE;
        String packageName = "com.example.wallet";
        byte[] appDigest = APP_DIGEST;
        boolean locked = true;
        int bootState = 0;
        final Map<Integer, ASN1Encodable> software = new TreeMap<>();
        final Map<Integer, ASN1Encodable> hardware = new TreeMap<>(Map.of(
                1, new DERSet(new ASN1Integer(2)), 2, new ASN1Integer(3), 3, new ASN1Integer(256),
                504, new ASN1Integer(2), 702, new ASN1Integer(0)));

        byte[] encode() throws Exception {
            software.putIfAbsent(709, new DEROctetString(sequence(
                    new DERSet(sequence(new DEROctetString(packageName.getBytes(StandardCharsets.UTF_8)), new ASN1Integer(1))),
                    new DERSet(new DEROctetString(appDigest)))));
            hardware.putIfAbsent(704, sequence(new DEROctetString(new byte[32]), ASN1Boolean.getInstance(locked),
                    new ASN1Enumerated(bootState), new DEROctetString(new byte[32])));
            return sequence(new ASN1Integer(300), new ASN1Enumerated(attestationLevel), new ASN1Integer(300),
                    new ASN1Enumerated(keyLevel), new DEROctetString(challenge), new DEROctetString(new byte[0]),
                    list(software), list(hardware)).getEncoded();
        }

        private static DERSequence list(Map<Integer, ASN1Encodable> authorizations) {
            return sequence(authorizations.entrySet().stream()
                    .map(e -> new DERTaggedObject(true, e.getKey(), e.getValue())).toArray(ASN1Encodable[]::new));
        }
    }

    @Test
    void acceptsAHardwareKeyMadeForTheChallenge() throws Exception {
        assertThat(verifier.verify(chain(d -> { }), CHALLENGE)).isEqualTo(jwk(LEAF));
        assertThat(verifier.verify(chain(d -> d.attestationLevel = d.keyLevel = 2), CHALLENGE)).isEqualTo(jwk(LEAF));
    }

    @Test
    void acceptsAnExpiredRootWithATrustedKey() throws Exception {
        List<X509Certificate> chain = chain(d -> { });
        chain.set(2, certificate("root", ROOT, "root", ROOT, NOW.minus(Duration.ofDays(1)), null));
        assertThat(verifier.verify(chain, CHALLENGE)).isEqualTo(jwk(LEAF));
    }

    record Refusal(String reason, Consumer<Description> change) {
        @Override
        public String toString() {
            return reason;
        }
    }

    static Stream<Refusal> refusals() {
        return Stream.of(
                new Refusal("not in secure hardware", d -> d.attestationLevel = 0),
                new Refusal("not in secure hardware", d -> d.keyLevel = 0),
                new Refusal("not made for this nonce", d -> d.challenge = "other".getBytes(StandardCharsets.UTF_8)),
                new Refusal("more than sign", d -> d.hardware.put(1, new DERSet(new ASN1Encodable[] {new ASN1Integer(2), new ASN1Integer(3)}))),
                new Refusal("not generated in secure hardware", d -> d.hardware.put(702, new ASN1Integer(2))),
                new Refusal("strong biometric", d -> d.hardware.put(504, new ASN1Integer(3))),
                new Refusal("strong biometric", d -> d.hardware.put(504, new ASN1Integer(1))),
                new Refusal("strong biometric", d -> d.hardware.put(503, DERNull.INSTANCE)),
                new Refusal("strong biometric", d -> d.software.put(503, DERNull.INSTANCE)),
                new Refusal("does not state the key's user authentication", d -> d.software.put(504, d.hardware.remove(504))),
                new Refusal("every signature", d -> d.hardware.put(505, new ASN1Integer(30))),
                new Refusal("unlocked", d -> d.locked = false),
                new Refusal("modified software", d -> d.bootState = 1),
                new Refusal("app that is not accepted", d -> d.packageName = "com.example.other"),
                new Refusal("app that is not accepted", d -> d.appDigest = HexFormat.of().parseHex("11".repeat(32))),
                new Refusal("malformed", d -> d.hardware.put(702, new DEROctetString(new byte[1]))));
    }

    @ParameterizedTest
    @MethodSource("refusals")
    void refuses(Refusal refusal) throws Exception {
        List<X509Certificate> chain = chain(refusal.change());
        assertThatThrownBy(() -> verifier.verify(chain, CHALLENGE))
                .isInstanceOf(Oid4vciException.class).hasMessageContaining(refusal.reason());
    }

    @Test
    void refusesEveryKeyWithoutAcceptedApps() throws Exception {
        List<X509Certificate> chain = chain(d -> { });
        var none = new AndroidKeyAttestationVerifier(Set.of(ROOT.getPublic()), Set.of(), NONE_REVOKED, CLOCK);
        assertThatThrownBy(() -> none.verify(chain, CHALLENGE)).hasMessageContaining("app that is not accepted");
    }

    @Test
    void refusesABrokenChain() throws Exception {
        List<X509Certificate> good = chain(d -> { });
        var google = new AndroidKeyAttestationVerifier(GoogleAttestationRoots.keys(), Set.of(APP), NONE_REVOKED, CLOCK);
        assertThatThrownBy(() -> google.verify(good, CHALLENGE)).hasMessageContaining("trusted root");
        assertThatThrownBy(() -> verifier.verify(good.subList(0, 2), CHALLENGE)).hasMessageContaining("trusted root");
        assertThatThrownBy(() -> verifier.verify(List.of(good.get(0), good.get(2)), CHALLENGE)).hasMessageContaining("not signed by the next");
        assertThatThrownBy(() -> verifier.verify(good.subList(1, 3), CHALLENGE)).hasMessageContaining("no key attestation");
        assertThatThrownBy(() -> verifier.verify(List.of(), CHALLENGE)).hasMessageContaining("empty");

        List<X509Certificate> expired = new ArrayList<>(good);
        expired.set(1, certificate("intermediate", INTERMEDIATE, "root", ROOT, NOW.minus(Duration.ofDays(1)), null));
        assertThatThrownBy(() -> verifier.verify(expired, CHALLENGE)).hasMessageContaining("not valid now");
    }

    @Test
    void refusesAChainWithARevokedCertificate() throws Exception {
        List<X509Certificate> chain = chain(d -> { });
        for (X509Certificate revoked : chain) {
            var strict = new AndroidKeyAttestationVerifier(Set.of(ROOT.getPublic()), Set.of(APP), revoked.getSerialNumber()::equals, CLOCK);
            assertThatThrownBy(() -> strict.verify(chain, CHALLENGE)).isInstanceOf(Oid4vciException.class).hasMessageContaining("revoked");
        }
    }

    @Test
    void asksAboutRevocationOnlyForAnOtherwiseGoodAttestation() throws Exception {
        AttestationRevocations down = serialNumber -> { throw new AttestationRevocations.UnavailableException("down", null); };
        var strict = new AndroidKeyAttestationVerifier(Set.of(ROOT.getPublic()), Set.of(APP), down, CLOCK);
        List<X509Certificate> bad = chain(d -> d.locked = false);
        assertThatThrownBy(() -> strict.verify(bad, CHALLENGE)).hasMessageContaining("unlocked");
        List<X509Certificate> good = chain(d -> { });
        assertThatThrownBy(() -> strict.verify(good, CHALLENGE)).isInstanceOf(AttestationRevocations.UnavailableException.class);
    }

    /** Somebody with one real attested key must not be able to sign a description of a key that isn't in hardware. */
    @Test
    void refusesACertificateIssuedByAnAttestedKey() throws Exception {
        List<X509Certificate> chain = chain(d -> { });
        KeyPair software = newKey("secp256r1");
        chain.add(0, certificate("forged", software, "leaf", LEAF, NOW.plus(Duration.ofDays(1)), new Description().encode()));
        assertThatThrownBy(() -> verifier.verify(chain, CHALLENGE)).hasMessageContaining("issued another certificate");
    }

    @Test
    void refusesTruncatedDescriptionsWithoutFailingOtherwise() throws Exception {
        byte[] whole = new Description().encode();
        for (int length = 0; length < whole.length; length++) {
            List<X509Certificate> chain = chain(java.util.Arrays.copyOf(whole, length));
            assertThatThrownBy(() -> verifier.verify(chain, CHALLENGE)).isInstanceOf(Oid4vciException.class);
        }
    }

    @Test
    void readsAppsFromConfiguration() {
        assertThat(AndroidApp.parse("com.example.wallet=" + "00".repeat(32))).isEqualTo(APP);
        assertThatThrownBy(() -> AndroidApp.parse("com.example.wallet")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AndroidApp.parse("com.example.wallet=00")).isInstanceOf(IllegalArgumentException.class);
    }

    // The proof that carries an attestation.

    private final NonceService nonces = new NonceService(new InMemoryNonceStore(), CLOCK, Duration.ofMinutes(5));
    private final ProofOfPossessionValidator proofs =
            new ProofOfPossessionValidator(nonces, CLOCK, Duration.ofMinutes(5), verifier, Set.of("Payment"));

    @Test
    void acceptsAnAttestedProofForAnyConfiguration() throws Exception {
        for (String configuration : List.of("Payment", "Degree")) {
            String nonce = nonces.issue();
            assertThat(verify(proof(nonce, nonce, LEAF, false), configuration)).isEqualTo(jwk(LEAF));
        }
    }

    @Test
    void needsAnAttestationOnlyForTheChosenConfigurations() throws Exception {
        String bare = bareProof(nonces.issue());
        assertThatThrownBy(() -> verify(bare, "Payment")).hasMessageContaining("needs a hardware key");
        assertThat(verify(bare, "Degree")).isEqualTo(jwk(LEAF));
    }

    @Test
    void refusesAnAttestationForAnotherNonceOrKey() throws Exception {
        String otherNonce = proof(nonces.issue(), nonces.issue(), LEAF, false);
        assertThatThrownBy(() -> verify(otherNonce, "Payment")).hasMessageContaining("not made for this nonce");
        String nonce = nonces.issue();
        String otherKey = proof(nonce, nonce, newKey("secp256r1"), false);
        assertThatThrownBy(() -> verify(otherKey, "Payment")).hasMessageContaining("signature verification failed");
        String both = proof(nonce, nonce, LEAF, true);
        assertThatThrownBy(() -> verify(both, "Payment")).hasMessageContaining("either");
    }

    @Test
    void refusesX5cWhenAttestationIsNotSetUp() throws Exception {
        String nonce = nonces.issue();
        String proof = proof(nonce, nonce, LEAF, false);
        var plain = new ProofOfPossessionValidator(nonces, CLOCK, Duration.ofMinutes(5));
        assertThatThrownBy(() -> plain.verify(proof, ISSUER)).hasMessageContaining("does not accept");
    }

    private ECKey verify(String proof, String configuration) {
        return proofs.verify(IssuerContext.single(ISSUER), proof, ISSUER, configuration);
    }

    private static String proof(String nonce, String attestedNonce, KeyPair signer, boolean withJwk) throws Exception {
        List<Base64> x5c = new ArrayList<>();
        for (X509Certificate certificate : chain(d -> d.challenge = attestedNonce.getBytes(StandardCharsets.UTF_8))) {
            x5c.add(Base64.encode(certificate.getEncoded()));
        }
        JWSHeader.Builder header = header().x509CertChain(x5c);
        return sign(withJwk ? header.jwk(jwk(LEAF)) : header, nonce, signer);
    }

    private static String bareProof(String nonce) throws Exception {
        return sign(header().jwk(jwk(LEAF)), nonce, LEAF);
    }

    private static JWSHeader.Builder header() {
        return new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("openid4vci-proof+jwt"));
    }

    private static String sign(JWSHeader.Builder header, String nonce, KeyPair signer) throws Exception {
        SignedJWT jwt = new SignedJWT(header.build(), new JWTClaimsSet.Builder()
                .audience(ISSUER).claim("nonce", nonce).issueTime(Date.from(NOW)).build());
        jwt.sign(new ECDSASigner((ECPrivateKey) signer.getPrivate()));
        return jwt.serialize();
    }

    private static List<X509Certificate> chain(Consumer<Description> change) throws Exception {
        Description description = new Description();
        change.accept(description);
        return chain(description.encode());
    }

    private static List<X509Certificate> chain(byte[] description) throws Exception {
        Instant later = NOW.plus(Duration.ofDays(1));
        return new ArrayList<>(List.of(
                certificate("leaf", LEAF, "intermediate", INTERMEDIATE, later, description),
                certificate("intermediate", INTERMEDIATE, "root", ROOT, later, null),
                certificate("root", ROOT, "root", ROOT, later, null)));
    }

    private static X509Certificate certificate(String subject, KeyPair key, String issuer, KeyPair issuerKey, Instant notAfter,
                                               byte[] description) throws Exception {
        var builder = new JcaX509v3CertificateBuilder(new X500Name("CN=" + issuer), new BigInteger(subject.getBytes(StandardCharsets.UTF_8)),
                Date.from(NOW.minus(Duration.ofDays(30))), Date.from(notAfter), new X500Name("CN=" + subject), key.getPublic());
        if (description != null) {
            builder.addExtension(new ASN1ObjectIdentifier(AndroidKeyAttestationVerifier.EXTENSION), false, description);
        }
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.getPrivate())));
    }

    private static DERSequence sequence(ASN1Encodable... elements) {
        ASN1EncodableVector vector = new ASN1EncodableVector();
        vector.addAll(elements);
        return new DERSequence(vector);
    }

    private static ECKey jwk(KeyPair key) {
        return new ECKey.Builder(Curve.P_256, (java.security.interfaces.ECPublicKey) key.getPublic()).build();
    }

    private static KeyPair newKey(String curve) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(curve));
            return generator.generateKeyPair();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
