package com.darkedges.oid4vci.issuer;

import com.darkedges.oid4vci.core.error.Oid4vciErrorCode;
import com.darkedges.oid4vci.core.error.Oid4vciException;
import com.darkedges.oid4vci.core.proof.ProofOfPossessionJwt;
import com.darkedges.oid4vci.issuer.attestation.AndroidKeyAttestationVerifier;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.X509CertUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Verifies a {@code jwt}-type proof of possession (OID4VCI 1.0, Section 8.2/Appendix F.1): the JWT's
 * signature against the public key embedded in its own header (self-asserted — proof of *possession*,
 * not of *trust*; nothing here vouches for the key's identity, this is the Wallet's first assertion of
 * this key, there's nothing else yet to check it against), that {@code aud} matches the Credential
 * Issuer and {@code nonce} matches an issued-and-unconsumed {@code c_nonce}, and that {@code iat} is
 * fresh. Returns the validated public key so the caller can bind it into the new credential's
 * {@code cnf}/{@code deviceKey}.
 *
 * <p>The key can come as an Android key attestation in {@code x5c} instead of a bare {@code jwk}. That does vouch for the key: it was
 * made for the proof's nonce, in secure hardware (see {@link AndroidKeyAttestationVerifier}). Chosen configurations accept nothing
 * less.
 */
public final class ProofOfPossessionValidator {

    private static final int MAX_CHAIN_LENGTH = 10;

    private final NonceService nonceService;
    private final Clock clock;
    private final Duration allowedClockSkew;
    private final AndroidKeyAttestationVerifier attestations;
    private final Set<String> hardwareKeyConfigurations;

    public ProofOfPossessionValidator(NonceService nonceService, Clock clock, Duration allowedClockSkew) {
        this(nonceService, clock, allowedClockSkew, null, Set.of());
    }

    /**
     * @param attestations              checks a proof's {@code x5c}, or null to refuse proofs that carry one
     * @param hardwareKeyConfigurations the {@code credential_configuration_id}s issued only to an attested key
     */
    public ProofOfPossessionValidator(NonceService nonceService, Clock clock, Duration allowedClockSkew,
                                      AndroidKeyAttestationVerifier attestations, Set<String> hardwareKeyConfigurations) {
        this.attestations = attestations;
        this.hardwareKeyConfigurations = Set.copyOf(hardwareKeyConfigurations);
        this.nonceService = nonceService;
        this.clock = clock;
        this.allowedClockSkew = allowedClockSkew;
    }

    public ECKey verify(String proofJwt, String expectedAudience) {
        return verify(IssuerContext.single(expectedAudience), proofJwt, expectedAudience);
    }

    /** As {@link #verify(String, String)}, with the proof's {@code nonce} checked against this tenant's nonces. */
    public ECKey verify(IssuerContext context, String proofJwt, String expectedAudience) {
        return verify(context, proofJwt, expectedAudience, null);
    }

    /** As above, for a {@code credential_configuration_id} that may need an attested hardware key. */
    public ECKey verify(IssuerContext context, String proofJwt, String expectedAudience, String configurationId) {
        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(proofJwt);
        } catch (ParseException e) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "proof is not a well-formed JWT", e);
        }

        if (jwt.getHeader().getType() == null || !ProofOfPossessionJwt.TYP.equals(jwt.getHeader().getType().getType())) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF,
                    "proof JWT \"typ\" header must be \"" + ProofOfPossessionJwt.TYP + "\"");
        }

        List<X509Certificate> chain = certificateChain(jwt);
        if (chain.isEmpty() && configurationId != null && hardwareKeyConfigurations.contains(configurationId)) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF,
                    "this credential needs a hardware key: send its Android key attestation as \"x5c\"");
        }
        ECKey holderKey = chain.isEmpty() ? embeddedKey(jwt) : certifiedKey(chain.get(0));

        try {
            if (!jwt.verify(new ECDSAVerifier(holderKey))) {
                throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "proof JWT signature verification failed");
            }
        } catch (JOSEException e) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "proof JWT signature verification failed", e);
        }

        JWTClaimsSet claims;
        try {
            claims = jwt.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "proof JWT claims could not be parsed", e);
        }

        if (claims.getAudience() == null || !claims.getAudience().contains(expectedAudience)) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF,
                    "proof JWT \"aud\" does not match the Credential Issuer");
        }

        String nonce;
        try {
            nonce = claims.getStringClaim("nonce");
        } catch (ParseException e) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "proof JWT \"nonce\" claim is not a string", e);
        }
        if (nonce == null) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "proof JWT is missing required \"nonce\" claim");
        }
        nonceService.requireValid(context, nonce);
        if (!chain.isEmpty()) {
            holderKey = attestations.verify(chain, nonce.getBytes(StandardCharsets.UTF_8));
        }

        if (claims.getIssueTime() == null) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "proof JWT is missing required \"iat\" claim");
        }
        Instant iat = claims.getIssueTime().toInstant();
        Instant now = clock.instant();
        if (iat.isAfter(now.plus(allowedClockSkew)) || iat.isBefore(now.minus(allowedClockSkew))) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "proof JWT \"iat\" is not fresh: " + iat);
        }

        return holderKey;
    }

    private static ECKey embeddedKey(SignedJWT jwt) {
        JWK jwk = jwt.getHeader().getJWK();
        if (!(jwk instanceof ECKey key)) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "proof JWT header must carry an EC \"jwk\"");
        }
        return key;
    }

    private static ECKey certifiedKey(X509Certificate certificate) {
        try {
            return new ECKey.Builder(Curve.P_256, (ECPublicKey) certificate.getPublicKey()).build();
        } catch (ClassCastException | IllegalArgumentException | IllegalStateException e) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "the first \"x5c\" certificate must hold a P-256 key", e);
        }
    }

    /** The proof's {@code x5c}, or an empty list without one. */
    private List<X509Certificate> certificateChain(SignedJWT jwt) {
        List<Base64> encoded = jwt.getHeader().getX509CertChain();
        if (encoded == null) {
            return List.of();
        }
        if (attestations == null || jwt.getHeader().getJWK() != null || encoded.isEmpty() || encoded.size() > MAX_CHAIN_LENGTH) {
            throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, attestations == null
                    ? "this issuer does not accept \"x5c\" in a proof"
                    : "proof JWT header must carry either \"jwk\" or an \"x5c\" of 1 to " + MAX_CHAIN_LENGTH + " certificates");
        }
        List<X509Certificate> chain = new ArrayList<>();
        for (Base64 der : encoded) {
            X509Certificate certificate = X509CertUtils.parse(der.decode());
            if (certificate == null) {
                throw new Oid4vciException(Oid4vciErrorCode.INVALID_PROOF, "proof JWT \"x5c\" holds something that is not a certificate");
            }
            chain.add(certificate);
        }
        return chain;
    }
}
