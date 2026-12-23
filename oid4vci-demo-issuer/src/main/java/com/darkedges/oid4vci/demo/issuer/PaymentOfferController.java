package com.darkedges.oid4vci.demo.issuer;

import com.darkedges.oid4vci.core.metadata.CredentialIssuerMetadata;
import com.darkedges.oid4vci.core.offer.CredentialOffer;
import com.darkedges.oid4vci.core.offer.CredentialOfferWriter;
import com.darkedges.oid4vci.core.offer.Grants;
import com.darkedges.oid4vci.core.offer.PreAuthorizedCodeGrant;
import com.darkedges.oid4vci.core.offer.TxCode;
import com.darkedges.oid4vci.core.offer.TxCodeInputMode;
import com.darkedges.oid4vci.issuer.IssuerContext;
import com.darkedges.oid4vci.issuer.IssuerMetadataTemplates;
import com.darkedges.oid4vci.issuer.PreAuthorizedCodeService;
import com.darkedges.oid4vci.issuer.PreAuthorizedCodeSession;
import com.darkedges.oid4vci.issuer.web.IssuerContextResolver;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Demo-only (profile "payment"): offers a made-up bank account as a payment credential, needing a transaction code. The code comes
 * back beside the offer so one page can show both. A real bank sends it to its customer another way, or it protects nothing.
 */
@RestController
@Profile("payment")
public class PaymentOfferController {

    static final String CONFIGURATION_ID = "PaymentAccount";
    private static final String ACCOUNT_REF = "acct_tok_9f2c1e";
    private static final int CODE_LENGTH = 6;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final PreAuthorizedCodeService codes;
    private final IssuerMetadataTemplates templates;
    private final IssuerContextResolver issuers;
    private final Optional<URI> accountCheck;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();

    public PaymentOfferController(PreAuthorizedCodeService codes, IssuerMetadataTemplates templates, IssuerContextResolver issuers,
                                  @Value("${demo.payment.bank-encryption-jwk}") String bankKey,
                                  @Value("${demo.payment.escrow-trustees}") String trustees,
                                  @Value("${demo.payment.account-check-url}") String accountCheckUrl) {
        checkPublicKey("PAYMENT_BANK_ENCRYPTION_JWK", bankKey);
        checkTrustees(trustees);
        this.codes = codes;
        this.templates = templates;
        this.issuers = issuers;
        this.accountCheck = Optional.of(accountCheckUrl.trim()).filter(url -> !url.isEmpty()).map(URI::create);
    }

    /** The key is published in the Type Metadata, so a private one must stop the issuer before it is served. */
    static void checkPublicKey(String setting, String jwk) {
        ECKey key;
        try {
            key = ECKey.parse(jwk);
        } catch (ParseException | RuntimeException e) {
            // Without the cause: its message could repeat the key.
            throw new IllegalStateException(setting + " is not an EC key in JWK form");
        }
        if (key.isPrivate()) {
            throw new IllegalStateException(setting + " is a private key; set only its public part");
        }
        if (!Curve.P_256.equals(key.getCurve())) {
            throw new IllegalStateException(setting + " must be a P-256 key");
        }
    }

    /** None, or three with a key each. Two with the same key would let one of them open a sealed copy alone. */
    static void checkTrustees(String json) {
        JsonNode trustees;
        try {
            trustees = MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            // Without the cause: its message could repeat a key.
            throw new IllegalStateException("PAYMENT_ESCROW_TRUSTEES is not JSON");
        }
        if (!trustees.isObject() || (!trustees.isEmpty() && trustees.size() != 3)) {
            throw new IllegalStateException("PAYMENT_ESCROW_TRUSTEES must name three trustees, or none");
        }
        Set<String> keys = new HashSet<>();
        trustees.forEach(jwk -> {
            checkPublicKey("PAYMENT_ESCROW_TRUSTEES", jwk.toString());
            if (!keys.add(jwk.path("x").asText())) throw new IllegalStateException("PAYMENT_ESCROW_TRUSTEES names the same key twice");
        });
    }

    /**
     * Whoever adds an account gets a key that can pay from it, so the bank may refuse, for example when the customer's phone number has just
     * moved to a new SIM. The page isn't told why. A bank that can't be asked counts as a refusal.
     */
    private boolean bankAllows() {
        if (accountCheck.isEmpty()) {
            return true;
        }
        HttpRequest request = HttpRequest.newBuilder(accountCheck.get()).timeout(Duration.ofSeconds(15)).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(MAPPER.createObjectNode().put("account_ref", ACCOUNT_REF).toString())).build();
        try {
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            JsonNode answer = response.statusCode() == 200 ? MAPPER.readTree(response.body()) : null;
            return answer != null && answer.path("allowed").isBoolean() && answer.path("allowed").booleanValue();
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    @PostMapping(value = "/demo/payment-offer", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> offer(HttpServletRequest servletRequest) {
        IssuerContext context = issuers.resolve(servletRequest);
        CredentialIssuerMetadata metadata = templates.credentialIssuer(context).resolve(context.issuerIdentifier());
        if (!metadata.credentialConfigurationsSupported().containsKey(CONFIGURATION_ID)) {
            return ResponseEntity.notFound().build(); // a tenant with its own credential types
        }
        if (!bankAllows()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).cacheControl(CacheControl.noStore()).body("{\"error\":\"not_allowed\"}");
        }
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        String code = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
        String txCode = String.format("%0" + CODE_LENGTH + "d", RANDOM.nextInt(1_000_000));

        codes.offer(context, code, new PreAuthorizedCodeSession(
                List.of(CONFIGURATION_ID), Optional.of(txCode),
                Map.of("account_ref", ACCOUNT_REF, "account_holder", "Jordan Example", "pan_last4", "4821"),
                Instant.now().plus(Duration.ofMinutes(10))));

        CredentialOffer offer = new CredentialOffer(metadata.credentialIssuer(), List.of(CONFIGURATION_ID),
                Optional.of(new Grants(Optional.empty(), Optional.of(new PreAuthorizedCodeGrant(code,
                        Optional.of(new TxCode(Optional.of(TxCodeInputMode.NUMERIC), Optional.of(CODE_LENGTH),
                                Optional.of("Enter the code from your bank"))), Optional.empty())))));
        ObjectNode body = MAPPER.createObjectNode();
        body.set("offer", CredentialOfferWriter.write(offer));
        body.put("tx_code", txCode);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body.toString());
    }
}
