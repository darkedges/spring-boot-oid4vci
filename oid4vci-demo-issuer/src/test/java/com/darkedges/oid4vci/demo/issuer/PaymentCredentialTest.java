package com.darkedges.oid4vci.demo.issuer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The "payment" profile over real HTTP. Which attested keys are accepted is AndroidKeyAttestationTest's business. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("payment")
class PaymentCredentialTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final String GRANT = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
    private static final ECKey BANK = newKey();
    private static final Map<String, ECKey> TRUSTEES = Map.of("bank", newKey(), "scheme", newKey(), "regulator", newKey());

    @DynamicPropertySource
    static void settings(DynamicPropertyRegistry registry) {
        registry.add("PAYMENT_BANK_ENCRYPTION_JWK", () -> BANK.toPublicJWK().toJSONString());
        registry.add("PAYMENT_ESCROW_TRUSTEES", () -> trustees(TRUSTEES, false));
        registry.add("PAYMENT_ACCOUNT_CHECK_URL", () -> "http://localhost:" + BANK_SERVER.getAddress().getPort() + "/accounts/check");
        registry.add("PAYMENT_ANDROID_APPS", () -> "com.example.wallet=" + "00".repeat(32));
    }

    @LocalServerPort int port;

    /** What the bank answers when asked whether an account may be added: a status and a body. */
    private static volatile Map.Entry<Integer, String> bankAnswer = Map.entry(200, "{\"allowed\":true}");
    private static volatile String bankWasAsked;
    private static final HttpServer BANK_SERVER = bankServer();

    private static HttpServer bankServer() {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/accounts/check", exchange -> {
                bankWasAsked = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                byte[] body = bankAnswer.getValue().getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(bankAnswer.getKey(), body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
            server.start();
            return server;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @AfterAll
    static void stopBank() {
        BANK_SERVER.stop(0);
    }

    @Test
    void isOfferedOnlyWhenTheBankClearlySaysYes() throws Exception {
        json(post("/demo/payment-offer", "application/json", "", null));
        assertThat(MAPPER.readTree(bankWasAsked)).isEqualTo(MAPPER.createObjectNode().put("account_ref", "acct_tok_9f2c1e"));
        try {
            for (Map.Entry<Integer, String> answer : List.of(Map.entry(200, "{\"allowed\":false}"), Map.entry(200, "{}"), Map.entry(200, "{\"allowed\":\"true\"}"),
                    Map.entry(200, "nonsense"), Map.entry(200, ""), Map.entry(500, "{\"allowed\":true}"))) {
                bankAnswer = answer;
                HttpResponse<String> refused = post("/demo/payment-offer", "application/json", "", null);
                assertThat(refused.statusCode()).as(answer.toString()).isEqualTo(403);
                assertThat(refused.body()).doesNotContain("tx_code");
            }
        } finally {
            bankAnswer = Map.entry(200, "{\"allowed\":true}");
        }
    }

    @Test
    void describesThePaymentAccount() throws Exception {
        JsonNode configurations = json(get("/.well-known/openid-credential-issuer")).path("credential_configurations_supported");
        assertThat(configurations.size()).isEqualTo(4);
        String vct = configurations.path("PaymentAccount").path("vct").asText();
        assertThat(vct).isEqualTo(origin() + "/vct/PaymentAccount");

        JsonNode type = json(get("/vct/PaymentAccount"));
        assertThat(type.path("vct").asText()).isEqualTo(vct);
        assertThat(type.path("category").asText()).isEqualTo("urn:eu:europa:ec:eudi:sua:sca");
        assertThat(type.path("transaction_data_types").has("urn:eudi:sca:payment:1")).isTrue();
        assertThat(type.path("presentation_encryption").path("enc").asText()).isEqualTo("A256GCM");
        JsonNode key = type.path("presentation_encryption").path("jwks").path("keys").path(0);
        assertThat(key.path("x").asText()).isEqualTo(BANK.getX().toString());
        assertThat(key.has("d")).isFalse();

        JsonNode escrow = type.path("dispute_escrow");
        assertThat(escrow.path("policy").asText()).isEqualTo("shamir-2-of-3");
        assertThat(escrow.path("trustees").size()).isEqualTo(3);
        TRUSTEES.forEach((name, jwk) -> assertThat(escrow.path("trustees").path(name).path("x").asText()).isEqualTo(jwk.getX().toString()));
    }

    @Test
    void needsThreeTrusteesWithAPublicKeyEachOrNone() {
        assertThatCode(() -> PaymentOfferController.checkTrustees("{}")).doesNotThrowAnyException();
        assertThatCode(() -> PaymentOfferController.checkTrustees(trustees(TRUSTEES, false))).doesNotThrowAnyException();
        assertThatThrownBy(() -> PaymentOfferController.checkTrustees(trustees(TRUSTEES, true)))
                .hasMessageContaining("private key").hasMessageNotContaining(TRUSTEES.get("bank").getD().toString());
        assertThatThrownBy(() -> PaymentOfferController.checkTrustees(trustees(Map.of("bank", BANK, "scheme", newKey()), false)))
                .hasMessageContaining("three");
        assertThatThrownBy(() -> PaymentOfferController.checkTrustees(trustees(Map.of("bank", BANK, "scheme", BANK, "regulator", newKey()), false)))
                .hasMessageContaining("twice");
        assertThatThrownBy(() -> PaymentOfferController.checkTrustees("[]")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> PaymentOfferController.checkTrustees("nonsense")).isInstanceOf(IllegalStateException.class);
    }

    private static String trustees(Map<String, ECKey> keys, boolean withPrivate) {
        ObjectNode json = MAPPER.createObjectNode();
        keys.forEach((name, key) -> json.set(name, MAPPER.valueToTree((withPrivate ? key : key.toPublicJWK()).toJSONObject())));
        return json.toString();
    }

    @Test
    void isOfferedOnlyByItselfAndWithACode() throws Exception {
        assertThat(json(get("/demo/offer")).path("credential_configuration_ids").toString()).doesNotContain("PaymentAccount");

        JsonNode body = json(post("/demo/payment-offer", "application/json", "", null));
        assertThat(body.path("offer").path("credential_configuration_ids").toString()).isEqualTo("[\"PaymentAccount\"]");
        JsonNode txCode = body.path("offer").path("grants").path(GRANT).path("tx_code");
        assertThat(txCode.path("input_mode").asText()).isEqualTo("numeric");
        assertThat(body.path("tx_code").asText()).matches("\\d{6}").hasSize(txCode.path("length").asInt());
    }

    @Test
    void needsTheRightCode() throws Exception {
        JsonNode offered = json(post("/demo/payment-offer", "application/json", "", null));
        assertThat(token(offered, null).statusCode()).isEqualTo(400);
        offered = json(post("/demo/payment-offer", "application/json", "", null));
        assertThat(token(offered, "wrong").statusCode()).isEqualTo(400);
        // A wrong code spends the offer, so codes can't be guessed.
        assertThat(token(offered, offered.path("tx_code").asText()).statusCode()).isEqualTo(400);
    }

    @Test
    void isNotIssuedToASoftwareKey() throws Exception {
        // The same kind of proof gets an ordinary credential, so it is only the missing attestation that is refused.
        JsonNode ordinary = MAPPER.createObjectNode().set("offer", json(get("/demo/offer")));
        assertThat(credential("UniversityDegreeCredential", token(ordinary, null)).statusCode()).isEqualTo(200);

        JsonNode offered = json(post("/demo/payment-offer", "application/json", "", null));
        HttpResponse<String> refused = credential("PaymentAccount", token(offered, offered.path("tx_code").asText()));
        assertThat(refused.statusCode()).isEqualTo(400);
        assertThat(MAPPER.readTree(refused.body()).path("error").asText()).isEqualTo("invalid_proof");
    }

    @Test
    void publishesOnlyAPublicBankKey() {
        assertThatCode(() -> PaymentOfferController.checkPublicKey("KEY", BANK.toPublicJWK().toJSONString())).doesNotThrowAnyException();
        assertThatThrownBy(() -> PaymentOfferController.checkPublicKey("KEY", BANK.toJSONString()))
                .hasMessageContaining("private key").hasMessageNotContaining(BANK.getD().toString());
        assertThatThrownBy(() -> PaymentOfferController.checkPublicKey("KEY", "{}")).isInstanceOf(IllegalStateException.class);
    }

    /** Asks for a credential with a new software key. */
    private HttpResponse<String> credential(String configurationId, HttpResponse<String> token) throws Exception {
        ECKey holder = newKey();
        SignedJWT proof = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("openid4vci-proof+jwt"))
                .jwk(holder.toPublicJWK()).build(), new JWTClaimsSet.Builder().audience(origin()).issueTime(new Date())
                .claim("nonce", json(post("/nonce", "application/json", "", null)).path("c_nonce").asText()).build());
        proof.sign(new ECDSASigner(holder));
        ObjectNode request = MAPPER.createObjectNode().put("credential_configuration_id", configurationId);
        request.putObject("proofs").putArray("jwt").add(proof.serialize());
        return post("/credential", "application/json", request.toString(), json(token).path("access_token").asText());
    }

    private HttpResponse<String> token(JsonNode offered, String txCode) throws Exception {
        String code = offered.path("offer").path("grants").path(GRANT).path("pre-authorized_code").asText();
        return post("/token", "application/x-www-form-urlencoded", "grant_type=" + encode(GRANT) + "&pre-authorized_code=" + encode(code)
                + (txCode == null ? "" : "&tx_code=" + encode(txCode)), null);
    }

    private String origin() {
        return "http://localhost:" + port;
    }

    private HttpResponse<String> get(String path) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create(origin() + path)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, String type, String body, String bearer) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(origin() + path)).header("Content-Type", type)
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (bearer != null) request.header("Authorization", "Bearer " + bearer);
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static JsonNode json(HttpResponse<String> response) throws Exception {
        assertThat(response.statusCode()).isEqualTo(200);
        return MAPPER.readTree(response.body());
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static ECKey newKey() {
        try {
            return new ECKeyGenerator(Curve.P_256).generate();
        } catch (com.nimbusds.jose.JOSEException e) {
            throw new IllegalStateException(e);
        }
    }
}
