package com.darkedges.oid4vci.issuer.attestation;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class GoogleAttestationRevocationsTest {

    private static final String LIST = """
            {"entries":{"abc123":{"status":"REVOKED","reason":"KEY_COMPROMISE"},"6681152659205225093":{"status":"SUSPENDED"}}}""";
    private static final BigInteger REVOKED = new BigInteger("abc123", 16);
    private static final BigInteger GOOD = BigInteger.TEN;

    private Instant now = Instant.parse("2026-12-23T00:00:00Z");
    private final Clock clock = new Clock() {
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    };

    private HttpServer server;
    private int status = 200;
    private String body = LIST;
    private String cacheControl = "public, max-age=86400";
    private String age;
    private int requests;
    private GoogleAttestationRevocations revocations;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.createContext("/status", exchange -> {
            requests++;
            if (cacheControl != null) exchange.getResponseHeaders().add("Cache-Control", cacheControl);
            if (age != null) exchange.getResponseHeaders().add("Age", age);
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        revocations = new GoogleAttestationRevocations(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/status"), clock);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void readsSerialNumbersAsHexadecimal() {
        assertThat(revocations.isRevoked(REVOKED)).isTrue();
        assertThat(revocations.isRevoked(GOOD)).isFalse();
        // Only digits, and still hexadecimal. A suspended key is as little trusted as a revoked one.
        assertThat(revocations.isRevoked(new BigInteger("6681152659205225093", 16))).isTrue();
        assertThat(revocations.isRevoked(new BigInteger("6681152659205225093"))).isFalse();
    }

    @Test
    void keepsTheListForAsLongAsItSays() {
        age = "80000";
        revocations.isRevoked(GOOD);
        advance(Duration.ofSeconds(6399));
        revocations.isRevoked(GOOD);
        assertThat(requests).isEqualTo(1);

        body = "{\"entries\":{\"a\":{\"status\":\"REVOKED\"}}}";
        advance(Duration.ofSeconds(1));
        assertThat(revocations.isRevoked(GOOD)).isTrue();
        assertThat(requests).isEqualTo(2);
    }

    @Test
    void refreshesDailyHoweverLongTheListSays() {
        cacheControl = "max-age=999999999";
        revocations.isRevoked(GOOD);
        advance(Duration.ofDays(1));
        revocations.isRevoked(GOOD);
        assertThat(requests).isEqualTo(2);
    }

    @Test
    void doesNotFetchForEveryKeyWithoutACacheLifetime() {
        cacheControl = null;
        revocations.isRevoked(GOOD);
        revocations.isRevoked(GOOD);
        assertThat(requests).isEqualTo(1);
    }

    @Test
    void usesTheLastCopyThroughAShortOutageOnly() {
        revocations.isRevoked(GOOD);
        status = 500;
        advance(Duration.ofDays(3));
        assertThat(revocations.isRevoked(REVOKED)).isTrue();
        assertThat(revocations.isRevoked(GOOD)).isFalse();
        assertThat(requests).isEqualTo(2); // one try, not one for each key

        advance(Duration.ofSeconds(61));
        assertUnavailable();
        status = 200;
        advance(Duration.ofMinutes(1));
        assertThat(revocations.isRevoked(GOOD)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "not json", "{}", "[]", "{\"entries\":[]}", "{\"entries\":{\"0A\":{\"status\":\"REVOKED\"}}}"})
    void answersNothingFromAListItCannotRead(String unreadable) {
        body = unreadable;
        assertUnavailable();
    }

    @Test
    void answersNothingWithoutAList() {
        server.stop(0);
        assertUnavailable();
    }

    @Test
    void needsHttps() {
        assertThatThrownBy(() -> new GoogleAttestationRevocations(URI.create("http://mirror.example/status"), clock))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("HTTPS");
        assertThatThrownBy(() -> new GoogleAttestationRevocations(URI.create("file:///status.json"), clock))
                .isInstanceOf(IllegalArgumentException.class);
        new GoogleAttestationRevocations(clock);
    }

    private void advance(Duration time) {
        now = now.plus(time);
    }

    private void assertUnavailable() {
        assertThatThrownBy(() -> revocations.isRevoked(GOOD)).isInstanceOf(AttestationRevocations.UnavailableException.class);
    }
}
