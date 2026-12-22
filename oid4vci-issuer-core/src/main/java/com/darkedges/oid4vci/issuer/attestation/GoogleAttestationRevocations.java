package com.darkedges.oid4vci.issuer.attestation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Google's list of revoked Android attestation certificates, fetched when first needed and kept for as long as its {@code Cache-Control}
 * allows.
 *
 * <p>If the list can't be refreshed, the last copy is used until it is {@link #MAX_AGE} old, so a short outage doesn't stop issuing.
 * After that, or if there never was a copy, nothing is answered: a leaked key must not pass because the list is out of reach.
 *
 * @see <a href="https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status">Certificate status</a>
 */
public final class GoogleAttestationRevocations implements AttestationRevocations {

    public static final URI STATUS_LIST = URI.create("https://android.googleapis.com/attestation/status");

    static final Duration MAX_AGE = Duration.ofDays(3);
    private static final Duration MAX_FRESH = Duration.ofDays(1);
    private static final Duration RETRY_AFTER = Duration.ofMinutes(1);
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final Pattern CACHE_MAX_AGE = Pattern.compile("(?:^|[,\\s])max-age=(\\d{1,9})(?:$|[,\\s])", Pattern.CASE_INSENSITIVE);
    /** As Google documents it: the serial number in lowercase hexadecimal, without leading zeros. */
    private static final Pattern SERIAL_NUMBER = Pattern.compile("[a-f1-9][a-f0-9]*");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final URI list;
    private final Clock clock;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();

    private Set<String> revoked;
    private Instant fetchedAt;
    private Instant refreshAt = Instant.MIN;

    public GoogleAttestationRevocations(Clock clock) {
        this(STATUS_LIST, clock);
    }

    /** @param list a copy of Google's list, for an issuer that can't reach the internet. HTTPS, or HTTP on this machine. */
    public GoogleAttestationRevocations(URI list, Clock clock) {
        boolean local = "http".equalsIgnoreCase(list.getScheme()) && List.of("localhost", "127.0.0.1").contains(String.valueOf(list.getHost()));
        if (!"https".equalsIgnoreCase(list.getScheme()) && !local) {
            throw new IllegalArgumentException("the attestation revocation list must be fetched over HTTPS: " + list);
        }
        this.list = list;
        this.clock = clock;
    }

    @Override
    public synchronized boolean isRevoked(BigInteger serialNumber) {
        Instant now = clock.instant();
        Exception failure = null;
        if (!now.isBefore(refreshAt)) {
            try {
                refresh(now);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                failure = e;
            } catch (IOException e) {
                failure = e;
            }
            // Not asked again for every key while it is down.
            if (failure != null) refreshAt = now.plus(RETRY_AFTER);
        }
        if (revoked == null || now.isAfter(fetchedAt.plus(MAX_AGE))) {
            throw new UnavailableException("the list of revoked attestation keys could not be fetched from " + list, failure);
        }
        return revoked.contains(serialNumber.toString(16));
    }

    private void refresh(Instant now) throws IOException, InterruptedException {
        HttpResponse<byte[]> response = http.send(HttpRequest.newBuilder(list).timeout(TIMEOUT).build(), HttpResponse.BodyHandlers.ofByteArray());
        if (response.statusCode() != 200) throw new IOException("HTTP status " + response.statusCode());
        JsonNode entries = MAPPER.readTree(response.body()).path("entries");
        if (!entries.isObject()) throw new IOException("it has no entries");

        Set<String> serialNumbers = new HashSet<>();
        for (var names = entries.fieldNames(); names.hasNext(); ) {
            String name = names.next();
            // Refused whole rather than read in part: a format that changed could hide revoked keys.
            if (!SERIAL_NUMBER.matcher(name).matches()) throw new IOException("it has an entry that is not a serial number");
            // REVOKED or SUSPENDED: neither is to be trusted now, and nor is a status added later.
            serialNumbers.add(name);
        }
        revoked = serialNumbers;
        fetchedAt = now;
        refreshAt = now.plus(freshness(response));
    }

    /** What is left of {@code max-age}, since a cache on the way may have held the list for a while. */
    private static Duration freshness(HttpResponse<?> response) {
        Matcher maxAge = CACHE_MAX_AGE.matcher(String.join(",", response.headers().allValues("Cache-Control")));
        long seconds = maxAge.find() ? Long.parseLong(maxAge.group(1)) : 0;
        try {
            seconds -= response.headers().firstValueAsLong("Age").orElse(0);
        } catch (NumberFormatException e) {
            seconds = 0;
        }
        return Duration.ofSeconds(Math.clamp(seconds, RETRY_AFTER.toSeconds(), MAX_FRESH.toSeconds()));
    }
}
