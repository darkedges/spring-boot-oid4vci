package com.darkedges.oid4vci.issuer.attestation;

import java.util.Locale;

/**
 * An Android app, as a key attestation names it.
 *
 * @param signingDigest SHA-256 of the app's signing certificate, in hex, with or without colons
 */
public record AndroidApp(String packageName, String signingDigest) {

    public AndroidApp {
        signingDigest = signingDigest.replace(":", "").toLowerCase(Locale.ROOT);
        if (packageName.isBlank() || !signingDigest.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("an Android app needs a package name and the SHA-256 of its signing certificate");
        }
    }

    /** Reads {@code package.name=sha256}. */
    public static AndroidApp parse(String text) {
        int separator = text.indexOf('=');
        if (separator < 0) throw new IllegalArgumentException("expected package.name=sha256 but found: " + text);
        return new AndroidApp(text.substring(0, separator).trim(), text.substring(separator + 1).trim());
    }
}
