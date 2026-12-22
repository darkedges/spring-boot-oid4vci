package com.darkedges.oid4vci.issuer.attestation;

import java.math.BigInteger;
import java.util.Arrays;

/** Reads the DER values of a key attestation in order. Anything malformed is an {@link IllegalArgumentException}. */
final class DerReader {

    static final int BOOLEAN = 0x01;
    static final int INTEGER = 0x02;
    static final int OCTET_STRING = 0x04;
    static final int ENUMERATED = 0x0A;
    static final int SEQUENCE = 0x30;
    static final int SET = 0x31;

    /** @param tag the tag number for a context-specific element, otherwise the whole identifier byte */
    record Element(int tag, boolean contextSpecific, byte[] content) {

        DerReader reader() {
            return new DerReader(content);
        }

        /** An INTEGER or ENUMERATED value. */
        BigInteger number() {
            if (content.length == 0) throw new IllegalArgumentException("empty number");
            return new BigInteger(content);
        }
    }

    private final byte[] der;
    private int position;

    DerReader(byte[] der) {
        this.der = der;
    }

    boolean hasNext() {
        return position < der.length;
    }

    Element next(int expectedTag) {
        Element element = next();
        if (element.contextSpecific() || element.tag() != expectedTag) {
            throw new IllegalArgumentException("expected tag " + expectedTag + " but found " + element.tag());
        }
        return element;
    }

    Element next() {
        int identifier = read();
        boolean contextSpecific = (identifier & 0xC0) == 0x80;
        int tag = contextSpecific ? identifier & 0x1F : identifier;
        if (contextSpecific && tag == 0x1F) {
            tag = 0;
            int part;
            do {
                part = read();
                if (tag > 0xFFFF) throw new IllegalArgumentException("tag is too large");
                tag = tag << 7 | part & 0x7F;
            } while ((part & 0x80) != 0);
        }
        int length = read();
        if (length > 0x7F) {
            int bytes = length & 0x7F;
            if (bytes == 0 || bytes > 3) throw new IllegalArgumentException("unsupported length");
            length = 0;
            while (bytes-- > 0) length = length << 8 | read();
        }
        if (length > der.length - position) throw new IllegalArgumentException("length runs past the end");
        byte[] content = Arrays.copyOfRange(der, position, position + length);
        position += length;
        return new Element(tag, contextSpecific, content);
    }

    private int read() {
        if (position >= der.length) throw new IllegalArgumentException("ends early");
        return der[position++] & 0xFF;
    }
}
