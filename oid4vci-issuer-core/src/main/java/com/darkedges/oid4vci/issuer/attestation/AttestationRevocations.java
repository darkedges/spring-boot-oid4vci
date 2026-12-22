package com.darkedges.oid4vci.issuer.attestation;

import java.math.BigInteger;

/** Says which attestation certificates are no longer trusted, because their keys leaked or their hardware turned out to be flawed. */
@FunctionalInterface
public interface AttestationRevocations {

    /**
     * @param serialNumber a certificate's serial number
     * @throws UnavailableException when that isn't known now, so the attestation must not be accepted
     */
    boolean isRevoked(BigInteger serialNumber);

    /** The answer isn't known at the moment. The attestation may be fine, so the wallet can try again. */
    class UnavailableException extends RuntimeException {
        public UnavailableException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
