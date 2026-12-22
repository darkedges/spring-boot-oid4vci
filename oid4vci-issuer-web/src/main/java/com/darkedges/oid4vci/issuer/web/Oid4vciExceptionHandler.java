package com.darkedges.oid4vci.issuer.web;

import com.darkedges.oid4vci.core.clientattestation.ClientAttestation;
import com.darkedges.oid4vci.core.error.AttestationChallengeRequiredException;
import com.darkedges.oid4vci.core.error.Oid4vciErrorCode;
import com.darkedges.oid4vci.core.error.Oid4vciException;
import com.darkedges.oid4vci.issuer.NonceService;
import com.darkedges.oid4vci.issuer.attestation.AttestationRevocations;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Maps {@link Oid4vciException} to the OAuth2-shaped {@code {"error": "..."}} JSON body OID4VCI's Token
 * and Credential Endpoints use, with the HTTP status RFC 6749/OID4VCI expects per error code.
 *
 * <p>For {@code invalid_proof}/{@code invalid_nonce} (Section 8.3.1), also embeds a fresh {@code c_nonce}
 * in the error body: the spec allows this so the Wallet can immediately retry the Credential Request
 * with a corrected proof, without a separate round trip to the Nonce Endpoint first.
 *
 * <p>{@link AttestationChallengeRequiredException} (a distinct {@code use_attestation_challenge} case —
 * draft-ietf-oauth-attestation-based-client-auth Section 6.3) gets its own, more specific handler method:
 * Spring MVC dispatches to it in preference to the general one below, since it carries a fresh Challenge
 * that must go out via the {@code OAuth-Client-Attestation-Challenge} response header, not the body.
 *
 * <p>Returns a pre-serialized {@code String} — see {@link IssuerMetadataController}'s Javadoc for why.
 */
@RestControllerAdvice
public class Oid4vciExceptionHandler {

    private final NonceService nonceService;
    private final IssuerContextResolver issuers;

    public Oid4vciExceptionHandler(NonceService nonceService) {
        this(nonceService, IssuerContextResolver.SINGLE_TENANT);
    }

    public Oid4vciExceptionHandler(NonceService nonceService, IssuerContextResolver issuers) {
        this.nonceService = nonceService;
        this.issuers = issuers;
    }

    @ExceptionHandler(AttestationChallengeRequiredException.class)
    public ResponseEntity<String> handle(AttestationChallengeRequiredException e) {
        ObjectNode body = JsonNodeFactory.instance.objectNode();
        body.put("error", e.errorCode().value());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON)
                .header(ClientAttestation.CHALLENGE_HEADER_NAME, e.challenge())
                .body(body.toString());
    }

    /**
     * The tenant couldn't be asked whether a credential may be issued (its issuance hook is down or answered unexpectedly): nothing was
     * issued, and the wallet may try again. 503, not a protocol error: the request was fine.
     */
    @ExceptionHandler(com.darkedges.oid4vci.issuer.IssuanceHook.IssuanceHookUnavailableException.class)
    public ResponseEntity<String> handle(com.darkedges.oid4vci.issuer.IssuanceHook.IssuanceHookUnavailableException e) {
        ObjectNode body = JsonNodeFactory.instance.objectNode();
        body.put("error", "temporarily_unavailable");
        body.put("error_description", "The issuer could not confirm this credential with its tenant. Try again shortly.");
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).cacheControl(CacheControl.noStore())
                .header("Retry-After", "5").contentType(MediaType.APPLICATION_JSON).body(body.toString());
    }

    /** It couldn't be told whether the phone's attestation key is revoked. Nothing is wrong with the request, so the wallet may try again. */
    @ExceptionHandler(AttestationRevocations.UnavailableException.class)
    public ResponseEntity<String> handle(AttestationRevocations.UnavailableException e) {
        System.getLogger(Oid4vciExceptionHandler.class.getName()).log(System.Logger.Level.WARNING, "no credential issued", e);
        ObjectNode body = JsonNodeFactory.instance.objectNode();
        body.put("error", "temporarily_unavailable");
        body.put("error_description", "The issuer could not check this phone's key. Try again shortly.");
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).cacheControl(CacheControl.noStore())
                .header("Retry-After", "60").contentType(MediaType.APPLICATION_JSON).body(body.toString());
    }

    /** As {@link #handle(Oid4vciException, jakarta.servlet.http.HttpServletRequest)}, for a single-tenant issuer. */
    public ResponseEntity<String> handle(Oid4vciException e) {
        return handle(e, null);
    }

    @ExceptionHandler(Oid4vciException.class)
    public ResponseEntity<String> handle(Oid4vciException e, jakarta.servlet.http.HttpServletRequest request) {
        HttpStatus status = e.errorCode() == Oid4vciErrorCode.INVALID_TOKEN || e.errorCode() == Oid4vciErrorCode.INVALID_CLIENT
                ? HttpStatus.UNAUTHORIZED : HttpStatus.BAD_REQUEST;
        ObjectNode body = JsonNodeFactory.instance.objectNode();
        body.put("error", e.errorCode().value());
        if (e.errorCode() == Oid4vciErrorCode.INVALID_PROOF || e.errorCode() == Oid4vciErrorCode.INVALID_NONCE) {
            body.put("c_nonce", request == null ? nonceService.issue() : nonceService.issue(issuers.resolve(request)));
        }
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON)
                .body(body.toString());
    }
}
