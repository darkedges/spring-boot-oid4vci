package com.darkedges.bank;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.core.annotation.Order;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import java.time.*;
import java.util.*;

@Configuration
public class BankSecurity {
    static boolean hasHrRole(Object roles) { return roles instanceof Collection<?> list && list.contains("bank-hr"); }
    static boolean hasHrAccess(org.springframework.security.oauth2.core.oidc.user.OidcUser user, String claim) {
        Object membership = user.getClaims().get(claim);
        // Accept scalar groups only when explicitly configured. The default roles
        // contract still requires an array; all matches remain exact.
        return hasHrRole(membership) || ("groups".equals(claim) && "bank-hr".equals(membership));
    }
    /** The passport issuers the bank accepts (see PassportTrust). */
    @Bean PassportTrust passportTrust(org.springframework.core.env.Environment environment) {
        return PassportTrust.from(environment);
    }
    /**
     * The Journey API (JourneyApiController) accepts only a machine token: an AuthStack client-credentials access token issued by
     * bank.journey.issuer, for this API's audience and scope, to a client named in bank.journey.clients. Stateless, no cookies, no CSRF
     * (a bearer token is not sent by a browser on its own). With no issuer configured the API is off: every call is refused.
     */
    /**
     * The AuthStack console's operations on a staff member (DirectoryActionsController). Bearer only, stateless, no CSRF: the controller
     * checks the administrator's AuthStack console token with AuthStack itself.
     */
    /**
     * The bank's tenant of the shared credential issuer (SharedIssuer): it issues the staff credential, and its issuance hook
     * (IssuerHookController) is answered here. The bank issues and verifies nothing itself, so it doesn't start without this.
     */
    @Bean
    SharedIssuer sharedIssuer(@Value("${bank.credentials.issuer:}") String issuer, @Value("${bank.credentials.token-url:}") String tokenUrl,
                              @Value("${bank.credentials.client-id:}") String clientId, @Value("${bank.credentials.client-secret:}") String clientSecret,
                              @Value("${bank.base-url}") String base,
                              @Value("${bank.credentials.offer-configurations:BankStaffCredential}") List<String> offerConfigurations) {
        needed("issuer", issuer);
        needed("token-url", tokenUrl);
        needed("client-id", clientId);
        needed("client-secret", clientSecret);
        offerConfigurations = offerConfigurations.stream().map(String::trim).filter(c -> !c.isEmpty()).toList();
        if (offerConfigurations.isEmpty()) offerConfigurations = List.of("BankStaffCredential");
        return new SharedIssuer(new SharedIssuer.Settings(issuer.trim().replaceAll("/+$", ""), java.net.URI.create(tokenUrl),
                clientId, clientSecret, base.replaceAll("/+$", "") + "/api/issuer-hook/v1", offerConfigurations),
                java.net.http.HttpClient.newBuilder().connectTimeout(java.time.Duration.ofSeconds(5)).build(), Clock.systemUTC());
    }
    /**
     * The bank's tenant of the shared credential verifier (SharedVerifier): passport checks and staff sign-ins happen there. It calls
     * with the same dedicated worker as the issuer's tenant API.
     */
    @Bean
    SharedVerifier sharedVerifier(@Value("${bank.credentials.verifier:}") String verifier,
                                  @Value("${bank.credentials.token-url:}") String tokenUrl, @Value("${bank.credentials.client-id:}") String clientId,
                                  @Value("${bank.credentials.client-secret:}") String clientSecret) {
        needed("verifier", verifier);
        needed("token-url", tokenUrl);
        needed("client-id", clientId);
        needed("client-secret", clientSecret);
        var http = java.net.http.HttpClient.newBuilder().connectTimeout(java.time.Duration.ofSeconds(5)).build();
        return new SharedVerifier(verifier.trim(), http,
                new WorkerToken(java.net.URI.create(tokenUrl), clientId, clientSecret, http, Clock.systemUTC()));
    }
    static void needed(String setting, String value) {
        if (value.isBlank()) {
            throw new IllegalArgumentException("Set bank.credentials." + setting + " (BANK_CREDENTIALS_" + setting.toUpperCase(Locale.ROOT).replace('-', '_') + ")");
        }
    }
    /** The shared issuer's calls to the bank's issuance hook: stateless, no CSRF; IssuerHookController checks each call's signed token. */
    @Bean @Order(-2) SecurityFilterChain issuerHook(HttpSecurity http) throws Exception {
        return http.securityMatcher("/api/issuer-hook/**").csrf(c -> c.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(org.springframework.security.config.http.SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();
    }
    @Bean @Order(-1) SecurityFilterChain directoryActions(HttpSecurity http) throws Exception {
        return http.securityMatcher("/api/directory/**").csrf(c -> c.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(org.springframework.security.config.http.SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();
    }
    @Bean @Order(0) SecurityFilterChain journey(HttpSecurity http,
            @Value("${bank.journey.issuer:}") String issuer, @Value("${bank.journey.jwk-set-uri:}") String jwkSetUri,
            @Value("${bank.journey.audience:bank-journey}") String audience, @Value("${bank.journey.scope:bank.journey}") String scope,
            @Value("${bank.journey.clients:}") String clients) throws Exception {
        http.securityMatcher("/api/journey/**").csrf(c -> c.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(org.springframework.security.config.http.SessionCreationPolicy.STATELESS));
        if (issuer.isBlank()) return http.authorizeHttpRequests(a -> a.anyRequest().denyAll()).build();
        var decoder = journeyDecoder(issuer, jwkSetUri, audience, scope, clients);
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated())
            .oauth2ResourceServer(o -> o.jwt(j -> j.decoder(decoder))).build();
    }
    static org.springframework.security.oauth2.jwt.JwtDecoder journeyDecoder(String issuer, String jwkSetUri, String audience, String scope, String clients) {
        var decoder = jwkSetUri.isBlank()
            ? org.springframework.security.oauth2.jwt.NimbusJwtDecoder.withIssuerLocation(issuer).build()
            : org.springframework.security.oauth2.jwt.NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
        decoder.setJwtValidator(new org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator<>(
            org.springframework.security.oauth2.jwt.JwtValidators.createDefaultWithIssuer(issuer), journeyClaims(audience, scope, clients)));
        return decoder;
    }
    /** The audience, a scope and an allowed client, all required: a token for another API, or from another client, is refused. */
    static org.springframework.security.oauth2.core.OAuth2TokenValidator<org.springframework.security.oauth2.jwt.Jwt> journeyClaims(String audience, String scope, String clients) {
        Set<String> allowed = new HashSet<>(Arrays.stream(clients.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList());
        var invalid = new org.springframework.security.oauth2.core.OAuth2Error("invalid_token", "Not a Journey API token", null);
        return jwt -> {
            Object scopes = jwt.getClaims().get("scope");
            boolean hasScope = scopes instanceof String s ? Arrays.asList(s.split(" ")).contains(scope) : scopes instanceof Collection<?> c && c.contains(scope);
            boolean hasAudience = jwt.getAudience() != null && jwt.getAudience().contains(audience);
            boolean allowedClient = allowed.contains(Objects.toString(jwt.getClaims().get("client_id"), ""));
            return hasScope && hasAudience && allowedClient
                ? org.springframework.security.oauth2.core.OAuth2TokenValidatorResult.success()
                : org.springframework.security.oauth2.core.OAuth2TokenValidatorResult.failure(invalid);
        };
    }
    /**
     * Where a failed sign-in lands. A staff sign-in that AuthStack refused (error=access_denied at /login/oauth2/code/staff: the
     * bank-staff-signin flow found the staff member inactive or superseded) shows the home page's staff message; every other failure,
     * an HR sign-in's included, the generic one.
     */
    static String signInFailurePage(String requestUri, org.springframework.security.core.AuthenticationException exception) {
        boolean staffCallback = requestUri != null && requestUri.endsWith("/login/oauth2/code/staff");
        boolean denied = exception instanceof org.springframework.security.oauth2.core.OAuth2AuthenticationException oauth
                && "access_denied".equals(oauth.getError().getErrorCode());
        return staffCallback && denied ? "/?staff=refused" : "/?signin=failed";
    }
    /** HR access only ever comes from the HR provider: a staff sign-in through AuthStack never grants it, whatever its token carries. */
    static boolean grantsHr(String registrationId, org.springframework.security.oauth2.core.oidc.user.OidcUser user, String claim) {
        return "hr".equals(registrationId) && hasHrAccess(user, claim);
    }
    @Bean @Order(2) SecurityFilterChain portal(HttpSecurity http, @Value("${bank.hr-claim:roles}") String hrClaim, StaffSignIn staffSignIn) throws Exception {
        OidcUserService delegate = new OidcUserService();
        return http.authorizeHttpRequests(a -> a.requestMatchers("/hr", "/hr/**").hasAuthority("BANK_HR").requestMatchers("/account/**").authenticated().anyRequest().permitAll())
            .exceptionHandling(e -> e.accessDeniedHandler((request, response, exception) -> {
                response.setStatus(403);
                request.getRequestDispatcher("/account/access").forward(request, response);
            }))
            .logout(l -> l.invalidateHttpSession(true).clearAuthentication(true).deleteCookies("JSESSIONID").logoutSuccessUrl("/"))
            // HR pages send a signed-out browser straight to the HR provider, as they did when it was the only one (with a second, staff,
            // registration Spring would otherwise show its own choice page). A staff sign-in goes to /oauth2/authorization/staff.
            .oauth2Login(o -> o.loginPage("/oauth2/authorization/hr")
                .failureHandler((request, response, exception) -> response.sendRedirect(signInFailurePage(request.getRequestURI(), exception)))
                .successHandler(staffSignIn.successHandler())
                .userInfoEndpoint(u -> u.oidcUserService(request -> {
                var user = delegate.loadUser(request);
                var authorities = new ArrayList<org.springframework.security.core.GrantedAuthority>(user.getAuthorities());
                if (grantsHr(request.getClientRegistration().getRegistrationId(), user, hrClaim)) authorities.add(new SimpleGrantedAuthority("BANK_HR"));
                return new DefaultOidcUser(authorities, user.getIdToken(), user.getUserInfo());
            }))).build();
    }
}
