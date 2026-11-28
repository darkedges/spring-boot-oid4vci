package com.darkedges.bank;

import com.fasterxml.jackson.databind.*;
import com.nimbusds.jose.jwk.ECKey;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import java.security.*;
import java.time.*;
import java.util.*;

@Controller
public class BankController {
    private static final ObjectMapper JSON = new ObjectMapper();
    private InvitationEmailService invitationEmail;
    @org.springframework.beans.factory.annotation.Autowired
    void setInvitationEmail(InvitationEmailService invitationEmail) { this.invitationEmail = invitationEmail; }
    private DirectoryOutbox directory;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setDirectory(DirectoryOutbox directory) { this.directory = directory; }
    /** This attempt's person changed: their AuthStack user is brought up to date (AuthStackDirectory). In the change's own transaction. */
    void directoryChanged(UUID attemptId) { if (directory != null) directory.changed(attemptId); }
    private String applicantEntry = "portal", applicantEntryUrl = "";
    @org.springframework.beans.factory.annotation.Autowired
    void setApplicantEntry(@Value("${bank.applicant-entry:portal}") String entry, @Value("${bank.applicant-entry-url:}") String url) { this.applicantEntry=entry; this.applicantEntryUrl=url; }
    /** Where an invitation link sends the applicant: this portal, or (bank.applicant-entry=authr) the Authr applicant journey. The token
     *  travels in the URL fragment there, so it never reaches a server log or a Referer header. */
    String invitationLink(String invitation) {
        if (applicantJourneyInAuthr()) return applicantEntryUrl + "#invite=" + invitation;
        return base + "/invite/" + invitation;
    }
    boolean applicantJourneyInAuthr() { return "authr".equals(applicantEntry) && !applicantEntryUrl.isBlank(); }
    /** The portal's own applicant pages are retired while the journey runs in Authr: they answer 404. */
    void requirePortalApplicantPages() {
        if (applicantJourneyInAuthr()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
    private void deliverInvitation(String email, String link, Model model) {
        model.addAttribute("invite", link);
        if (invitationEmail != null) invitationEmail.deliver(email, link, model);
    }
    private final JdbcTemplate db;
    private final String base, name;
    private final PassportTrust passports;
    /** The bank's tenant of the shared credential issuer: it issues the staff credential, asking the bank's hook first. */
    private final SharedIssuer shared;
    /** The bank's tenant of the shared verifier: it carries out passport checks and staff sign-ins, and the bank collects the results. */
    private final SharedVerifier verifier;
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(BankController.class);
    public BankController(JdbcTemplate db, @Value("${bank.base-url}") String base, PassportTrust passports, @Value("${bank.name}") String name,
        SharedIssuer shared, SharedVerifier verifier) {
        this.db=db; this.base=base; this.passports=passports; this.name=name; this.shared=shared; this.verifier=verifier;
    }
    static String token() { byte[] b=new byte[32]; new SecureRandom().nextBytes(b); return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
    static String hash(String s) { try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(java.nio.charset.StandardCharsets.UTF_8))); } catch(Exception e) { throw new IllegalStateException(e); } }
    static String normalize(String s) { return s.replace('<',' ').trim().replaceAll("\\s+"," ").toUpperCase(Locale.ROOT); }
    static void require(boolean ok, String message) { if(!ok) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,message); }
    @ModelAttribute("showLogout") boolean showLogout(jakarta.servlet.http.HttpServletRequest request) {
        var principal=request.getUserPrincipal();
        boolean signedIn=principal!=null && !(principal instanceof org.springframework.security.authentication.AnonymousAuthenticationToken)
                && (!(principal instanceof org.springframework.security.core.Authentication auth) || auth.isAuthenticated());
        var session=request.getSession(false);
        return signedIn || (session!=null && (session.getAttribute("staff")!=null || session.getAttribute("hire")!=null));
    }
    private boolean staffSso;
    /** Staff can sign in through AuthStack when the "staff" registration is configured (profile authstack-staff, see StaffSignIn). */
    @org.springframework.beans.factory.annotation.Autowired
    void setClientRegistrations(org.springframework.beans.factory.ObjectProvider<org.springframework.security.oauth2.client.registration.ClientRegistrationRepository> registrations) {
        var repository = registrations.getIfAvailable();
        staffSso = repository != null && repository.findByRegistrationId(StaffSignIn.REGISTRATION) != null;
    }
    @ModelAttribute void branding(Model m) { m.addAttribute("bankName",name); m.addAttribute("mailEnabled",invitationEmail != null && invitationEmail.enabled()); m.addAttribute("staffSso",staffSso); }
    @GetMapping("/") String home() { return "home"; }
    @GetMapping({"/hr", "/hr/"}) String hires(Model m) { var rows=db.queryForList("select h.*, followup.id as next_hire_id from bank_hire h left join bank_hire followup on followup.previous_hire_id=h.id order by h.created_at desc");
        for(var h:rows) h.put("mismatch",h.get("verified_family")!=null && (!normalize((String)h.get("expected_given")).equals(normalize((String)h.get("verified_given"))) || !normalize((String)h.get("expected_family")).equals(normalize((String)h.get("verified_family"))) || !h.get("birth_date").equals(h.get("verified_birth"))));
        // Whether the person's AuthStack user is up to date (only for current attempts, and only once the bank is connected).
        if (directory != null) for (var h : rows) if (h.get("next_hire_id")==null) h.put("directory", directory.state((UUID) h.get("id")));
        // Staff credentials the holder has deleted from their wallet, as the issuer reported.
        var deletions = db.queryForList("select hire_id, credential_configuration_id, to_char(deleted_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI') as deleted_at from bank_issued_credential where deleted_at is not null order by deleted_at");
        for (var h : rows) h.put("walletDeletions", deletions.stream().filter(d -> h.get("id").equals(d.get("hire_id"))).toList());
        m.addAttribute("hires",rows.stream().filter(h -> h.get("next_hire_id")==null).toList());
        m.addAttribute("hireHistory",rows.stream().filter(h -> h.get("next_hire_id")!=null).toList()); return "hr"; }
    @PostMapping("/hr/hires") @Transactional String create(@RequestParam String given, @RequestParam String family,
        @RequestParam LocalDate birth, @RequestParam String email, @RequestParam String department, Model m, java.security.Principal actor) {
        require(!family.isBlank() && InvitationEmailService.validAddress(email.trim()) && !department.isBlank() && birth.isBefore(LocalDate.now()),"Required hire details are invalid");
        UUID id=UUID.randomUUID(); String invitation=token();
        db.update("insert into bank_hire(id,expected_given,expected_family,birth_date,email,department,invite_hash,invite_expires) values (?,?,?,?,?,?,?,?)",id,given.trim(),family.trim(),birth,email.trim(),department.trim(),hash(invitation),java.sql.Timestamp.from(Instant.now().plus(Duration.ofDays(7))));
        audit(id,"CREATED",actor.getName()); directoryChanged(id); deliverInvitation(email.trim(),invitationLink(invitation),m); return "invitation";
    }
    @PostMapping("/hr/hires/{id}/invite") @Transactional String invite(@PathVariable UUID id, Model m, java.security.Principal actor) {
        String t=token(); require(db.update("update bank_hire set invite_hash=?, invite_expires=? where id=? and status in ('INVITED','REVIEW')",hash(t),java.sql.Timestamp.from(Instant.now().plus(Duration.ofDays(7))),id)==1,"Hire cannot be invited");
        audit(id,"INVITATION_REISSUED",actor.getName()); deliverInvitation((String)db.queryForMap("select email from bank_hire where id=?",id).get("email"),invitationLink(t),m); return "invitation";
    }
    @PostMapping("/hr/hires/{id}/reverify") @Transactional String reverify(@PathVariable UUID id, @RequestParam(defaultValue="false") boolean forcePassportCheck, Model model, java.security.Principal actor) {
        var started = startReactivation(id, forcePassportCheck, actor.getName(), null, model);
        // Repeated submissions return to the same request and leave its invitation valid.
        return started.created() ? "invitation" : "redirect:/hr#hire-" + started.attemptId();
    }
    record Reactivation(UUID attemptId, boolean created) {}
    /** Start a linked new attempt for a closed hire, and email its invitation. HR's page and the AuthStack console (DirectoryActionsController). */
    @Transactional public Reactivation startReactivation(UUID id, boolean forcePassportCheck, String actor, String channel) {
        return startReactivation(id, forcePassportCheck, actor, channel, new org.springframework.ui.ExtendedModelMap());
    }
    Reactivation startReactivation(UUID id, boolean forcePassportCheck, String actor, String channel, Model model) {
        var previous = db.queryForMap("select * from bank_hire where id=? for update", id);
        requireDecision(Set.of("REVOKED","INACTIVE","CANCELLED","REJECTED").contains(previous.get("status")), "Only a closed hire can be requested for verification again");
        var followups = db.queryForList("select id from bank_hire where previous_hire_id=?", id);
        if (!followups.isEmpty()) return new Reactivation((UUID) followups.getFirst().get("id"), false);
        UUID nextId = UUID.randomUUID();
        String invitation = token();
        db.update("insert into bank_hire(id,expected_given,expected_family,birth_date,email,department,invite_hash,invite_expires,previous_hire_id) values (?,?,?,?,?,?,?,?,?)",
                nextId, previous.get("expected_given"), previous.get("expected_family"), previous.get("birth_date"), previous.get("email"), previous.get("department"), hash(invitation), java.sql.Timestamp.from(Instant.now().plus(Duration.ofDays(7))), id);
        if (forcePassportCheck) {
            db.update("update bank_hire set passport_check_after=? where id=?",java.sql.Timestamp.from(Instant.now()),nextId);
            audit(nextId,"FRESH_PASSPORT_CHECK_REQUIRED",actor,channel);
        }
        audit(id, "VERIFICATION_REQUEST_REISSUED", actor, channel);
        audit(nextId, "VERIFICATION_REQUESTED", actor, channel);
        directoryChanged(nextId);
        deliverInvitation((String)previous.get("email"), invitationLink(invitation), model);
        return new Reactivation(nextId, true);
    }
    String reverify(UUID id, Model model, java.security.Principal actor) { return reverify(id,false,model,actor); }
    Instant passportCheckAfter(UUID hire) {
        var rows=db.queryForList("select passport_check_after from bank_hire where id=?",hire);
        return rows.isEmpty() || rows.getFirst().get("passport_check_after")==null ? null : ((java.sql.Timestamp)rows.getFirst().get("passport_check_after")).toInstant();
    }
    static boolean freshPassport(com.fasterxml.jackson.databind.JsonNode claims, Instant cutoff) {
        if(cutoff==null) return true;
        try { var proofed=Instant.parse(claims.path("proofed_at").asText());return !proofed.isBefore(cutoff) && !proofed.isAfter(Instant.now().plusSeconds(60)); }
        catch(Exception invalid) { return false; }
    }
    @PostMapping("/hr/hires/{id}/decision") @Transactional String decision(@PathVariable UUID id,@RequestParam String decision,@RequestParam(defaultValue="") String reason,java.security.Principal actor) {
        applyDecision(id, decision, reason, actor.getName(), null);
        return "redirect:/hr";
    }
    /** A decision on one attempt, with the bank's rules. HR's page and, for revoke and deactivate, the AuthStack console (DirectoryActionsController). */
    @Transactional public void applyDecision(UUID id, String decision, String reason, String actor, String channel) {
        var hire=db.queryForMap("select * from bank_hire where id=? for update",id);
        requireDecision(Set.of("approve","reject","cancel","deactivate","revoke").contains(decision),"Unknown decision");
        if ("revoke".equals(decision)) {
            if ("REVOKED".equals(hire.get("status"))) return;
            // Serialize with issuance through the hire row lock. If issuance won
            // the race, withdrawing approval also blocks the newly active staff access.
            requireDecision(Set.of("APPROVED","ACTIVE").contains(hire.get("status")), "Only an approved hire can have approval revoked");
            requireDecision(!reason.isBlank(), "Enter a reason for revoking approval");
            db.update("update bank_hire set status='REVOKED',revocation_reason=?,revoked_by=?,revoked_at=now() where id=?", reason.trim(), actor, id);
            if (channel == null) db.update("insert into bank_audit(hire_id,action,actor,reason) values (?,'APPROVAL_REVOKED',?,?)", id, actor, reason.trim());
            else db.update("insert into bank_audit(hire_id,action,actor,reason,channel) values (?,'APPROVAL_REVOKED',?,?,?)", id, actor, reason.trim(), channel);
            directoryChanged(id);
            // A live staff offer is withdrawn too (the issuance hook would refuse it anyway).
            shared.withdraw(String.valueOf(id));
            return;
        }
        String completedState = switch (decision) {
            case "approve" -> "APPROVED";
            case "reject" -> "REJECTED";
            case "cancel" -> "CANCELLED";
            default -> "INACTIVE";
        };
        // A retry must not overwrite the first review or append another audit event.
        if (completedState.equals(hire.get("status")) || ("approve".equals(decision) && "ACTIVE".equals(hire.get("status")))) return;
        String next;
        if(decision.equals("approve")) {
            requireDecision("REVIEW".equals(hire.get("status")),"A verified identity must be reviewed first");
            boolean mismatch=!normalize((String)hire.get("expected_given")).equals(normalize((String)hire.get("verified_given"))) || !normalize((String)hire.get("expected_family")).equals(normalize((String)hire.get("verified_family"))) || !hire.get("birth_date").equals(hire.get("verified_birth"));
            requireDecision(!mismatch || !reason.isBlank(),"A mismatch requires an explanation"); next="APPROVED";
        } else if(decision.equals("deactivate")) { requireDecision("ACTIVE".equals(hire.get("status")),"Staff is not active"); next="INACTIVE"; }
        else { requireDecision(Set.of("INVITED","REVIEW").contains(hire.get("status")),"Hire is no longer awaiting a decision"); next=decision.equals("reject")?"REJECTED":"CANCELLED"; }
        db.update("update bank_hire set status=?, decision_reason=?, reviewer=?, reviewed_at=now() where id=?",next,reason,actor,id);
        audit(id,next,actor,channel); directoryChanged(id);
    }
    static final class HireDecisionException extends ResponseStatusException {
        HireDecisionException(String message) { super(HttpStatus.BAD_REQUEST, message); }
    }
    static void requireDecision(boolean valid, String message) {
        if (!valid) throw new HireDecisionException(message);
    }
    @ExceptionHandler(HireDecisionException.class)
    String decisionError(HireDecisionException error, org.springframework.web.servlet.mvc.support.RedirectAttributes redirect) {
        redirect.addFlashAttribute("decisionError", error.getReason());
        return "redirect:/hr";
    }
    @GetMapping("/invite/{token}") String claim(@PathVariable String token,HttpSession session,jakarta.servlet.http.HttpServletRequest servletRequest) {
        // A link sent before the journey moved to Authr still works: it opens the Authr journey, the token moving into the URL fragment.
        if (applicantJourneyInAuthr()) return "redirect:" + invitationLink(token);
        var rows=db.queryForList("select id from bank_hire where invite_hash=? and invite_expires>now() and status not in ('CANCELLED','REJECTED','INACTIVE','REVOKED')",hash(token));
        require(rows.size()==1,"Invitation is invalid or expired");
        // Rotation prevents an observed pre-existing session identifier from becoming the applicant session.
        servletRequest.changeSessionId(); session.setAttribute("hire",rows.getFirst().get("id").toString());
        return "redirect:/onboarding";
    }
    @GetMapping({"/onboarding", "/onboarding/"}) String progress(HttpSession session, Model m) {
        requirePortalApplicantPages();
        UUID id=applicant(session); var h=db.queryForMap("select * from bank_hire where id=?",id);
        m.addAttribute("hire",h); m.addAttribute("passportIssuer",String.join(", ",passports.issuers())); return "onboarding";
    }
    UUID applicant(HttpSession session) { Object id=session.getAttribute("hire"); require(id!=null,"Open your invitation first"); return UUID.fromString(id.toString()); }
    @PostMapping("/onboarding/present") String present(HttpSession session,Model m) { requirePortalApplicantPages(); UUID hire=applicant(session); require(awaitingIdentity(hire),"This invitation is not awaiting identity"); return start(hire,session,m); }
    /** The bank page's own staff sign-in; retired (404) while staff sign in through AuthStack. */
    @PostMapping("/staff/login") String login(HttpSession session,Model m) {
        if (staffSso) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        return start(null,session,m);
    }
    String start(UUID hire,HttpSession session,Model m) {
        var p=newPresentation(hire,"portal"); session.setAttribute("vp:"+p.id(),p.secret());
        m.addAttribute("requestUrl",p.requestUri()); m.addAttribute("walletUrl",p.walletUri()); m.addAttribute("resultUrl","/vp/result/"+p.id()); m.addAttribute("statusUrl","/vp/status/"+p.id()); m.addAttribute("qrImage",WalletQr.image(p.walletUri())); return "presentation";
    }
    /** A presentation request: the wallet fetches requestUri; only whoever holds secret (a browser session, or an Authr journey) can see its result. */
    record NewPresentation(String id, String secret, Instant expiresAt, String requestUri, String walletUri) {}
    /**
     * What a verified passport of a trusted issuer does: when it is fresh enough, with acceptable evidence, the
     * hire gets the verified identity and holder key and moves to review. Anything else is refused before anything is written.
     */
    private void identityPresented(UUID hire, JsonNode c, String holderJwk) {
        require(freshPassport(c,passportCheckAfter(hire)),"A fresh Passport check is required. Complete Identity Proofing again."); require(PassportEvidencePolicy.accepts(c),"Passport credential lacks acceptable proofing evidence or is expired"); require(!c.path("family_name").asText().isBlank() && !c.path("assurance_level").asText().isBlank(),"Missing identity or assurance");
        LocalDate birth=LocalDate.parse(c.path("birth_date").asText());
        require(db.update("update bank_hire set verified_given=?,verified_family=?,verified_birth=?,holder_jwk=?,status='REVIEW' where id=? and status='INVITED'",c.path("given_name").asText(),c.path("family_name").asText(),birth,holderJwk,hire)==1,"Hire is not awaiting identity"); audit(hire,"IDENTITY_PRESENTED","applicant"); directoryChanged(hire);
    }
    /**
     * A presentation the shared verifier carries out (a staff sign-in, or an applicant's passport check): its request, its response; the
     * bank collects the result ({@link #settle}). A passport check HR asked to be repeated passes on how recent it has to be.
     */
    NewPresentation newPresentation(UUID hire, String channel) {
        String id=token(), secret=token();
        SharedVerifier.Transaction asked;
        try {
            Instant cutoff=hire==null?null:passportCheckAfter(hire);
            asked=verifier.create(hire==null?"staff-sign-in":"passport",id,Duration.ofSeconds(600),
                    cutoff==null?Map.of():Map.of("passport_check_after",cutoff.toString()));
        } catch (Exception unavailable) {
            log.warn("The shared verifier could not start a presentation: {}", unavailable.toString());
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Presentations are unavailable. Try again shortly.");
        }
        // The database's clock sets the expiry, as it is the one that checks it (expires_at > now()).
        Instant expires=db.queryForObject("insert into bank_presentation(id,nonce,hire_id,browser_secret_hash,expires_at,channel,verifier_transaction_id) values (?,?,?,?,now() + interval '600 seconds',?,?) returning expires_at",java.sql.Timestamp.class,id,token(),hire,hash(secret),channel,asked.id()).toInstant();
        return new NewPresentation(id,secret,expires,asked.requestUri(),asked.walletUri());
    }
    /**
     * Brings a presentation the shared verifier is carrying out up to date: once the verifier has verified it, collects the result and
     * applies the bank's rules, completing or refusing the presentation. Call within a transaction, and only for whoever may see the
     * presentation; true when it changed. While the verifier can't be reached the presentation stays pending.
     */
    boolean settle(String id) {
        // Locked, so of several callers one collects the result; the others then find it settled.
        var rows=db.queryForList("select verifier_transaction_id,hire_id from bank_presentation where id=? and verifier_transaction_id is not null and complete=false and refused_reason is null and expires_at>now() for update",id);
        if (rows.isEmpty()) return false;
        String transaction=(String)rows.getFirst().get("verifier_transaction_id");
        UUID hire=(UUID)rows.getFirst().get("hire_id");
        // A result is handed out once, so it isn't collected for a hire that can no longer use it. The hire is locked until it is applied.
        if (hire!=null) {
            db.queryForList("select id from bank_hire where id=? for update",hire);
            if (!awaitingIdentity(hire)) return false;
        }
        Optional<SharedVerifier.Credential> verified;
        try {
            if (!"verified".equals(verifier.status(transaction))) return false;
            verified=verifier.collect(transaction,hire==null?"staff":"passport");
        } catch (Exception unavailable) {
            log.warn("Could not collect a presentation from the shared verifier: {}", unavailable.toString());
            return false;
        }
        if (verified.isEmpty()) return false;
        try {
            return hire==null ? settleStaff(id,verified.get()) : settlePassport(id,hire,verified.get());
        } catch (ResponseStatusException | IllegalArgumentException | DateTimeException unacceptable) {
            // Verified, yet not what the bank accepts: it can't be answered again, and expires. Nothing has been written.
            log.warn("The shared verifier's result was not accepted: {}", unacceptable.getMessage());
            return false;
        }
    }
    /**
     * The rules every verified result meets. The verifier trusts its issuers for every query, so which issuer may issue which type is
     * checked here.
     */
    private JsonNode acceptable(SharedVerifier.Credential credential, java.util.function.BiPredicate<String,String> issuerAndType) {
        var claims=credential.claims(); String iss=credential.issuer();
        require("dc+sd-jwt".equals(credential.format()) && iss.equals(claims.path("iss").asText()) && issuerAndType.test(iss,claims.path("vct").asText()),"Wrong credential type");
        require(claims.has("exp") && claims.path("exp").asLong()>Instant.now().getEpochSecond(),"Expired credential");
        require(credential.holderKey().isObject(),"No holder key was proved");
        return claims;
    }
    private boolean settlePassport(String id, UUID hire, SharedVerifier.Credential credential) {
        var claims=acceptable(credential,passports::accepts);
        identityPresented(hire,claims,credential.holderKey().toString());
        db.update("update bank_presentation set complete=true where id=?",id);
        return true;
    }
    private boolean settleStaff(String id, SharedVerifier.Credential credential) {
        var claims=acceptable(credential,(iss,vct)->iss.equals(shared.issuer()) && vct.equals(iss+"/vct/BankStaffCredential"));
        // bank_id is the issuer the credential names: the bank's tenant of the shared issuer.
        require(credential.issuer().equals(claims.path("bank_id").asText()),"Wrong bank");
        UUID staff=UUID.fromString(claims.path("staff_id").asText());
        if (!isActive(staff)) { refuse(id,"staff_inactive"); return true; }
        var current=db.queryForMap("select issued_credential from bank_hire where id=?",staff);
        if (!(current.get("issued_credential") instanceof String stored && sameCredential(stored,claims,credential.holderKey()))) {
            refuse(id,"staff_superseded"); return true;
        }
        db.update("update bank_presentation set complete=true,staff_id=? where id=?",staff,id);
        return true;
    }
    /**
     * Whether verified claims are those of the stored credential. The verifier hands out claims, not the credential, so it is matched on
     * what tells one issuance from another: its issuer, when it was issued and expires, and the holder key it is bound to.
     */
    static boolean sameCredential(String stored, JsonNode claims, JsonNode holderKey) {
        try {
            JsonNode issued=JSON.readTree(com.nimbusds.jwt.SignedJWT.parse(stored.split("~",2)[0]).getPayload().toString());
            for (String name:List.of("iss","iat","exp")) if (!issued.path(name).asText().equals(claims.path(name).asText())) return false;
            return thumbprint(issued.path("cnf").path("jwk")).equals(thumbprint(holderKey));
        } catch (Exception unreadable) { return false; }
    }
    private static String thumbprint(JsonNode jwk) throws Exception { return com.nimbusds.jose.jwk.JWK.parse(jwk.toString()).computeThumbprint().toString(); }
    /** INVITED and not superseded by a newer attempt: the only state in which a Passport presentation can be started. */
    boolean awaitingIdentity(UUID hire) {
        return db.queryForObject("select count(*) from bank_hire h where h.id=? and h.status='INVITED' and not exists (select 1 from bank_hire newer where newer.previous_hire_id=h.id)",Integer.class,hire)==1;
    }
    Map<String,Object> transaction(String id) { var rows=db.queryForList("select * from bank_presentation where id=? and expires_at>now()",id); require(rows.size()==1,"Presentation expired"); return rows.getFirst(); }
    /**
     * A verified presentation the bank turns down (an inactive or superseded staff member), recorded so the browser or Authr journey
     * waiting on it reports "refused" at once instead of waiting for it to expire. Only a credential that verified can refuse a
     * presentation, so a stranger with the QR code can't end a sign-in.
     */
    void refuse(String id, String reason) {
        db.update("update bank_presentation set refused_reason=? where id=? and refused_reason is null", reason, id);
    }
    @GetMapping(value="/vp/status/{id}",produces="application/json") @ResponseBody @Transactional
    String presentationStatus(@PathVariable String id, HttpSession session) {
        Object secret=session.getAttribute("vp:"+id);
        if(secret==null) throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Open the request in its original browser");
        var rows=db.queryForList("select complete,refused_reason,expires_at,browser_secret_hash from bank_presentation where id=?",id);
        if(rows.size()!=1 || !hash(secret.toString()).equals(rows.getFirst().get("browser_secret_hash")))
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Open the request in its original browser");
        if (settle(id)) rows=db.queryForList("select complete,refused_reason,expires_at,browser_secret_hash from bank_presentation where id=?",id);
        var tx=rows.getFirst();
        String status=presentationStatus(tx, ((java.sql.Timestamp)tx.get("expires_at")).toInstant().isAfter(Instant.now()));
        return "{\"status\":\""+status+"\"}";
    }
    @GetMapping("/vp/result/{id}") @Transactional String result(@PathVariable String id,HttpSession session,jakarta.servlet.http.HttpServletRequest servletRequest) {
        var tx=transaction(id); Object secret=session.getAttribute("vp:"+id);
        // For a browser that came here without the page having polled the status.
        if (secret!=null && hash(secret.toString()).equals(tx.get("browser_secret_hash")) && settle(id)) tx=transaction(id);
        require(secret!=null && hash(secret.toString()).equals(tx.get("browser_secret_hash")) && Boolean.TRUE.equals(tx.get("complete")),"Presentation has not completed in this browser");
        session.removeAttribute("vp:"+id);
        if(tx.get("staff_id")!=null) { servletRequest.changeSessionId(); session.setAttribute("staff",tx.get("staff_id").toString()); return "redirect:/staff"; }
        return "redirect:/onboarding";
    }
    @PostMapping("/onboarding/offer") String offer(HttpSession session,Model model) throws Exception {
        requirePortalApplicantPages();
        var h=db.queryForMap("select * from bank_hire where id=?",applicant(session)); require(Set.of("APPROVED","ACTIVE").contains(h.get("status")),"HR approval required");
        String offer=staffOffer(h); model.addAttribute("offer",offer); model.addAttribute("walletUrl",offerUri(offer)); model.addAttribute("qrImage",WalletQr.image((String)model.getAttribute("walletUrl"))); return "offer";
    }
    /**
     * A one-time (10 minute) offer of the staff credential from the shared issuer, as the bank's tenant: bound to the holder key the
     * applicant's passport presentation proved, and the bank's hook checks the hire again at issuing time. bank_id names that issuer,
     * which the credential will.
     */
    String staffOffer(Map<String,Object> h) throws Exception {
        JsonNode holder=JSON.readTree((String)h.get("holder_jwk"));
        Map<String,String> claims=Map.of("staff_id",h.get("id").toString(),"bank_id",shared.issuer(),"given_name",(String)h.get("verified_given"),
                "family_name",(String)h.get("verified_family"),"department",(String)h.get("department"));
        return shared.offer(h.get("id").toString(),claims,holder,ECKey.parse((String)h.get("holder_jwk")).computeThumbprint().toString());
    }
    static String offerUri(String offer) { return "openid-credential-offer://?credential_offer="+java.net.URLEncoder.encode(offer,java.nio.charset.StandardCharsets.UTF_8); }
    /** One status for a presentation, the same for the portal (/vp/status) and the Journey API: expired, complete, refused or pending. */
    static String presentationStatus(Map<String,Object> tx, boolean live) {
        return !live ? "expired" : Boolean.TRUE.equals(tx.get("complete")) ? "complete" : tx.get("refused_reason")!=null ? "refused" : "pending";
    }
    boolean isActive(UUID id) { return db.queryForObject("select count(*) from bank_hire h where h.id=? and h.status='ACTIVE' and not exists (select 1 from bank_hire newer where newer.previous_hire_id=h.id)",Integer.class,id)==1; }
    void active(UUID id) { require(db.queryForObject("select count(*) from bank_hire h where h.id=? and h.status='ACTIVE' and not exists (select 1 from bank_hire newer where newer.previous_hire_id=h.id)",Integer.class,id)==1,"Staff access is inactive"); }
    @GetMapping({"/staff", "/staff/"}) String staff(HttpSession session,Model m) { require(session.getAttribute("staff")!=null,"Sign in with your staff credential"); UUID id=UUID.fromString(session.getAttribute("staff").toString()); active(id); m.addAttribute("hire",db.queryForMap("select * from bank_hire where id=?",id)); return "staff"; }
    void audit(UUID id,String action,String actor) { db.update("insert into bank_audit(hire_id,action,actor) values (?,?,?)",id,action,actor); }
    void audit(UUID id,String action,String actor,String channel) {
        if (channel == null) { audit(id,action,actor); return; }
        db.update("insert into bank_audit(hire_id,action,actor,channel) values (?,?,?,?)",id,action,actor,channel);
    }
}
