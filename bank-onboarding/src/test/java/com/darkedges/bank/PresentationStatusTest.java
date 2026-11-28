package com.darkedges.bank;
import org.junit.jupiter.api.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import java.time.Instant;
import java.util.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
class PresentationStatusTest {
 JdbcTemplate db; BankController bank; MockHttpSession session;
 @BeforeEach void setup() throws Exception {
  db=mock(JdbcTemplate.class);bank=Banks.bank(db,"https://hr.bank.darkedges.com","https://issuer.example");
  session=new MockHttpSession();session.setAttribute("vp:request","secret");
 }
 void outcome(boolean complete,Instant expiry) {
  when(db.queryForList(anyString(),eq("request"))).thenReturn(List.of(Map.of("complete",complete,"expires_at",java.sql.Timestamp.from(expiry),"browser_secret_hash",BankController.hash("secret"))));
 }
 @Test void reportsPendingAndCompleteWithoutConsumingBrowserProofOrSigningIn() {
  for(boolean complete:List.of(false,true)) {
   outcome(complete,Instant.now().plusSeconds(600));
   assertThat(bank.presentationStatus("request",session)).contains(complete?"complete":"pending");
   assertThat(session.getAttribute("vp:request")).isEqualTo("secret");assertThat(session.getAttribute("staff")).isNull();
  }
  verify(db,never()).update(anyString(),any(Object[].class));
 }
 @Test void expiresEvenAfterCompletion() {
  outcome(true,Instant.now().minusSeconds(1));assertThat(bank.presentationStatus("request",session)).contains("expired");
 }
 @Test void rejectsOtherBrowserAndIncorrectSecret() {
  assertThatThrownBy(()->bank.presentationStatus("request",new MockHttpSession())).isInstanceOf(org.springframework.web.server.ResponseStatusException.class);
  outcome(true,Instant.now().plusSeconds(600));session.setAttribute("vp:request","wrong");
  assertThatThrownBy(()->bank.presentationStatus("request",session)).isInstanceOf(org.springframework.web.server.ResponseStatusException.class);
 }
}
