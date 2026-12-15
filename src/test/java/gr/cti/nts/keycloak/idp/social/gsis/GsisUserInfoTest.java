package gr.cti.nts.keycloak.idp.social.gsis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.xml.sax.SAXException;
import com.fasterxml.jackson.databind.node.ObjectNode;

class GsisUserInfoTest {

  @Test
  void readsUserinfoAttributes() throws Exception {
    ObjectNode profile = GsisUserInfo.parse("<root><userinfo userid=\"User000000000   \""
        + " taxid=\"000000000   \" lastname=\"ΒΑΒΟΥΛΑ\" firstname=\"ΕΥΤΥΧΙΑ\""
        + " fathername=\"ΕΜΜΑΝΟΥΗΛ\" mothername=\"ΑΝΝΑ\" birthyear=\"1950\"/></root>");

    assertEquals("User000000000   ", profile.get("userid").asText());
    assertEquals("000000000   ", profile.get("taxid").asText());
    assertEquals("ΒΑΒΟΥΛΑ", profile.get("lastname").asText());
    assertEquals("ΕΥΤΥΧΙΑ", profile.get("firstname").asText());
    assertEquals("ΕΜΜΑΝΟΥΗΛ", profile.get("fathername").asText());
    assertEquals("ΑΝΝΑ", profile.get("mothername").asText());
    assertEquals("1950", profile.get("birthyear").asText());
    assertEquals(7, profile.size());
  }

  @Test
  void missingAttributesKeepTheOldPlaceholder() throws Exception {
    ObjectNode profile = GsisUserInfo
        .parse("<root><userinfo userid=\"u1\" taxid=\"000000000\" other=\"x\"/></root>");

    assertEquals("u1", profile.get("userid").asText());
    assertEquals("000000000", profile.get("taxid").asText());
    for (String field : new String[] {"lastname", "firstname", "fathername", "mothername",
        "birthyear"}) {
      assertEquals("null", profile.get(field).asText(), field);
    }
    assertEquals(7, profile.size());
  }

  @Test
  void refusesAnswerWithoutTaxId() {
    assertThrows(IllegalArgumentException.class,
        () -> GsisUserInfo.parse("<root><userinfo userid=\"Usernull\"/></root>"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"null", " null ", "NULL"})
  void refusesNullAsTaxId(String taxId) {
    assertThrows(IllegalArgumentException.class, () -> GsisUserInfo
        .parse("<root><userinfo userid=\"Usernull\" taxid=\"" + taxId + "\"/></root>"));
  }

  @Test
  void emptyTaxIdIsLeftAlone() throws Exception {
    ObjectNode profile = GsisUserInfo.parse("<root><userinfo userid=\"u1\" taxid=\"\"/></root>");

    assertEquals("", profile.get("taxid").asText());
  }

  @Test
  void missingUseridIsLeftOut() throws Exception {
    ObjectNode profile = GsisUserInfo.parse("<root><userinfo taxid=\"000000000\"/></root>");

    assertFalse(profile.has("userid"));
    assertEquals("000000000", profile.get("taxid").asText());
  }

  @Test
  void emptyAttributesStayEmpty() throws Exception {
    ObjectNode profile =
        GsisUserInfo.parse("<root><userinfo userid=\"u1\" taxid=\"000000000\" firstname=\"\""
            + " lastname=\"\"/></root>");

    assertEquals("", profile.get("firstname").asText());
    assertEquals("", profile.get("lastname").asText());
  }

  @Test
  void keepsSpecialCharactersAsData() throws Exception {
    ObjectNode profile = GsisUserInfo.parse("<root><userinfo userid=\"u1\" taxid=\"000000000\""
        + " lastname=\"a&quot;, &quot;userid&quot;:&quot;admin\"/></root>");

    assertEquals("u1", profile.get("userid").asText());
    assertEquals("a\", \"userid\":\"admin", profile.get("lastname").asText());
  }

  @Test
  void refusesAnswerWithoutUserinfoElement() {
    assertThrows(IllegalArgumentException.class,
        () -> GsisUserInfo.parse("<error>invalid_token</error>"));
  }

  @Test
  void failsOnNonXml() {
    assertThrows(SAXException.class, () -> GsisUserInfo.parse("{\"error\":\"invalid_token\"}"));
  }

  @Test
  void doesNotReadExternalEntities(@TempDir Path dir) throws Exception {
    Path secret = dir.resolve("secret.txt");
    Files.write(secret, "s3cret".getBytes(StandardCharsets.UTF_8));
    String xml = "<!DOCTYPE root [<!ENTITY x SYSTEM \"" + secret.toUri() + "\">]>"
        + "<root><userinfo userid=\"u1\" taxid=\"000000000\" lastname=\"&x;\"/><a>&x;</a></root>";

    ObjectNode profile;
    try {
      profile = GsisUserInfo.parse(xml);
    } catch (SAXException e) {
      return;
    }

    assertTrue(profile.has("userid"));
    assertFalse(profile.toString().contains("s3cret"));
  }
}
