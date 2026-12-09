package gr.cti.nts.keycloak.idp.social.gsis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class GsisEndpointsTest {

  @Test
  void buildsEndpointsFromBaseUrl() {
    GsisEndpoints endpoints = GsisEndpoints.of("https://test.gsis.gr/oauth2serverpilototp");

    assertEquals("https://test.gsis.gr/oauth2serverpilototp/oauth/authorize",
        endpoints.getAuthUrl());
    assertEquals("https://test.gsis.gr/oauth2serverpilototp/oauth/token", endpoints.getTokenUrl());
    assertEquals("https://test.gsis.gr/oauth2serverpilototp/userinfo?format=xml",
        endpoints.getUserInfoUrl());
    assertEquals("https://test.gsis.gr/oauth2serverpilototp/logout/{clientId}/",
        endpoints.getLogoutUrl());
  }

  @Test
  void trimsWhitespaceAndTrailingSlashes() {
    assertEquals("https://oauth2.gsis.gr/oauth2serverotp",
        GsisEndpoints.of(" https://oauth2.gsis.gr/oauth2serverotp// ").getBaseUrl());
  }

  @Test
  void defaultsAreValid() {
    for (String url : new String[] {GsisTaxisIdentityProvider.DEFAULT_BASE_URL,
        GsisTaxisTestIdentityProvider.DEFAULT_BASE_URL,
        GsisTaxisOtpIdentityProvider.DEFAULT_BASE_URL,
        GsisTaxisOtpTestIdentityProvider.DEFAULT_BASE_URL,
        GsisGovuserIdentityProvider.DEFAULT_BASE_URL,
        GsisGovuserTestIdentityProvider.DEFAULT_BASE_URL}) {
      assertEquals(url, GsisEndpoints.of(url).getBaseUrl());
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "oauth2.gsis.gr/oauth2server", "http://oauth2.gsis.gr/oauth2server",
      "https://user:pass@oauth2.gsis.gr/oauth2server", "https://oauth2.gsis.gr/oauth2server?a=b",
      "https://oauth2.gsis.gr/oauth2server#a", "https://oauth2.gsis.gr/{clientId}",
      "https:///oauth2server", "https://oauth2.gsis.gr/oauth2 server"})
  void rejectsAnythingButPlainHttpsUrl(String url) {
    assertThrows(IllegalArgumentException.class, () -> GsisEndpoints.of(url));
  }

  @Test
  void rejectsNull() {
    assertThrows(IllegalArgumentException.class, () -> GsisEndpoints.of(null));
  }
}
