package gr.cti.nts.keycloak.idp.social.gsis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.keycloak.Config;
import org.keycloak.broker.social.SocialIdentityProviderFactory;

class GsisIdentityProviderFactoryTest {

  @Test
  void registersEveryProviderAndTheMapperKnowsThem() throws Exception {
    List<String> ids = new ArrayList<>();
    for (GsisAbstractIdentityProviderFactory<?> factory : registeredFactories()) {
      ids.add(factory.getId());
    }
    Collections.sort(ids);

    assertEquals(Arrays.asList("gsis-govuser", "gsis-govuser-test", "gsis-taxis", "gsis-taxis-otp",
        "gsis-taxis-otp-test", "gsis-taxis-test"), ids);

    List<String> mapped = Arrays.asList(new GsisUserAttributeMapper().getCompatibleProviders());
    Collections.sort(mapped);

    assertEquals(ids, mapped);
  }

  @Test
  void usesDefaultBaseUrlWhenNotConfigured() {
    GsisTaxisOtpIdentityProviderFactory factory = new GsisTaxisOtpIdentityProviderFactory();
    factory.init(scope(null));

    assertEquals("https://oauth2.gsis.gr/oauth2serverotp", factory.getEndpoints().getBaseUrl());

    factory.init(scope("  "));

    assertEquals("https://oauth2.gsis.gr/oauth2serverotp", factory.getEndpoints().getBaseUrl());
  }

  @Test
  void baseUrlCanBeOverridden() {
    GsisTaxisIdentityProviderFactory factory = new GsisTaxisIdentityProviderFactory();
    factory.init(scope("https://mock.example.org/oauth2server/"));

    assertEquals("https://mock.example.org/oauth2server/oauth/token",
        factory.getEndpoints().getTokenUrl());
  }

  @Test
  void overrideOfOneProviderLeavesTheOthersAlone() {
    new GsisTaxisIdentityProviderFactory().init(scope("https://mock.example.org/oauth2server"));

    assertEquals(GsisTaxisIdentityProvider.DEFAULT_BASE_URL,
        new GsisTaxisIdentityProviderFactory().getEndpoints().getBaseUrl());
    assertEquals(GsisTaxisTestIdentityProvider.DEFAULT_BASE_URL,
        new GsisTaxisTestIdentityProviderFactory().getEndpoints().getBaseUrl());
  }

  @Test
  void refusesToStartWithBadBaseUrl() {
    GsisTaxisIdentityProviderFactory factory = new GsisTaxisIdentityProviderFactory();

    assertThrows(IllegalArgumentException.class,
        () -> factory.init(scope("http://mock.example.org/oauth2server")));
  }

  // Config.Scope has different methods in each Keycloak version, so no hand-written fake.
  private static Config.Scope scope(String baseUrl) {
    return (Config.Scope) Proxy.newProxyInstance(Config.Scope.class.getClassLoader(),
        new Class<?>[] {Config.Scope.class}, (proxy, method, args) -> {
          if ("get".equals(method.getName()) && args.length == 1
              && GsisAbstractIdentityProviderFactory.BASE_URL_KEY.equals(args[0])) {
            return baseUrl;
          }
          throw new UnsupportedOperationException(method.toString());
        });
  }

  // What Keycloak will find in the jar, read from the generated META-INF/services file.
  private static List<GsisAbstractIdentityProviderFactory<?>> registeredFactories()
      throws Exception {
    List<GsisAbstractIdentityProviderFactory<?>> factories = new ArrayList<>();
    String prefix = GsisAbstractIdentityProviderFactory.class.getPackage().getName() + ".";
    Enumeration<URL> files = GsisAbstractIdentityProviderFactory.class.getClassLoader()
        .getResources("META-INF/services/" + SocialIdentityProviderFactory.class.getName());

    while (files.hasMoreElements()) {
      try (BufferedReader reader = new BufferedReader(
          new InputStreamReader(files.nextElement().openStream(), StandardCharsets.UTF_8))) {
        String line;
        while ((line = reader.readLine()) != null) {
          if (line.startsWith(prefix)) {
            factories.add((GsisAbstractIdentityProviderFactory<?>) Class.forName(line.trim())
                .getDeclaredConstructor().newInstance());
          }
        }
      }
    }

    return factories;
  }
}
