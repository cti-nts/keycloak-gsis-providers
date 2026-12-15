/*
 * Copyright 2021 Greek School Network and Networking Technologies Directorate (https://www.cti.gr/nts-department/),
 * Konstantinos Togias (ktogias@cti.gr) and/or their affiliates and other contributors as indicated
 * by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied. See the License for the specific language governing permissions and limitations under
 * the License.
 */

package gr.cti.nts.keycloak.idp.social.gsis;

import java.io.IOException;
import org.keycloak.broker.oidc.AbstractOAuth2IdentityProvider;
import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.util.SimpleHttp;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import static org.keycloak.utils.LockObjectsForModification.lockUserSessionsForModification;

/**
 * The Keycloak calls that differ between the supported Keycloak versions, this is the Keycloak 20
 * variant. Only code that can't be the same for all of them belongs here.
 */
abstract class GsisKeycloakCompat
    extends AbstractOAuth2IdentityProvider<OAuth2IdentityProviderConfig> {

  GsisKeycloakCompat(KeycloakSession session, OAuth2IdentityProviderConfig config) {
    super(session, config);
  }

  BrokeredIdentityContext newBrokeredIdentityContext(String id) {
    BrokeredIdentityContext context = new BrokeredIdentityContext(id);
    context.setIdpConfig(getConfig());

    return context;
  }

  String requestTokenRefresh(KeycloakSession session, String refreshToken) throws IOException {
    SimpleHttp request = SimpleHttp.doPost(getConfig().getTokenUrl(), session)
        .param(OAUTH2_GRANT_TYPE_REFRESH_TOKEN, refreshToken)
        .param(OAUTH2_PARAMETER_GRANT_TYPE, OAUTH2_GRANT_TYPE_REFRESH_TOKEN);

    return authenticateTokenRequest(request).asString();
  }

  static UserSessionModel findUserSession(KeycloakSession session, RealmModel realm, String id) {
    return lockUserSessionsForModification(session,
        () -> session.sessions().getUserSession(realm, id));
  }

  protected static class CompatEndpoint extends Endpoint {
    protected CompatEndpoint(AuthenticationCallback callback, RealmModel realm, EventBuilder event,
        GsisKeycloakCompat provider) {
      // Endpoint is an inner class here
      provider.super(callback, realm, event);
    }
  }
}
