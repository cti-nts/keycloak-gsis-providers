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
import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.broker.oidc.mappers.AbstractJsonUserAttributeMapper;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.broker.social.SocialIdentityProvider;
import org.keycloak.common.util.Time;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.representations.AccessTokenResponse;
import org.keycloak.services.ErrorPage;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.messages.Messages;
import org.keycloak.services.resources.IdentityBrokerService;
import org.keycloak.services.resources.RealmsResource;
import org.keycloak.util.JsonSerialization;
import com.fasterxml.jackson.databind.JsonNode;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import jakarta.ws.rs.core.UriInfo;

public abstract class GsisAbstractIdentityProvider extends GsisKeycloakCompat
    implements SocialIdentityProvider<OAuth2IdentityProviderConfig> {

  public static final String FEDERATED_ID_TOKEN = "FEDERATED_ID_TOKEN";

  private final GsisEndpoints endpoints;

  protected GsisAbstractIdentityProvider(KeycloakSession session,
      OAuth2IdentityProviderConfig config, GsisEndpoints endpoints) {
    super(session, config);
    this.endpoints = endpoints;
    config.setAuthorizationUrl(endpoints.getAuthUrl());
    config.setTokenUrl(endpoints.getTokenUrl());
  }

  @Override
  public Object callback(RealmModel realm, AuthenticationCallback callback, EventBuilder event) {
    return new GsisEndpoint(callback, realm, event, this);
  }

  @Override
  protected boolean supportsExternalExchange() {
    return true;
  }

  @Override
  protected BrokeredIdentityContext extractIdentityFromProfile(EventBuilder event,
      JsonNode profile) {
    String username = getJsonProperty(profile, "userid");

    if (username == null || username.trim().isEmpty()) {
      throw new IdentityBrokerException("No userid in the gsis user profile.");
    }

    OAuth2IdentityProviderConfig config = getConfig();
    BrokeredIdentityContext user = newBrokeredIdentityContext(username);

    user.setUsername(username);
    user.setFirstName(getJsonProperty(profile, "firstname"));
    user.setLastName(getJsonProperty(profile, "lastname"));
    user.setEmail("");
    user.setIdp(this);

    AbstractJsonUserAttributeMapper.storeUserProfileForMapper(user, profile, config.getAlias());

    return user;
  }

  @Override
  protected BrokeredIdentityContext doGetFederatedIdentity(String accessToken) {
    JsonNode profile;

    try {
      profile = GsisUserInfo
          .parse(buildUserInfoRequest(accessToken, endpoints.getUserInfoUrl()).asString());
    } catch (Exception e) {
      throw new IdentityBrokerException("Could not obtain user profile from gsis.", e);
    }

    return extractIdentityFromProfile(null, profile);
  }

  // The parent constructor calls this, so it can't depend on our fields.
  @Override
  protected String getDefaultScopes() {
    return "";
  }

  @Override
  public Response keycloakInitiatedBrowserLogout(KeycloakSession session,
      UserSessionModel userSession, UriInfo uriInfo, RealmModel realm) {
    OAuth2IdentityProviderConfig config = getConfig();
    String idToken = getIdTokenForLogout(session, userSession);
    String sessionId = userSession.getId();
    UriBuilder logoutUri =
        UriBuilder.fromUri(endpoints.getLogoutUrl()).queryParam("state", sessionId);

    if (idToken != null) {
      logoutUri.queryParam("id_token_hint", idToken);
    }

    String redirect = RealmsResource.brokerUrl(uriInfo)
        .path(IdentityBrokerService.class, "getEndpoint").path(GsisEndpoint.class, "logoutResponse")
        .queryParam("state", sessionId).build(realm.getName(), config.getAlias()).toString();
    logoutUri.queryParam("url", redirect);

    return Response.status(302).location(logoutUri.build(config.getClientId())).build();
  }

  private String getIdTokenForLogout(KeycloakSession session, UserSessionModel userSession) {
    String tokenExpiration = userSession.getNote(FEDERATED_TOKEN_EXPIRATION);
    long expirationTime = tokenExpiration == null ? 0 : Long.parseLong(tokenExpiration);

    if (expirationTime > 0 && Time.currentTimeMillis() / 1000 > expirationTime) {
      try {
        String response =
            requestTokenRefresh(session, userSession.getNote(FEDERATED_REFRESH_TOKEN));

        return JsonSerialization.readValue(response, AccessTokenResponse.class).getIdToken();
      } catch (IOException e) {
        throw new RuntimeException(e);
      }
    }

    return userSession.getNote(FEDERATED_ID_TOKEN);
  }

  protected static class GsisEndpoint extends CompatEndpoint {
    public GsisEndpoint(AuthenticationCallback callback, RealmModel realm, EventBuilder event,
        GsisAbstractIdentityProvider provider) {
      super(callback, realm, event, provider);
    }

    @GET
    @Path("logout_response")
    public Response logoutResponse(@QueryParam("state") String state) {
      if (state == null) {
        logger.error("no state parameter returned");
        return logoutError(Messages.IDENTITY_PROVIDER_UNEXPECTED_ERROR);
      }

      UserSessionModel userSession = findUserSession(session, realm, state);
      if (userSession == null) {
        logger.error("no valid user session");
        return logoutError(Messages.IDENTITY_PROVIDER_UNEXPECTED_ERROR);
      }

      if (userSession.getState() != UserSessionModel.State.LOGGING_OUT) {
        logger.error("usersession in different state");
        return logoutError(Messages.SESSION_NOT_ACTIVE);
      }

      return AuthenticationManager.finishBrowserLogout(session, realm, userSession,
          session.getContext().getUri(), clientConnection, headers);
    }

    private Response logoutError(String message) {
      EventBuilder event = new EventBuilder(realm, session, clientConnection);
      event.event(EventType.LOGOUT);
      event.error(Errors.USER_SESSION_NOT_FOUND);

      return ErrorPage.error(session, null, Response.Status.BAD_REQUEST, message);
    }
  }
}
