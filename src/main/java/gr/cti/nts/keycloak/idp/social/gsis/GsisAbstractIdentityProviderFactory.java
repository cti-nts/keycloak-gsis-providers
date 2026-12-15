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

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.broker.provider.AbstractIdentityProviderFactory;
import org.keycloak.broker.social.SocialIdentityProviderFactory;

public abstract class GsisAbstractIdentityProviderFactory<T extends GsisAbstractIdentityProvider>
    extends AbstractIdentityProviderFactory<T> implements SocialIdentityProviderFactory<T> {

  // e.g. KC_SPI_SOCIAL_GSIS_TAXIS_BASE_URL
  public static final String BASE_URL_KEY = "baseUrl";

  private static final Logger logger = Logger.getLogger(GsisAbstractIdentityProviderFactory.class);

  private volatile GsisEndpoints endpoints;

  protected GsisAbstractIdentityProviderFactory(String defaultBaseUrl) {
    this.endpoints = GsisEndpoints.of(defaultBaseUrl);
  }

  @Override
  public void init(Config.Scope config) {
    String baseUrl = config.get(BASE_URL_KEY);

    if (baseUrl != null && !baseUrl.trim().isEmpty()) {
      endpoints = GsisEndpoints.of(baseUrl);
      logger.infof("%s uses base URL %s", getId(), endpoints.getBaseUrl());
    }
  }

  @Override
  public OAuth2IdentityProviderConfig createConfig() {
    return new OAuth2IdentityProviderConfig();
  }

  protected GsisEndpoints getEndpoints() {
    return endpoints;
  }
}
