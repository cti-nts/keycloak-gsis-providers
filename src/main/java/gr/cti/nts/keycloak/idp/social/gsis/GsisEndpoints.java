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

import java.net.URI;
import java.net.URISyntaxException;

/** Endpoints of one Gsis OAuth2 service, all under the same base URL. */
public final class GsisEndpoints {

  private final String baseUrl;

  private GsisEndpoints(String baseUrl) {
    this.baseUrl = baseUrl;
  }

  /**
   * @param baseUrl scheme, host and context root, e.g. https://oauth2.gsis.gr/oauth2server
   * @throws IllegalArgumentException if it is not a plain https URL
   */
  public static GsisEndpoints of(String baseUrl) {
    if (baseUrl == null) {
      throw new IllegalArgumentException("Gsis base URL is missing");
    }

    String url = baseUrl.trim();
    while (url.endsWith("/")) {
      url = url.substring(0, url.length() - 1);
    }

    URI uri;
    try {
      uri = new URI(url);
    } catch (URISyntaxException e) {
      throw new IllegalArgumentException("Invalid Gsis base URL: " + baseUrl, e);
    }

    // The client secret and the access token are sent to this host.
    if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
        || uri.getRawUserInfo() != null || uri.getRawQuery() != null
        || uri.getRawFragment() != null) {
      throw new IllegalArgumentException(
          "Gsis base URL must be an https URL without credentials, query or fragment: " + baseUrl);
    }

    return new GsisEndpoints(url);
  }

  public String getBaseUrl() {
    return baseUrl;
  }

  public String getAuthUrl() {
    return baseUrl + "/oauth/authorize";
  }

  public String getTokenUrl() {
    return baseUrl + "/oauth/token";
  }

  public String getUserInfoUrl() {
    return baseUrl + "/userinfo?format=xml";
  }

  /** URI template, {clientId} has to be filled in. */
  public String getLogoutUrl() {
    return baseUrl + "/logout/{clientId}/";
  }
}
