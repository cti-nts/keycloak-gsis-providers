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
import java.io.StringReader;
import javax.xml.XMLConstants;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParserFactory;
import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

/** Reads the XML answer of the Gsis userinfo endpoint. */
public final class GsisUserInfo {

  static final String[] FIELDS =
      {"userid", "taxid", "lastname", "firstname", "fathername", "mothername", "birthyear"};

  /**
   * What this plugin has always sent for an attribute gsis left out. Applications built on it
   * expect every field to be there, so it has to stay until they can cope without it.
   */
  static final String MISSING = "null";

  private GsisUserInfo() {}

  /** An attribute missing from the answer becomes {@link #MISSING}. */
  public static ObjectNode parse(String xml)
      throws IOException, SAXException, ParserConfigurationException {
    SAXParserFactory parserFactory = SAXParserFactory.newInstance();
    parserFactory.setValidating(false);
    parserFactory.setXIncludeAware(false);
    parserFactory.setNamespaceAware(false);
    parserFactory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    parserFactory.setFeature("http://xml.org/sax/features/external-general-entities", false);
    parserFactory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
    parserFactory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd",
        false);

    final ObjectNode profile = JsonNodeFactory.instance.objectNode();

    parserFactory.newSAXParser().parse(new InputSource(new StringReader(xml)),
        new DefaultHandler() {
          @Override
          public void startElement(String uri, String localName, String qName,
              Attributes attributes) {
            if ("userinfo".equals(qName)) {
              for (String field : FIELDS) {
                String value = attributes.getValue(field);
                profile.put(field, value != null ? value : MISSING);
              }
            }
          }
        });

    return profile;
  }
}
