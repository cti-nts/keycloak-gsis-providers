# Keycloak Gsis Providers [![CI Status](https://github.com/cti-nts/keycloak-gsis-providers/actions/workflows/ci.yml/badge.svg)](https://github.com/cti-nts/keycloak-gsis-providers/actions/workflows/ci.yml?query=workflow%3ACI+branch%3Amain)

This [Keycloak](https://www.keycloak.org/) plugin adds production and testing identity providers for using [Greek General Secretariat of Information Systems for Public Administration (GSIS)](https://gsis.gr/en) [OAuth 2](https://oauth.net/2/) Services.

[Keycloak](https://www.keycloak.org/) is an open-source Identity and Access Management solution aimed at modern applications and services. It makes it easy to secure applications and services with little to no code.

[OAuth 2](https://oauth.net/2/) is an authorization framework that enables applications to obtain limited access to user accounts on an HTTP service, such as Facebook, GitHub, and Google. It works by delegating user authentication to the service that hosts the user account and authorizing third-party applications to access the user account. OAuth 2 provides authorization flows for web and desktop applications, and mobile devices.

## Implemented identity providers

- [TAXISnet OAuth2.0 authentication service](https://www.gsis.gr/dimosia-dioikisi/ked/webservices/oauth20) testing environment (gsis-taxis-test)
- [TAXISnet OAuth2.0 authentication service](https://www.gsis.gr/dimosia-dioikisi/ked/webservices/oauth20) production environment (gsis-taxis)
- [TAXISnet OAuth2.0 OTP authentication service](https://www.gsis.gr/dimosia-dioikisi/ked/webservices/oauth20) testing environment (gsis-taxis-otp-test)
- [TAXISnet OAuth2.0 OTP authentication service](https://www.gsis.gr/dimosia-dioikisi/ked/webservices/oauth20) production environment (gsis-taxis-otp)
- [Employees OAuth2.0 authentication service](https://www.gsis.gr/dimosia-dioikisi/ked/webservices/oAuth2.0.PA) testing environment (gsis-govuser-test)
- [Employees OAuth2.0 authentication service](https://www.gsis.gr/dimosia-dioikisi/ked/webservices/oAuth2.0.PA) production environment (gsis-govuser)

### Service endpoints

Each provider talks to a fixed base URL. The `/oauth/authorize`, `/oauth/token`, `/userinfo` and `/logout` endpoints hang off it.

| Provider | Default base URL |
| --- | --- |
| gsis-taxis | `https://oauth2.gsis.gr/oauth2server` |
| gsis-taxis-test | `https://test.gsis.gr/oauth2server` |
| gsis-taxis-otp | `https://oauth2.gsis.gr/oauth2serverotp` |
| gsis-taxis-otp-test | `https://test.gsis.gr/oauth2serverpilototp` |
| gsis-govuser | `https://oauth2.gsis.gr/oauth2servergov` |
| gsis-govuser-test | `https://test.gsis.gr/oauth2servergov` |

The OTP services sit on the same hosts as the standard ones, under a different context root.

The base URL of a provider can be changed with the `base-url` option of the `social` SPI, if GSIS moves a service or you want to point a provider at another environment:

```shell
# environment
KC_SPI_SOCIAL_GSIS_TAXIS_OTP_TEST_BASE_URL=https://test.gsis.gr/oauth2serverpilototp

# or command line
bin/kc.sh start --spi-social-gsis-taxis-otp-test-base-url=https://test.gsis.gr/oauth2serverpilototp
```

The value must be an `https` URL without credentials, query or fragment, otherwise Keycloak fails to start. It applies to every realm of the server.

On the WildFly distribution (Keycloak 16 and older, and the legacy distribution of 17 to 19) the same option is the `baseUrl` property of the provider in `standalone.xml`:

```xml
<spi name="social">
    <provider name="gsis-taxis-otp-test" enabled="true">
        <properties>
            <property name="baseUrl" value="https://test.gsis.gr/oauth2serverpilototp"/>
        </properties>
    </provider>
</spi>
```

## How to get permissions for using Gsis OAuth 2.0 authentication services for your application

In order to be able to use Gsis OAuth 2.0 authentication services you need to request permission from GSIS. Instructions can be found at the [Interoperability Center of the Ministry of Digital Governance (KE.D) website](https://www.gsis.gr/en/public-administration/ked).

After your request to KE.D is approved you will be given a `clientId` and a `clientSecret` for connecting your application with Gsis OAuth 2.0 providers.

**IMPORTANT NOTICE:**

You must acquire separate permission (separate `clientId`) for each specific application you want to use GSIS OAuth2 with. Providing GSIS OAuth2 identification and authorization data to applications other than those an acquired permission is for is against the service license provided by GSIS and will result in revoking your access to the service.

## Installation

**Quick**: Download the [latest jar release](https://github.com/cti-nts/keycloak-gsis-providers/releases) from the Releases page. Then copy it into the `$KEYCLOAK_HOME/providers/` directory and restart Keycloak. On the WildFly distribution, deploy it into the `$KEYCLOAK_HOME/standalone/deployments/` directory instead.

There are four jars, pick the one that matches your Keycloak:

| Jar | Keycloak |
| --- | --- |
| `keycloak-gsis-providers-keycloak-18-*.jar` | 12 to 20 |
| `keycloak-gsis-providers-keycloak-22-*.jar` | 22 to 24 |
| `keycloak-gsis-providers-keycloak-25-*.jar` | 25.0 to 26.3 |
| `keycloak-gsis-providers-keycloak-26-*.jar` | 26.5 or later (built against 26.8) |

You will need a functional Keycloak deployment. You can read the [Keycloak getting started guide](https://www.keycloak.org/docs/latest/getting_started/) for instructions on setting up a Keycloak instance. You can also [run Keycloak as a Docker Container](https://www.keycloak.org/getting-started/getting-started-docker), or deploy Keycloak on Kubernetes via [plain manifest](https://www.keycloak.org/getting-started/getting-started-kube) or using the [Keycloak Operator](https://www.keycloak.org/getting-started/getting-started-operator-kubernetes).

After having set up Keycloak, download [the latest Keycloak Gsis Providers release](https://github.com/cti-nts/keycloak-gsis-providers/releases) jar and install it to your instance. See the [Keycloak server installation documentation](https://www.keycloak.org/docs/latest/server_installation/index.html#distribution-directory-structure) for more information. You can also easily [deploy the extension through the Operator Keycloak Manifest](https://www.keycloak.org/docs/latest/server_installation/index.html#_operator-extensions) if you are using the Keycloak Operator on Kubernetes.

After successfully installing the extension the following options will be available through "Identity Providers" → "Add Provider" Keycloak administration console menu:

- GsisTaxisTest (TAXISnet testing)
- GsisTaxis (TAXISnet production)
- GsisTaxisOtpTest (TAXISnet OTP testing)
- GsisTaxisOtp (TAXISnet OTP production)
- GsisGovuserTest (Employees testing)
- GsisGovUser (Employees production)

## Setup

- Add the Gsis Identity Provider you want to use in the realm which you want to configure.
- In the Gsis identity provider page, set "Client Id" and "Client Secret".
- (Optional) Set the alias for the provider and other options if you want.
- (Optional) Set up provider mappers (See [profile fields](#profile-fields))

See the [Identity Brokering section of Keycloak Server Admin](https://www.keycloak.org/docs/latest/server_admin/index.html#_identity_broker) for more info.

### Profile Fields

Gsis OAuth 2.0 service provides the following profile fields for **individuals**:

- `userid`
- `taxid`
- `lastname`
- `firstname`
- `fathername`
- `mothername`
- `birthyear`

In Identity Provider Mapper page Select `Attribute Importer` as `Mapper Type` to import a profile field as a user attribute.

## Build from Source

Clone this repository and run `mvn package` for the latest Keycloak, `mvn package -Pkeycloak-25` for Keycloak 25.0 to 26.3, `mvn package -Pkeycloak-22` for Keycloak 22 to 24, or `mvn package -Pkeycloak-18` for Keycloak 12 to 20. You will find `keycloak-gsis-providers-keycloak-{26,25,22,18}-java-{java}-v{version}.jar` under the target directory.

All the code lives in `src/main/java` and is written for the latest Keycloak. The few Keycloak calls that changed between versions go through `GsisKeycloakCompat`, which has one variant each in `src/keycloak-18/java`, `src/keycloak-22/java`, `src/keycloak-25/java` and `src/keycloak-26/java`. Keycloak 20 and older use `javax.ws.rs`, so the `keycloak-18` profile compiles a copy of `src/main/java` with those imports renamed.

## Licence

Apache License, Version 2.0

## Author

- [Konstantinos Togias](https://github.com/ktogias)

Built for the needs of [Greek School Network and Networking Technologies Directorate](https://www.cti.gr/nts-department/).  
Based on [this sample extension](https://github.com/xgp/keycloak-moneybird-idp) by [xgp](https://github.com/xgp).
