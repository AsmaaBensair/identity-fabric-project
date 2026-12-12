#!/usr/bin/env python3
"""Génère les 4 realms Keycloak importables (keycloak/realms/*.json).

    workforce      IAM employés : LDAP, rôles, claims, brokering vers les tenants (OIDC + SAML)
    customers      CIAM : self-registration, vérification e-mail, reset password, TOTP, MFA
    tenant-acme    IdP amont du tenant ACME  (OIDC)
    tenant-globex  IdP amont du tenant Globex (SAML 2.0)

Les secrets sont des placeholders ${VAR} résolus par Keycloak à l'import (variables d'env du conteneur).
Usage :  python3 keycloak/tools/gen_realms.py
"""
import json
import os
import pathlib
import time

OUT = pathlib.Path(__file__).resolve().parent.parent / "realms"
OUT.mkdir(parents=True, exist_ok=True)

# URL PUBLIQUE de Keycloak, celle que voit le navigateur (= KC_HOSTNAME_URL du docker-compose).
# Elle doit être identique partout : émetteur (iss) des jetons, redirections de fédération, entityID SAML.
# Un seul nom d'hôte évite les erreurs « invalid redirect_uri », « issuer mismatch » et « cookie not found ».
KC = os.environ.get("KC_PUBLIC_URL", "http://localhost:8080").rstrip("/")
NOW = int(time.time() * 1000)
DAY = 86_400_000
LDAP_BASE = "dc=fabric,dc=local"


# ----------------------------------------------------------------------------- helpers
def up_config():
    """User Profile : attributs métier déclarés + attributs non gérés autorisés."""
    def attr(name, **kw):
        a = {"name": name, "permissions": {"view": ["admin", "user"], "edit": ["admin"]}, "multivalued": False}
        a.update(kw)
        return a

    cfg = {
        "attributes": [
            {"name": "username", "validations": {"length": {"min": 3, "max": 255}},
             "permissions": {"view": ["admin", "user"], "edit": ["admin", "user"]}, "multivalued": False},
            {"name": "email", "validations": {"email": {}, "length": {"max": 255}},
             "required": {"roles": ["user"]},
             "permissions": {"view": ["admin", "user"], "edit": ["admin", "user"]}, "multivalued": False},
            {"name": "firstName", "validations": {"length": {"max": 255}},
             "required": {"roles": ["user"]},
             "permissions": {"view": ["admin", "user"], "edit": ["admin", "user"]}, "multivalued": False},
            {"name": "lastName", "validations": {"length": {"max": 255}},
             "required": {"roles": ["user"]},
             "permissions": {"view": ["admin", "user"], "edit": ["admin", "user"]}, "multivalued": False},
            attr("department"), attr("tenant"), attr("employeeType"),
        ],
        "unmanagedAttributePolicy": "ENABLED",
    }
    return {"org.keycloak.userprofile.UserProfileProvider": [
        {"providerId": "declarative-user-profile",
         "subType": "", "subComponents": {},
         "config": {"kc.user.profile.config": [json.dumps(cfg)]}}]}


def service_account():
    client = {
        "clientId": "iam-automation", "name": "IAM Automation (compte de service moindre privilège)",
        "enabled": True, "protocol": "openid-connect", "publicClient": False,
        "secret": "${IAM_AUTOMATION_SECRET}", "clientAuthenticatorType": "client-secret",
        "serviceAccountsEnabled": True, "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False, "fullScopeAllowed": True,
    }
    user = {
        "username": "service-account-iam-automation", "enabled": True,
        "serviceAccountClientId": "iam-automation",
        "clientRoles": {"realm-management": [
            "manage-users", "view-users", "query-users", "query-groups",
            "view-events", "manage-events", "view-realm", "view-clients"]},
    }
    return client, user


def oidc_mappers(extra_claims=True):
    def m(name, mapper, **cfg):
        base = {"id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true"}
        base.update(cfg)
        return {"name": name, "protocol": "openid-connect", "protocolMapper": mapper, "config": base}

    ms = [m("roles", "oidc-usermodel-realm-role-mapper", **{"claim.name": "roles", "multivalued": "true", "jsonType.label": "String"})]
    if extra_claims:
        for attr, claim in (("department", "department"), ("tenant", "tenant"), ("employeeType", "account_status")):
            ms.append(m(claim, "oidc-usermodel-attribute-mapper",
                        **{"user.attribute": attr, "claim.name": claim, "jsonType.label": "String"}))
    return ms


def saml_mappers():
    def m(name, mapper, **cfg):
        return {"name": name, "protocol": "saml", "protocolMapper": mapper, "config": cfg}
    return [
        m("role list", "saml-role-list-mapper", single="true", **{"attribute.nameformat": "Basic", "attribute.name": "Role"}),
        m("email", "saml-user-property-mapper", **{"user.attribute": "email", "attribute.name": "email", "attribute.nameformat": "Basic", "friendly.name": "email"}),
        m("firstName", "saml-user-property-mapper", **{"user.attribute": "firstName", "attribute.name": "firstName", "attribute.nameformat": "Basic"}),
        m("lastName", "saml-user-property-mapper", **{"user.attribute": "lastName", "attribute.name": "lastName", "attribute.nameformat": "Basic"}),
        m("department", "saml-user-attribute-mapper", **{"user.attribute": "department", "attribute.name": "department", "attribute.nameformat": "Basic", "friendly.name": "department"}),
        m("tenant", "saml-user-attribute-mapper", **{"user.attribute": "tenant", "attribute.name": "tenant", "attribute.nameformat": "Basic", "friendly.name": "tenant"}),
    ]


def base_realm(name, display, **kw):
    r = {
        "realm": name, "displayName": display, "enabled": True, "sslRequired": "none",
        "registrationAllowed": False, "loginWithEmailAllowed": True, "duplicateEmailsAllowed": False,
        "resetPasswordAllowed": False, "editUsernameAllowed": False,
        "bruteForceProtected": True, "failureFactor": 5, "maxFailureWaitSeconds": 900,
        "waitIncrementSeconds": 60, "permanentLockout": False,
        "accessTokenLifespan": 300, "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 36000,
        "passwordPolicy": "length(10) and digits(1) and notUsername",
        "eventsEnabled": True, "eventsListeners": ["jboss-logging"], "eventsExpiration": 31536000,
        "adminEventsEnabled": True, "adminEventsDetailsEnabled": True,
        "otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA1", "otpPolicyDigits": 6, "otpPolicyPeriod": 30,
        "components": up_config(),
    }
    r.update(kw)
    return r


def write(name, realm):
    p = OUT / f"{name}.json"
    p.write_text(json.dumps(realm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("écrit", p)


# ----------------------------------------------------------------------------- tenant realms (IdP amont)
def tenant_acme():
    hub_cb = f"{KC}/realms/workforce/broker/acme-oidc/endpoint"
    r = base_realm("tenant-acme", "ACME Corp (tenant OIDC)")
    r["roles"] = {"realm": [{"name": "acme-admin"}, {"name": "acme-user"}]}
    r["clients"] = [{
        "clientId": "fabric-hub", "name": "Identity Fabric Hub (broker)", "enabled": True,
        "protocol": "openid-connect", "publicClient": False, "secret": "${HUB_BROKER_SECRET}",
        "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
        "redirectUris": [hub_cb], "webOrigins": ["+"],
        "protocolMappers": oidc_mappers(extra_claims=False) + [{
            "name": "department", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-attribute-mapper",
            "config": {"user.attribute": "department", "claim.name": "department", "jsonType.label": "String",
                       "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true"}}],
    }]
    r["users"] = [
        {"username": "alice.acme", "enabled": True, "email": "alice@acme.example", "emailVerified": True,
         "firstName": "Alice", "lastName": "Acme", "attributes": {"department": ["Engineering"]},
         "realmRoles": ["acme-admin"], "credentials": [{"type": "password", "value": "${DEMO_PASSWORD}", "temporary": False}]},
        {"username": "bob.acme", "enabled": True, "email": "bob@acme.example", "emailVerified": True,
         "firstName": "Bob", "lastName": "Acme", "attributes": {"department": ["Sales"]},
         "realmRoles": ["acme-user"], "credentials": [{"type": "password", "value": "${DEMO_PASSWORD}", "temporary": False}]},
    ]
    return r


def tenant_globex():
    hub_entity = f"{KC}/realms/workforce"
    acs = f"{KC}/realms/workforce/broker/globex-saml/endpoint"
    r = base_realm("tenant-globex", "Globex Inc (tenant SAML)")
    r["roles"] = {"realm": [{"name": "globex-admin"}, {"name": "globex-user"}]}
    r["clients"] = [{
        "clientId": hub_entity, "name": "Identity Fabric Hub (SAML SP)", "enabled": True,
        "protocol": "saml", "frontchannelLogout": True,
        "redirectUris": [acs], "baseUrl": hub_entity,
        "attributes": {
            "saml_assertion_consumer_url_post": acs,
            "saml_single_logout_service_url_post": acs,
            "saml.authnstatement": "true", "saml.server.signature": "true",
            "saml.signature.algorithm": "RSA_SHA256", "saml.client.signature": "false",
            "saml_name_id_format": "username", "saml.force.post.binding": "true",
            "saml_force_name_id_format": "false",
        },
        "protocolMappers": saml_mappers(),
    }]
    r["users"] = [
        {"username": "alice.globex", "enabled": True, "email": "alice@globex.example", "emailVerified": True,
         "firstName": "Alice", "lastName": "Globex", "attributes": {"department": ["Finance"]},
         "realmRoles": ["globex-admin"], "credentials": [{"type": "password", "value": "${DEMO_PASSWORD}", "temporary": False}]},
        {"username": "bob.globex", "enabled": True, "email": "bob@globex.example", "emailVerified": True,
         "firstName": "Bob", "lastName": "Globex", "attributes": {"department": ["Ops"]},
         "realmRoles": ["globex-user"], "credentials": [{"type": "password", "value": "${DEMO_PASSWORD}", "temporary": False}]},
    ]
    return r


# ----------------------------------------------------------------------------- workforce (hub IAM)
def workforce():
    ldap_cfg = {
        "enabled": ["true"], "priority": ["0"], "editMode": ["UNSYNCED"], "vendor": ["other"],
        "usernameLDAPAttribute": ["uid"], "rdnLDAPAttribute": ["uid"], "uuidLDAPAttribute": ["entryUUID"],
        "userObjectClasses": ["inetOrgPerson, organizationalPerson"],
        "connectionUrl": ["ldap://openldap:389"], "usersDn": [f"ou=people,{LDAP_BASE}"],
        "authType": ["simple"], "bindDn": [f"cn=admin,{LDAP_BASE}"], "bindCredential": ["${LDAP_ADMIN_PASSWORD}"],
        "searchScope": ["1"], "importEnabled": ["true"], "syncRegistrations": ["false"],
        "fullSyncPeriod": ["-1"], "changedSyncPeriod": ["-1"], "pagination": ["true"],
        "batchSizeForSync": ["1000"], "cachePolicy": ["DEFAULT"], "trustEmail": ["true"],
        "validatePasswordPolicy": ["false"], "useTruststoreSpi": ["ldapsOnly"], "connectionPooling": ["true"],
    }

    def attr_mapper(name, ldap_attr, model_attr, mandatory="false", always="true"):
        return {"name": name, "providerId": "user-attribute-ldap-mapper", "subComponents": {}, "config": {
            "ldap.attribute": [ldap_attr], "user.model.attribute": [model_attr], "is.mandatory.in.ldap": [mandatory],
            "read.only": ["true"], "always.read.value.from.ldap": [always], "is.binary.attribute": ["false"]}}

    mappers = [
        attr_mapper("username", "uid", "username", "true"),
        attr_mapper("email", "mail", "email"),
        attr_mapper("first name", "givenName", "firstName"),
        attr_mapper("last name", "sn", "lastName", "true"),
        attr_mapper("department", "departmentNumber", "department"),
        attr_mapper("tenant", "businessCategory", "tenant"),
        attr_mapper("employeeType", "employeeType", "employeeType"),
        {"name": "ldap-groups-to-roles", "providerId": "role-ldap-mapper", "subComponents": {}, "config": {
            "roles.dn": [f"ou=groups,{LDAP_BASE}"], "role.name.ldap.attribute": ["cn"],
            "role.object.classes": ["groupOfNames"], "membership.ldap.attribute": ["member"],
            "membership.attribute.type": ["DN"], "membership.user.ldap.attribute": ["uid"],
            "roles.ldap.filter": [""], "mode": ["READ_ONLY"],
            "user.roles.retrieve.strategy": ["LOAD_ROLES_BY_MEMBER_ATTRIBUTE"],
            "memberof.ldap.attribute": ["memberOf"], "use.realm.roles.mapping": ["true"], "client.id": [""]}},
    ]
    r = base_realm("workforce", "Workforce IAM - Identity Fabric Hub")
    r["components"].update({"org.keycloak.storage.UserStorageProvider": [{
        "name": "openldap-fabric", "providerId": "ldap", "subComponents": {
            "org.keycloak.storage.ldap.mappers.LDAPStorageMapper": mappers},
        "config": ldap_cfg}]})
    r["roles"] = {"realm": [
        {"name": "employees", "description": "Birthright - tous les employés"},
        {"name": "managers"},
        {"name": "finance-user", "description": "Accès applications financières"},
        {"name": "it-ops", "description": "Exploitation IT (non privilégié)"},
        {"name": "it-admin", "description": "PRIVILÉGIÉ - administration IT"},
        {"name": "iam-admin", "description": "PRIVILÉGIÉ - administration IAM"},
        {"name": "tenant-admin", "description": "Administrateur délégué d'un tenant fédéré"},
        {"name": "tenant-user", "description": "Utilisateur d'un tenant fédéré"},
    ]}

    sa_client, sa_user = service_account()
    r["clients"] = [
        sa_client,
        {"clientId": "portal-web", "name": "Fabric Portal (web, OIDC + PKCE)", "enabled": True, "protocol": "openid-connect",
         "description": "Portail employés et partenaires (application réelle : apps/portal-web, port 3000)",
         "rootUrl": "http://localhost:3000", "baseUrl": "/", "adminUrl": "http://localhost:3000",
         "publicClient": True, "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
         "redirectUris": ["http://localhost:3000/*"], "webOrigins": ["http://localhost:3000"],
         "attributes": {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": "http://localhost:3000/*"},
         "protocolMappers": oidc_mappers() + [{
             "name": "audience-portal-api", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
             "config": {"included.client.audience": "portal-api", "id.token.claim": "false", "access.token.claim": "true"}}]},
        {"clientId": "demo-cli", "name": "Client de DÉMO (direct grant) - génération d'échecs de login", "enabled": True,
         "protocol": "openid-connect", "publicClient": True, "standardFlowEnabled": False, "directAccessGrantsEnabled": True},
        {"clientId": "portal-api", "name": "Fabric Portal API (bearer-only)", "enabled": True, "protocol": "openid-connect",
         "description": "API métier réelle (apps/portal-api, port 8100) : valide les jetons, ne gère aucun login",
         "rootUrl": "http://localhost:8100", "baseUrl": "/", "bearerOnly": True},
        {"clientId": "urn:fabric:sp:hr-app", "name": "HR App (SAML 2.0 SP)", "enabled": True, "protocol": "saml",
         "redirectUris": ["http://localhost:9090/*"], "baseUrl": "http://localhost:9090/",
         "attributes": {"saml.authnstatement": "true", "saml.server.signature": "true",
                        "saml.signature.algorithm": "RSA_SHA256", "saml.client.signature": "false",
                        "saml_name_id_format": "username", "saml.force.post.binding": "true",
                        "saml_assertion_consumer_url_post": "http://localhost:9090/saml/acs"},
         "protocolMappers": saml_mappers()},
    ]

    demo = [{"type": "password", "value": "${DEMO_PASSWORD}", "temporary": False}]
    r["users"] = [
        sa_user,
        # Comptes locaux (non LDAP) : break-glass + comptes dormants de démonstration
        {"username": "breakglass", "enabled": True, "email": "breakglass@fabric.local", "emailVerified": True,
         "firstName": "Break", "lastName": "Glass", "createdTimestamp": NOW - 400 * DAY,
         "attributes": {"department": ["Security"], "tenant": ["fabric"], "employeeType": ["break-glass"]},
         "realmRoles": ["iam-admin"], "credentials": demo},
        {"username": "legacy.contractor", "enabled": True, "email": "legacy.contractor@fabric.local", "emailVerified": True,
         "firstName": "Legacy", "lastName": "Contractor", "createdTimestamp": NOW - 220 * DAY,
         "attributes": {"department": ["IT"], "tenant": ["fabric"], "employeeType": ["active"]},
         "realmRoles": ["employees", "it-ops"], "credentials": demo},
        {"username": "old.intern", "enabled": True, "email": "old.intern@fabric.local", "emailVerified": True,
         "firstName": "Old", "lastName": "Intern", "createdTimestamp": NOW - 160 * DAY,
         "attributes": {"department": ["HR"], "tenant": ["fabric"], "employeeType": ["active"]},
         "realmRoles": ["employees"], "credentials": demo},
    ]

    # ---- Brokering multi-tenant
    acme = f"{KC}/realms/tenant-acme/protocol/openid-connect"
    globex = f"{KC}/realms/tenant-globex/protocol/saml"
    r["identityProviders"] = [
        {"alias": "acme-oidc", "displayName": "ACME Corp (OIDC)", "providerId": "oidc", "enabled": True,
         "trustEmail": True, "storeToken": False, "addReadTokenRoleOnCreate": False,
         "firstBrokerLoginFlowAlias": "first broker login", "linkOnly": False,
         "config": {
             "clientId": "fabric-hub", "clientSecret": "${HUB_BROKER_SECRET}", "clientAuthMethod": "client_secret_post",
             "authorizationUrl": f"{acme}/auth", "tokenUrl": f"{acme}/token", "userInfoUrl": f"{acme}/userinfo",
             "jwksUrl": f"{acme}/certs", "issuer": f"{KC}/realms/tenant-acme", "useJwksUrl": "true",
             "validateSignature": "true", "defaultScope": "openid profile email", "syncMode": "FORCE",
             "pkceEnabled": "false", "backchannelSupported": "false"}},
        {"alias": "globex-saml", "displayName": "Globex Inc (SAML 2.0)", "providerId": "saml", "enabled": True,
         "trustEmail": True, "storeToken": False, "firstBrokerLoginFlowAlias": "first broker login", "linkOnly": False,
         "config": {
             "entityId": f"{KC}/realms/workforce", "singleSignOnServiceUrl": globex, "singleLogoutServiceUrl": globex,
             "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
             "principalType": "SUBJECT", "postBindingResponse": "true", "postBindingAuthnRequest": "true",
             "postBindingLogout": "true", "wantAuthnRequestsSigned": "false", "wantAssertionsSigned": "false",
             "validateSignature": "false", "allowCreate": "true", "syncMode": "FORCE"}},
    ]

    def idp_mapper(name, alias, mapper, **cfg):
        c = {"syncMode": "FORCE"}
        c.update(cfg)
        return {"name": name, "identityProviderAlias": alias, "identityProviderMapper": mapper, "config": c}

    r["identityProviderMappers"] = [
        # ACME (OIDC) : claims -> attributs/rôles du hub
        idp_mapper("acme-tenant", "acme-oidc", "hardcoded-attribute-idp-mapper", attribute="tenant", **{"attribute.value": "acme"}),
        idp_mapper("acme-department", "acme-oidc", "oidc-user-attribute-idp-mapper", claim="department", **{"user.attribute": "department"}),
        idp_mapper("acme-admin->tenant-admin", "acme-oidc", "oidc-role-idp-mapper", claim="roles", **{"claim.value": "acme-admin", "role": "tenant-admin"}),
        idp_mapper("acme-user->tenant-user", "acme-oidc", "oidc-role-idp-mapper", claim="roles", **{"claim.value": "acme-user", "role": "tenant-user"}),
        idp_mapper("acme-default-tenant-user", "acme-oidc", "oidc-hardcoded-role-idp-mapper", role="tenant-user"),
        # Globex (SAML) : assertions -> attributs/rôles du hub
        idp_mapper("globex-tenant", "globex-saml", "hardcoded-attribute-idp-mapper", attribute="tenant", **{"attribute.value": "globex"}),
        idp_mapper("globex-department", "globex-saml", "saml-user-attribute-idp-mapper", **{"attribute.name": "department", "user.attribute": "department"}),
        # Profil : sans ces trois mappers, Keycloak demande à l'utilisateur de compléter son profil à la 1re connexion
        idp_mapper("globex-email", "globex-saml", "saml-user-attribute-idp-mapper", **{"attribute.name": "email", "user.attribute": "email"}),
        idp_mapper("globex-first-name", "globex-saml", "saml-user-attribute-idp-mapper", **{"attribute.name": "firstName", "user.attribute": "firstName"}),
        idp_mapper("globex-last-name", "globex-saml", "saml-user-attribute-idp-mapper", **{"attribute.name": "lastName", "user.attribute": "lastName"}),
        idp_mapper("globex-default-tenant-user", "globex-saml", "oidc-hardcoded-role-idp-mapper", role="tenant-user"),
        idp_mapper("globex-admin->tenant-admin", "globex-saml", "saml-role-idp-mapper", **{"attribute.name": "Role", "attribute.value": "globex-admin", "role": "tenant-admin"}),
        idp_mapper("globex-user->tenant-user", "globex-saml", "saml-role-idp-mapper", **{"attribute.name": "Role", "attribute.value": "globex-user", "role": "tenant-user"}),
    ]
    return r


# ----------------------------------------------------------------------------- customers (CIAM)
def customers():
    r = base_realm(
        "customers", "Customer Identity (CIAM)",
        registrationAllowed=True, registrationEmailAsUsername=True, verifyEmail=True,
        resetPasswordAllowed=True, rememberMe=True, editUsernameAllowed=False,
        passwordPolicy="length(12) and digits(1) and specialChars(1) and notUsername and passwordHistory(3)",
        smtpServer={"host": "mailhog", "port": "1025", "from": "no-reply@fabric.local",
                    "fromDisplayName": "Identity Fabric CIAM", "ssl": "false", "starttls": "false", "auth": "false"},
        failureFactor=10,
    )
    r["roles"] = {"realm": [{"name": "customer"}, {"name": "customer-premium"}]}
    r["defaultRole"] = {"name": "default-roles-customers", "composite": True, "clientRole": False,
                        "composites": {"realm": ["customer", "offline_access", "uma_authorization"]}}
    sa_client, sa_user = service_account()
    r["clients"] = [
        sa_client,
        {"clientId": "customer-web", "name": "Portail clients (SPA, PKCE)", "enabled": True,
         "protocol": "openid-connect", "publicClient": True, "standardFlowEnabled": True,
         "redirectUris": ["http://localhost:3001/*"], "webOrigins": ["+"],
         "attributes": {"pkce.code.challenge.method": "S256"},
         "protocolMappers": oidc_mappers(extra_claims=False)},
    ]
    r["users"] = [
        sa_user,
        {"username": "customer1@example.com", "email": "customer1@example.com", "emailVerified": True, "enabled": True,
         "firstName": "Camille", "lastName": "Client", "realmRoles": ["customer"],
         "credentials": [{"type": "password", "value": "${DEMO_PASSWORD}", "temporary": False}]},
    ]
    # Fournisseur social (désactivé - renseigner clientId/secret puis enabled=true)
    r["identityProviders"] = [{
        "alias": "google", "displayName": "Google", "providerId": "google", "enabled": False, "trustEmail": False,
        "storeToken": False, "firstBrokerLoginFlowAlias": "first broker login",
        "config": {"clientId": "CHANGE_ME", "clientSecret": "CHANGE_ME", "syncMode": "IMPORT"}}]
    return r


if __name__ == "__main__":
    write("workforce-realm", workforce())
    write("customers-realm", customers())
    write("tenant-acme-realm", tenant_acme())
    write("tenant-globex-realm", tenant_globex())
