/*
 * Copyright (c) 2026 Kingsrook, LLC
 * SPDX-License-Identifier: Apache-2.0
 */

package com.kingsrook.qbits.authentik.contract;


import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import com.github.dockerjava.api.model.ExposedPort;
import com.github.dockerjava.api.model.PortBinding;
import com.github.dockerjava.api.model.Ports;
import com.kingsrook.qbits.authentik.AuthentikFeature;
import com.kingsrook.qbits.authentik.AuthentikQBitConfig;
import com.kingsrook.qbits.authentik.AuthentikQBitProducer;
import com.kingsrook.qbits.authentik.RequiresDockerCondition;
import com.kingsrook.qbits.authentik.admin.AdminAction;
import com.kingsrook.qbits.authentik.admin.AdminRequest;
import com.kingsrook.qbits.authentik.admin.AuthentikAdmin;
import com.kingsrook.qbits.authentik.admin.OneTimeKey;
import com.kingsrook.qbits.authentik.client.AuthentikActionUtil;
import com.kingsrook.qbits.authentik.processes.TokenKeyDelivery;
import com.kingsrook.qbits.authentik.security.IdentityPermission;
import com.kingsrook.qqq.backend.core.actions.tables.QueryAction;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.exceptions.QAuthenticationException;
import com.kingsrook.qqq.backend.core.model.actions.processes.RunBackendStepOutput;
import com.kingsrook.qqq.backend.core.model.actions.tables.query.QueryInput;
import com.kingsrook.qqq.backend.core.model.metadata.QAuthenticationType;
import com.kingsrook.qqq.backend.core.model.metadata.QBackendMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.model.metadata.authentication.QAuthenticationMetaData;
import com.kingsrook.qqq.backend.core.model.session.QSession;
import com.kingsrook.qqq.backend.core.model.session.QUser;
import com.kingsrook.qqq.backend.core.modules.backend.implementations.memory.MemoryBackendModule;
import com.kingsrook.qqq.backend.core.modules.backend.implementations.memory.MemoryRecordStore;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.extension.ExtendWith;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.PostgreSQLContainer;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;


/*******************************************************************************
 ** DESIGN 13.11 against the pinned server and production token blueprint.
 ** Each test owns its users, groups and tokens; credentials stay in memory.
 *******************************************************************************/
@ExtendWith(RequiresDockerCondition.class)
@Order(45)
class TokenContractIT
{
   private static final String LIFETIME = "goauthentik.io/user/token-maximum-lifetime";
   private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
      .connectTimeout(Duration.ofSeconds(10)).build();
   private static AuthentikTestStack stack;
   private static TestApi admin;
   private final List<Integer> users = new ArrayList<>();
   private final List<String> groups = new ArrayList<>();
   private final List<String> tokens = new ArrayList<>();
   private final List<OneTimeKey> delivered = new ArrayList<>();
   private final List<String> eventIds = new ArrayList<>();
   private String appGroup;
   private AuthentikQBitConfig config;



   /*******************************************************************************
    ** All three blueprints must be successful before any probe.
    *******************************************************************************/
   @BeforeAll
   static void start()
   {
      stack = AuthentikTestStack.get();
      admin = stack.admin();
      assertThat(stack.blueprint(AuthentikTestStack.TOKEN_BLUEPRINT).getString("status")).isEqualTo("successful");
   }



   /*******************************************************************************
    ** Independent app-access membership for every test.
    *******************************************************************************/
   @BeforeEach
   void setup()
   {
      JSONObject created = expect(admin.post("/core/groups/", new JSONObject().put("name", unique("access")).put("attributes",
         new JSONObject().put("qqq.io/app-access", new JSONArray().put(AuthentikTestStack.APP_SLUG)))), 201);
      appGroup = created.getString("pk");
      groups.add(appGroup);
   }



   /*******************************************************************************
    ** Cascading user deletion also removes managed roles and credentials.
    *******************************************************************************/
   @AfterEach
   void cleanup()
   {
      TokenKeyDelivery.set(null);
      QContext.clear();
      for(String identifier : tokens)
      {
         assertThat(admin.delete(tokenPath(identifier)).status()).isIn(204, 404);
      }
      for(Integer pk : users)
      {
         assertThat(admin.delete("/core/users/" + pk + "/").status()).isIn(204, 404);
      }
      for(String pk : groups)
      {
         assertThat(admin.delete("/core/groups/" + pk + "/").status()).isIn(204, 404);
      }
      delivered.clear();
   }



   /*******************************************************************************
    ** Explicit other-owner input does not override caller-owned creation.
    *******************************************************************************/
   @Test
   void nonSuperuserCreateBelongsToCaller()
   {
      int other = user("other");
      String identifier = unique("caller-owned");
      tokens.add(identifier);
      JSONObject created = expect(stack.serviceAccount().post("/core/tokens/", tokenBody(identifier, other, 1)), 201);
      assertOwner(created, admin.userPk(AuthentikTestStack.SERVICE_ACCOUNT));
   }



   /*******************************************************************************
    ** PATCH defaults move intent and owner; explicit fields retain both.
    *******************************************************************************/
   @Test
   void patchDefaultsAreDangerous()
   {
      int owner = user("patch");
      String unsafe = appPassword(owner, 1);
      JSONObject changed = expect(stack.serviceAccount().patch(tokenPath(unsafe), new JSONObject().put("expires", expires(30))), 200);
      assertThat(changed.getString("intent")).isEqualTo("api");
      assertThat(changed.getInt("user")).isEqualTo(admin.userPk(AuthentikTestStack.SERVICE_ACCOUNT));
      String safe = appPassword(owner, 1);
      assertOwner(expect(stack.serviceAccount().patch(tokenPath(safe), new JSONObject()
         .put("intent", "app_password").put("user", owner).put("expires", expires(30))), 200), owner);
   }



   /*******************************************************************************
    ** Remove the brand cap temporarily, restoring it even on assertion failure.
    *******************************************************************************/
   @Test
   void expiryCapUsesBrandThenGroupsThenUser()
   {
      int owner = user("cap");
      TestApi caller = apiAs(owner);
      JSONObject brand = admin.first("/core/brands/?default=true");
      String path = "/core/brands/" + brand.getString("brand_uuid") + "/";
      JSONObject original = brand.getJSONObject("attributes");
      try
      {
         JSONObject without = new JSONObject(original.toString());
         without.remove(LIFETIME);
         expect(admin.patch(path, new JSONObject().put("attributes", without)), 200);
         refusedLifetime(caller, owner, 30);
         expect(admin.patch(path, new JSONObject().put("attributes", new JSONObject(original.toString()).put(LIFETIME, "days=90"))), 200);
         String identifier = unique("brand-cap");
         tokens.add(identifier);
         assertOwner(expect(caller.post("/core/tokens/", tokenBody(identifier, owner, 30)), 201), owner);
         refusedLifetime(caller, owner, 120);
         expect(admin.patch("/core/groups/" + appGroup + "/", new JSONObject().put("attributes", new JSONObject()
            .put("qqq.io/app-access", new JSONArray().put(AuthentikTestStack.APP_SLUG)).put(LIFETIME, "days=10"))), 200);
         refusedLifetime(caller, owner, 30);
         attributes(owner, new JSONObject().put(LIFETIME, "days=365"));
         String overridden = unique("user-cap");
         tokens.add(overridden);
         assertOwner(expect(caller.post("/core/tokens/", tokenBody(overridden, owner, 200)), 201), owner);
      }
      finally
      {
         expect(admin.patch(path, new JSONObject().put("attributes", original)), 200);
      }
   }



   /*******************************************************************************
    ** Broker bearers create, read keys, extend and delete only their own tokens.
    *******************************************************************************/
   @Test
   void brokerSupportsPersonalLifecycleAndIsolatesOwners() throws Exception
   {
      int owner = user("broker");
      TestApi caller = exchanged(owner);
      TestApi other = exchanged(user("isolated"));
      String identifier = unique("broker-created");
      tokens.add(identifier);
      assertOwner(expect(caller.post("/core/tokens/", tokenBody(identifier, owner, 30)), 201), owner);
      String key = expect(caller.get(tokenPath(identifier) + "view_key/"), 200).getString("key");
      assertThat(key.isBlank()).isFalse();
      assertThat(other.get(tokenPath(identifier)).status()).isIn(403, 404);
      assertThat(other.get(tokenPath(identifier) + "view_key/").status()).isIn(403, 404);
      assertThat(other.delete(tokenPath(identifier)).status()).isIn(403, 404);
      assertOwner(expect(caller.patch(tokenPath(identifier), new JSONObject().put("intent", "app_password")
         .put("user", owner).put("expires", expires(40))), 200), owner);
      expect(caller.delete(tokenPath(identifier)), 204);
   }



   /*******************************************************************************
    ** Each privileged class is independently denied by the broker policy.
    *******************************************************************************/
   @Test
   void brokerDeniesProtectedOwners(TestReporter reporter) throws Exception
   {
      for(String protection : List.of("identity-admins", "authentik Admins", "attribute"))
      {
         int owner = user("denied");
         if("attribute".equals(protection))
         {
            attributes(owner, new JSONObject().put("qqq.io/protected", true));
         }
         else
         {
            expect(admin.post("/core/groups/" + admin.groupPk(protection) + "/add_user/", new JSONObject().put("pk", owner)), 204);
         }
         TestApi.Response response = exchange(subject(owner));
         assertThat(response.status()).as("broker denial for %s: %s", protection, safeError(response)).isNotEqualTo(200);
         assertThat(response.json().optString("error")).isNotBlank();
         reporter.publishEntry(protection, "HTTP " + response.status() + ": " + safeError(response));
      }
   }



   /*******************************************************************************
    ** service_account needs add_user AND add_token (2026.8.3), and set_key needs
    ** add_token (POST object permission) as well as set_token_key: the role
    ** holds all three (DESIGN.md 13.9), and add_token cannot mint for others.
    *******************************************************************************/
   @Test
   void serviceAccountCreateSetKeyAndExtend() throws Exception
   {
      String name = unique("service");
      JSONObject request = new JSONObject().put("name", name).put("create_group", false).put("expiring", true).put("expires", expires(300));
      JSONObject created = expect(stack.serviceAccount().post("/core/users/service_account/", request), 200);
      int owner = created.getInt("user_pk");
      users.add(owner);
      String identifier = "service-account-" + name + "-password";
      tokens.add(identifier);
      assertThat(created.getString("token").isBlank()).isFalse();
      JSONObject before = admin.getOk(tokenPath(identifier));
      assertOwner(before, owner);
      assertThat(Instant.parse(before.getString("expires"))).isAfter(Instant.now().plus(299, ChronoUnit.DAYS));
      attributes(owner, new JSONObject().put(LIFETIME, "days=365"));
      expect(admin.post("/core/groups/" + appGroup + "/add_user/", new JSONObject().put("pk", owner)), 204);
      String key = UUID.randomUUID().toString() + UUID.randomUUID();
      expect(stack.serviceAccount().post(tokenPath(identifier) + "set_key/", new JSONObject().put("key", key)), 204);
      expect(credentials(name, key, "openid profile email"), 200);
      assertThat(admin.getOk(tokenPath(identifier) + "view_key/").getString("key").equals(key)).isTrue();
      assertOwner(expect(stack.serviceAccount().patch(tokenPath(identifier), new JSONObject().put("intent", "app_password")
         .put("user", owner).put("expires", expires(200))), 200), owner);
   }



   /*******************************************************************************
    ** Profile controls the signed token binding and groups on the access JWT.
    *******************************************************************************/
   @Test
   void clientCredentialsClaimsRequireProfile() throws Exception
   {
      int owner = user("claims");
      String identifier = appPassword(owner, 1);
      String key = admin.getOk(tokenPath(identifier) + "view_key/").getString("key");
      String username = admin.getOk("/core/users/" + owner + "/").getString("username");
      JSONObject full = claims(expect(credentials(username, key, "openid profile email"), 200).getString("access_token"));
      assertThat(full.getString("qqq_token")).isEqualTo(identifier);
      assertThat(full.has("groups")).isTrue();
      var identity = com.kingsrook.qbits.authentik.security.AuthentikSessionIdentity.fromVerifiedClaims(full).orElseThrow();
      assertThat(identity.pk()).isEqualTo(owner);
      assertThat(identity.uuid()).isEqualTo(admin.getOk("/core/users/" + owner + "/").getString("uuid"));
      JSONObject limited = claims(expect(credentials(username, key, "openid email"), 200).getString("access_token"));
      assertThat(limited.has("qqq_token")).isFalse();
      assertThat(limited.has("groups")).isFalse();
      assertThat(com.kingsrook.qbits.authentik.security.AuthentikSessionIdentity.fromVerifiedClaims(limited)).isEmpty();
      String renamed = username + "-renamed";
      expect(admin.patch("/core/users/" + owner + "/", new JSONObject().put("username", renamed).put("email", renamed + "@example.test")), 200);
      JSONObject afterRename = claims(expect(credentials(renamed, key, "openid profile email"), 200).getString("access_token"));
      assertThat(afterRename.getString("sub")).isNotEqualTo(full.getString("sub"));
      assertThat(com.kingsrook.qbits.authentik.security.AuthentikSessionIdentity.fromVerifiedClaims(afterRename)).contains(identity);
   }


   /*******************************************************************************
    ** Real OAuth-issued claims feed the production mapper. Role inheritance and
    ** isolated direct grants disappear from a new session after revocation.
    ** This covers credential sign-in; interactive authorization-code acceptance
    ** remains a separate release gate.
    *******************************************************************************/
   @Test
   void freshOAuthCredentialsReflectRoleAndDirectGrantRevocation() throws Exception
   {
      int owner = user("grant-mapper");
      JSONObject role = expect(admin.post("/core/groups/", new JSONObject().put("name", unique("role"))
         .put("attributes", new JSONObject().put("qqq.io/application-role", true)
            .put("qqq.io/permissions", new JSONArray().put("authentik.users.read")))), 201);
      groups.add(role.getString("pk"));
      JSONObject child = expect(admin.post("/core/groups/", new JSONObject().put("name", unique("team"))
         .put("parents", new JSONArray().put(role.getString("pk"))).put("users", new JSONArray().put(owner))), 201);
      groups.add(child.getString("pk"));
      JSONObject direct = expect(admin.post("/core/groups/", new JSONObject().put("name", unique("direct"))
         .put("users", new JSONArray().put(owner)).put("attributes", new JSONObject()
            .put("qqq.io/user-access-owner", "kof22-admin:" + owner)
            .put("qqq.io/permissions", new JSONArray().put("authentik.audit.read")))), 201);
      groups.add(direct.getString("pk"));

      String signed = subject(owner);
      configureQbit(owner, signed);
      config.withMapperEnabled(true);
      var mapper = new com.kingsrook.qbits.authentik.permissions.AuthentikGroupPermissionMapper();
      QSession granted = new QSession();
      mapper.customizeSession(QContext.getQInstance(), granted,
         Map.of(com.kingsrook.qbits.authentik.permissions.AuthentikGroupPermissionMapper.CLAIMS_CONTEXT_KEY, claims(signed)));
      assertThat(granted.getPermissions()).contains("authentik.users.read.hasAccess", "authentik.audit.read.hasAccess")
         .doesNotContain("authentik.users.manage.hasAccess");

      expect(admin.post("/core/groups/" + child.getString("pk") + "/remove_user/", new JSONObject().put("pk", owner)), 204);
      expect(admin.patch("/core/groups/" + direct.getString("pk") + "/", new JSONObject().put("attributes",
         new JSONObject().put("qqq.io/user-access-owner", "kof22-admin:" + owner))), 200);
      QSession revoked = new QSession();
      mapper.customizeSession(QContext.getQInstance(), revoked,
         Map.of(com.kingsrook.qbits.authentik.permissions.AuthentikGroupPermissionMapper.CLAIMS_CONTEXT_KEY, claims(subject(owner))));
      assertThat(revoked.getPermissions()).doesNotContain("authentik.users.read.hasAccess", "authentik.audit.read.hasAccess");
   }

   /*******************************************************************************
    ** Actual Authentik discovery/signatures, production reconciliation and SQL
    ** binding must revoke access without replacing the already-issued token.
    *******************************************************************************/
   @Test
   void existingOAuthTokenReflectsReconciledPermissionRevocation() throws Exception
   {
      int owner = user("session-refresh");
      JSONObject role = expect(admin.post("/core/groups/", new JSONObject().put("name", unique("session-role"))
         .put("users", new JSONArray().put(owner)).put("attributes", new JSONObject()
            .put("qqq.io/permissions", new JSONArray().put("authentik.users.read")))), 201);
      groups.add(role.getString("pk"));
      String token = subject(owner);
      configureQbit(owner, token);
      config.withMapperEnabled(true);
      QInstance instance = QContext.getQInstance();
      try(var host = new SessionSqlHost(instance, config))
      {
         assertThat(host.reconcile()).isTrue();
         configureBearerAuthentication(instance, config, stack.baseUrl());
         var first = new com.kingsrook.qbits.authentik.permissions.AuthentikRefreshingOAuth2Module();
         var second = new com.kingsrook.qbits.authentik.permissions.AuthentikRefreshingOAuth2Module();
         var request = Map.of("accessToken", token);
         QSession original = first.createSession(instance, request);
         assertThat(original.getPermissions()).contains("authentik.users.read.hasAccess");
         expect(admin.patch("/core/groups/" + role.getString("pk") + "/", new JSONObject().put("attributes", new JSONObject())), 200);
         assertThat(host.reconcile()).isTrue();
         QSession refreshed = second.createSession(instance, request);
         assertThat(refreshed.getUuid()).isEqualTo(original.getUuid());
         assertThat(refreshed.getPermissions()).doesNotContain("authentik.users.read.hasAccess");
         assertThat(first.isSessionValid(instance, original)).isTrue();
         assertThat(original.getPermissions()).doesNotContain("authentik.users.read.hasAccess");
         first.logout(instance, original.getUuid());
         assertThatThrownBy(() -> second.createSession(instance, request))
            .isInstanceOf(QAuthenticationException.class);
      }
   }



   /*******************************************************************************
    ** Delete an app password outside the QBit. The signed bearer must lose all
    ** access after the scope cache expires, even with a one-hour response cache.
    *******************************************************************************/
   @Test
   void externallyRevokedAppPasswordDeniesExistingBearer() throws Exception
   {
      int owner = user("external-revoke");
      JSONObject role = expect(admin.post("/core/groups/", new JSONObject().put("name", unique("retained-role"))
         .put("users", new JSONArray().put(owner)).put("attributes", new JSONObject()
            .put("qqq.io/permissions", new JSONArray().put("authentik.users.read")))), 201);
      groups.add(role.getString("pk"));
      String token = subject(owner);
      String identifier = claims(token).getString("qqq_token");
      String control = subject(owner);
      configureQbit(owner, token, 3600);
      config.withMapperEnabled(true);
      QInstance instance = QContext.getQInstance();
      try(var host = new SessionSqlHost(instance, config))
      {
         assertThat(host.reconcile()).isTrue();
         configureBearerAuthentication(instance, config, stack.baseUrl());
         var first = new com.kingsrook.qbits.authentik.permissions.AuthentikRefreshingOAuth2Module();
         var second = new com.kingsrook.qbits.authentik.permissions.AuthentikRefreshingOAuth2Module();
         var request = Map.of("accessToken", token);
         QSession original = first.createSession(instance, request);
         assertThat(original.getPermissions()).contains("authentik.users.read.hasAccess");
         assertThat(original.getCredentialScope().getCredentialId()).isEqualTo(identifier);
         assertThat(original.getCredentialScope().getTables()).isNull();
         expect(admin.delete(tokenPath(identifier)), 204);
         assertThat(admin.get(tokenPath(identifier)).status()).isEqualTo(404);

         // Allow one second beyond the production 60-second cache lifetime.
         Thread.sleep(Duration.ofSeconds(61));
         assertThat(first.isSessionValid(instance, original)).isTrue();
         assertThat(original.getPermissions()).isEmpty();
         assertThat(original.getCredentialScope().getTables()).isEmpty();
         assertThat(original.getCredentialScope().getOperationIds()).isEmpty();
         QSession replay = second.createSession(instance, request);
         assertThat(replay.getPermissions()).isEmpty();
         assertThat(replay.getCredentialScope().getTables()).isEmpty();
         assertThat(second.createSession(instance, Map.of("accessToken", control)).getPermissions())
            .contains("authentik.users.read.hasAccess");
      }
   }



   /*******************************************************************************
    ** Two independent application processes share a PostgreSQL mirror and
    ** durable bindings. Only the parent reconciles provider changes.
    *******************************************************************************/
   @Test
   void independentProcessesHonorGrantsOutagesAndLogout() throws Exception
   {
      int owner = user("replica");
      JSONObject grants = new JSONObject().put("qqq.io/permissions", new JSONArray().put("authentik.users.read"));
      JSONObject role = expect(admin.post("/core/groups/", new JSONObject().put("name", unique("replica-read"))
         .put("users", new JSONArray().put(owner)).put("attributes", grants)), 201);
      groups.add(role.getString("pk"));
      String path = "/core/groups/" + role.getString("pk") + "/";
      try(var database = replicaDatabase())
      {
         database.start();
         var source = new org.postgresql.ds.PGSimpleDataSource();
         source.setURL(database.getJdbcUrl());
         source.setUser(database.getUsername());
         source.setPassword(database.getPassword());
         String token = subject(owner);
         String other = subject(owner);
         configureQbit(owner, token);
         config.withMapperEnabled(true);
         QInstance instance = QContext.getQInstance();
         try(var host = new SessionSqlHost(instance, config, source, true))
         {
            assertThat(host.reconcile()).isTrue();
            configureBearerAuthentication(instance, config, stack.baseUrl());
            var module = new com.kingsrook.qbits.authentik.permissions.AuthentikRefreshingOAuth2Module();
            var request = Map.of("accessToken", token);
            var control = Map.of("accessToken", other);
            QSession original = module.createSession(instance, request);
            QSession survivor = module.createSession(instance, control);
            assertThat(original.getPermissions()).contains(SessionReplica.READ);
            assertThat(survivor.getPermissions()).contains(SessionReplica.READ);
            try(var peer = new SessionReplica())
            {
               peer.connect(stack, database, token, other);
               peer.verify(SessionReplica.Check.GRANTED);
               expect(admin.patch(path, new JSONObject().put("attributes", new JSONObject())), 200);
               assertThat(host.reconcile()).isTrue();
               peer.verify(SessionReplica.Check.REMOVED);
               assertThat(module.isSessionValid(instance, original)).isTrue();
               assertThat(original.getPermissions()).doesNotContain(SessionReplica.READ);
               expect(admin.patch(path, new JSONObject().put("attributes", grants)), 200);
               assertThat(host.reconcile()).isTrue();
               peer.verify(SessionReplica.Check.GRANTED);

               // Make just the binding table unavailable in this test-owned DB.
               try(var connection = source.getConnection(); var statement = connection.createStatement())
               {
                  statement.execute("ALTER TABLE authentik_session_binding RENAME TO unavailable_binding");
                  try
                  {
                     peer.verify(SessionReplica.Check.UNAVAILABLE);
                     assertThat(module.isSessionValid(instance, original)).isFalse();
                     assertThat(original.getPermissions()).isEmpty();
                     assertThatThrownBy(() -> module.logout(instance, original.getUuid())).isInstanceOf(IllegalStateException.class);
                  }
                  finally
                  {
                     statement.execute("ALTER TABLE unavailable_binding RENAME TO authentik_session_binding");
                  }
               }
               // The failed logout was not durable. Recover, retry, then verify.
               peer.verify(SessionReplica.Check.GRANTED);
               assertThat(module.createSession(instance, request).getPermissions()).contains(SessionReplica.READ);
               module.logout(instance, original.getUuid());
               peer.verify(SessionReplica.Check.REVOKED);
               assertThatThrownBy(() -> module.createSession(instance, request)).isInstanceOf(QAuthenticationException.class);
               assertThat(module.isSessionValid(instance, survivor)).isTrue();
               assertThat(survivor.getPermissions()).contains(SessionReplica.READ);
            }
            try(var replacement = new SessionReplica())
            {
               replacement.connect(stack, database, token, other);
               replacement.verify(SessionReplica.Check.REVOKED);
               replacement.verify(SessionReplica.Check.LOGOUT_CONTROL);
               assertThat(module.isSessionValid(instance, survivor)).isFalse();
               assertThat(survivor.getPermissions()).isEmpty();
               assertThatThrownBy(() -> module.createSession(instance, control)).isInstanceOf(QAuthenticationException.class);
            }
         }
      }
   }



   /*******************************************************************************
    ** Own a separate host database. Never change the provider's database.
    *******************************************************************************/
   private PostgreSQLContainer<?> replicaDatabase()
   {
      return (new PostgreSQLContainer<>(System.getProperty("postgres.test.image", "postgres:16-alpine"))
         .withDatabaseName("replica_contract").withPassword(UUID.randomUUID().toString())
         .withCreateContainerCmdModifier(command ->
         {
            if(Set.of("localhost", "127.0.0.1").contains(DockerClientFactory.instance().dockerHostIpAddress()))
            {
               command.getHostConfig().withPortBindings(new PortBinding(Ports.Binding.bindIp("127.0.0.1"), new ExposedPort(5432)));
            }
         }));
   }



   /*******************************************************************************
    ** Use the real discovery endpoint and signature checks for bearer sessions.
    *******************************************************************************/
   static void configureBearerAuthentication(QInstance instance, AuthentikQBitConfig config, String url)
   {
      var metadata = new com.kingsrook.qqq.backend.core.model.metadata.authentication.OAuth2AuthenticationMetaData();
      metadata.setName("authentik-session-contract");
      metadata.setBaseUrl(url + "/application/o/" + AuthentikTestStack.APP_SLUG + "/");
      metadata.setClientId(AuthentikTestStack.APP_SLUG);
      metadata.setClientSecret("unused-for-bearer-contract");
      metadata.setScopes("openid profile email");
      metadata.setUserSessionTableName(config.applyTablePrefix(com.kingsrook.qbits.authentik.sync.AuthentikSyncTables.USER));
      metadata.setRedirectStateTableName(config.applyTablePrefix(com.kingsrook.qbits.authentik.sync.AuthentikSyncTables.USER));
      metadata.setBearerTokensEnabled(true);
      metadata.setSessionStoreEnabled(false);
      metadata.setMaxSessionLifetimeSeconds(600);
      metadata.setCustomizer(new com.kingsrook.qqq.backend.core.model.metadata.code.QCodeReference(
         com.kingsrook.qbits.authentik.permissions.AuthentikRefreshingPermissionMapper.class));
      instance.withInstanceDefaultAuthentication(metadata);
   }



   /*******************************************************************************
    ** Local notifications identify the actual protected-token update event.
    ** Observe the negative case for a full worker-processing interval as well.
    *******************************************************************************/
   @Test
   void detectiveRuleNotifiesOnlyForProtectedOwner() throws Exception
   {
      int protectedOwner = user("alarm");
      expect(admin.post("/core/groups/" + admin.groupPk("identity-admins") + "/add_user/", new JSONObject().put("pk", protectedOwner)), 204);
      String protectedToken = appPassword(protectedOwner, 1);
      JSONObject created = expect(admin.post("/core/users/service_account/", new JSONObject().put("name", unique("ordinary"))
         .put("create_group", false).put("expiring", true).put("expires", expires(30))), 200);
      users.add(created.getInt("user_pk"));
      String ordinaryToken = "service-account-" + created.getString("username") + "-password";
      tokens.add(ordinaryToken);
      String ordinaryEvent = setKeyEvent(ordinaryToken);
      String protectedEvent = setKeyEvent(protectedToken);
      AuthentikTestStack.waitFor(AuthentikTestStack.ASYNC_TIMEOUT, "protected-token local notification", () ->
         notifications(protectedOwner, protectedEvent).length() > 0);
      Instant deadline = Instant.now().plusSeconds(60);
      do
      {
         assertThat(notifications(protectedOwner, ordinaryEvent).length()).isZero();
         Thread.sleep(2_000);
      }
      while(Instant.now().isBefore(deadline));
   }



   /*******************************************************************************
    ** Owner decision A (2026-10-14): the role holds add_token because 2026.8.3
    ** needs it for service_account and for set_key (POST object permission).
    ** Pin both: 403 without add_token, 200/204 with it (restored in finally).
    *******************************************************************************/
   @Test
   void serviceAccountActionsNeedAddToken() throws Exception
   {
      JSONObject seed = expect(admin.post("/core/users/service_account/", new JSONObject().put("name", unique("needs-add"))
         .put("create_group", false).put("expiring", true).put("expires", expires(30))), 200);
      users.add(seed.getInt("user_pk"));
      String seedToken = "service-account-" + seed.getString("username") + "-password";
      tokens.add(seedToken);
      String role = admin.first("/rbac/roles/?name=" + AuthentikTestStack.SERVICE_ACCOUNT).getString("pk");
      JSONObject permissions = new JSONObject().put("permissions", new org.json.JSONArray().put("authentik_core.add_token"));
      String name = unique("no-add-token");
      assertThat(admin.patch("/rbac/permissions/assigned_by_roles/" + role + "/unassign/", permissions).status()).isEqualTo(204);
      try
      {
         expect(stack.serviceAccount().post("/core/users/service_account/", new JSONObject().put("name", name)
            .put("create_group", false).put("expiring", true).put("expires", expires(30))), 403);
         assertThat(admin.first("/core/users/?username=" + name)).isNull();
         expect(stack.serviceAccount().post(tokenPath(seedToken) + "set_key/", new JSONObject().put("key", UUID.randomUUID().toString() + UUID.randomUUID())), 403);
      }
      finally
      {
         assertThat(admin.post("/rbac/permissions/assigned_by_roles/" + role + "/assign/", permissions).status()).isEqualTo(200);
      }
      JSONObject created = expect(stack.serviceAccount().post("/core/users/service_account/", new JSONObject().put("name", name)
         .put("create_group", false).put("expiring", true).put("expires", expires(30))), 200);
      users.add(created.getInt("user_pk"));
      tokens.add("service-account-" + name + "-password");
      expect(stack.serviceAccount().post(tokenPath(seedToken) + "set_key/", new JSONObject().put("key", UUID.randomUUID().toString() + UUID.randomUUID())), 204);
   }



   /*******************************************************************************
    ** The alarm also notifies identity-admins whenever the qbit's account
    ** creates a service account (owner decision 2026-10-14).
    *******************************************************************************/
   @Test
   void detectiveRuleNotifiesOnServiceAccountCreation() throws Exception
   {
      int member = user("alarm-sa");
      expect(admin.post("/core/groups/" + admin.groupPk("identity-admins") + "/add_user/", new JSONObject().put("pk", member)), 204);
      JSONObject created = expect(stack.serviceAccount().post("/core/users/service_account/", new JSONObject().put("name", unique("alarmed"))
         .put("create_group", false).put("expiring", true).put("expires", expires(30))), 200);
      int servicePk = created.getInt("user_pk");
      users.add(servicePk);
      tokens.add("service-account-" + created.getString("username") + "-password");
      String[] eventPk = { null };
      AuthentikTestStack.waitFor(AuthentikTestStack.ASYNC_TIMEOUT, "service-account model_created event", () ->
      {
         JSONArray events = admin.getOk("/events/events/?action=model_created&ordering=-created&page_size=50&username="
            + TestApi.encode(AuthentikTestStack.SERVICE_ACCOUNT)).getJSONArray("results");
         for(int i = 0; i < events.length(); i++)
         {
            JSONObject model = events.getJSONObject(i).getJSONObject("context").optJSONObject("model");
            if(model != null && "user".equals(model.optString("model_name")) && String.valueOf(servicePk).equals(model.optString("pk")))
            {
               eventPk[0] = events.getJSONObject(i).getString("pk");
               return (true);
            }
         }
         return (false);
      });
      AuthentikTestStack.waitFor(AuthentikTestStack.ASYNC_TIMEOUT, "service-account creation notification", () ->
         notifications(member, eventPk[0]).length() > 0);
   }



   /*******************************************************************************
    ** Real qbit calls, local audit/scope persistence and the response-only SPI.
    *******************************************************************************/
   @Test
   void qbitLifecycleNeverPersistsOneTimeKeys() throws Exception
   {
      int owner = user("qbit");
      String username = admin.getOk("/core/users/" + owner + "/").getString("username");
      configureQbit(owner, subject(owner));
      OneTimeKey first = issued(run(AdminRequest.of(AdminAction.CREATE_TOKEN, "", "contract personal create")
         .with("description", "Contract access").with("expiresInDays", 30)));
      expect(credentials(username, first.value(), "openid profile email"), 200);
      run(AdminRequest.of(AdminAction.EXTEND_TOKEN, first.label(), "contract extend").with("expiresInDays", 40));
      assertOwner(admin.getOk(tokenPath(first.label())), owner);
      OneTimeKey rotated = issued(run(AdminRequest.of(AdminAction.ROTATE_TOKEN, first.label(), "contract rotate")));
      expect(credentials(username, rotated.value(), "openid profile email"), 200);
      assertThat(admin.get(tokenPath(first.label())).status()).isEqualTo(404);
      run(AdminRequest.of(AdminAction.REVOKE_TOKEN, rotated.label(), "contract revoke"));
      assertThat(admin.get(tokenPath(rotated.label())).status()).isEqualTo(404);
      String serviceName = unique("qbit-service");
      try
      {
         AdminRequest createService = AdminRequest.of(AdminAction.CREATE_SERVICE_ACCOUNT, "", "contract service create")
            .with("name", serviceName).with("groups", admin.getOk("/core/groups/" + appGroup + "/").getString("name")).with("expiresInDays", 300);
         OneTimeKey service = issued(run(createService));
         int servicePk = admin.userPk(serviceName);
         JSONObject attributes = admin.getOk("/core/users/" + servicePk + "/").getJSONObject("attributes");
         assertThat(attributes.getString(LIFETIME)).isEqualTo("days=365");
         assertThat(attributes.getBoolean("goauthentik.io/user/token-expires")).isTrue();
         expect(credentials(serviceName, service.value(), "openid profile email"), 200);
         OneTimeKey next = issued(run(AdminRequest.of(AdminAction.ROTATE_TOKEN, service.label(), "contract service rotate")));
         expect(credentials(serviceName, next.value(), "openid profile email"), 200);
         assertThat(credentials(serviceName, service.value(), "openid profile email").status()).isNotEqualTo(200);
         assertOwner(admin.getOk(tokenPath(next.label())), servicePk);
         run(AdminRequest.of(AdminAction.EXTEND_TOKEN, next.label(), "contract service extend").with("expiresInDays", 200));
      }
      finally
      {
         JSONObject service = admin.first("/core/users/?username=" + TestApi.encode(serviceName));
         if(service != null)
         {
            users.add(service.getInt("pk"));
         }
      }
      for(OneTimeKey key : delivered)
      {
         for(String table : List.of("authentik_admin_action", "authentik_token_scope", "authentik_approval_request"))
         {
            String rows = com.kingsrook.qqq.backend.core.utils.JsonUtils.toJson(new QueryAction().execute(new QueryInput().withTableName(table)).getRecords());
            assertThat(rows.contains(key.value())).as("No secret in %s", table).isFalse();
         }
         for(String eventId : eventIds)
         {
            assertThat(admin.getOk("/events/events/" + eventId + "/").toString().contains(key.value()))
               .as("No secret in qbit custom event").isFalse();
         }
      }
      assertThat(delivered).hasSize(4);
      assertThat(eventIds).hasSize(7);
   }



   /*******************************************************************************
    ** A real runtime using the qbit bearer and a normal user's signed subject JWT.
    *******************************************************************************/
   private void configureQbit(int owner, String subject) throws Exception
   {
      configureQbit(owner, subject, 0);
   }



   /*******************************************************************************
    ** Set the response lifetime before the runtime creates its independent caches.
    *******************************************************************************/
   private void configureQbit(int owner, String subject, int responseTtlSeconds) throws Exception
   {
      MemoryRecordStore.getInstance().reset();
      config = tokenConfig(stack.baseUrl(), stack.serviceAccountToken(), subject, responseTtlSeconds);
      QInstance instance = tokenInstance(config);
      Set<String> permissions = new HashSet<>();
      for(IdentityPermission permission : IdentityPermission.values())
      {
         permissions.add(permission.getSessionPermission());
      }
      QSession session = new QSession();
      session.setUser(new QUser().withIdReference(admin.getOk("/core/users/" + owner + "/").getString("email")));
      session.setPermissions(permissions);
      QContext.init(instance, session);
      TokenKeyDelivery.set((output, key) -> delivered.add(key));
   }



   /*******************************************************************************
    ** Both processes use the same real Authentik service identity.
    *******************************************************************************/
   static AuthentikQBitConfig tokenConfig(String url, String serviceToken, String subject, int responseTtlSeconds)
   {
      return (new AuthentikQBitConfig().withBaseUrl(url).withAllowInsecureHttp(true).withApiToken(serviceToken).withAppKey("kof22-admin")
         .withListCacheTtlSeconds(responseTtlSeconds).withGroupCacheTtlSeconds(0).withBulkPacingMillis(0).withLocalBackendName("memory")
         .withRecoveryEmailStage("kof22-recovery-email")
         .withFeatures(EnumSet.of(AuthentikFeature.READ, AuthentikFeature.USERS, AuthentikFeature.TOKENS))
         .withTokenBrokerClientId("qqq-kof22-token-broker").withTokenBrokerClientSecret(AuthentikTestStack.TOKEN_BROKER_CLIENT_SECRET)
         .withTokenEndpointUrl(url + "/application/o/token/").withSubjectTokenSource(session -> subject)
         .withAppClientId(AuthentikTestStack.APP_SLUG).withAuthentikPublicUrl(url).withAppPublicUrl("https://app.example.test"));
   }



   /*******************************************************************************
    ** Build metadata in each JVM before attaching the shared SQL backend.
    *******************************************************************************/
   static QInstance tokenInstance(AuthentikQBitConfig config) throws Exception
   {
      QInstance instance = new QInstance();
      instance.withInstanceDefaultAuthentication(new QAuthenticationMetaData().withName("mock").withType(QAuthenticationType.MOCK));
      instance.addBackend(new QBackendMetaData().withName("memory").withBackendType(MemoryBackendModule.class));
      new AuthentikQBitProducer().withQBitConfig(config).produce(instance);
      return (instance);
   }



   /*******************************************************************************
    ** Preserve custom event identifiers without retaining any response secret.
    *******************************************************************************/
   private AuthentikAdmin.AdminResult run(AdminRequest request) throws Exception
   {
      AuthentikAdmin.AdminResult result = new AuthentikAdmin(AuthentikActionUtil.forBackend(config.getApiBackendName())).execute(request);
      assertThat(result.ok()).as(result.message()).isTrue();
      assertThat(result.eventPk()).isNotBlank();
      eventIds.add(result.eventPk());
      return (result);
   }



   /*******************************************************************************
    ** Exercise the one-time adapter and ensure a second take is empty.
    *******************************************************************************/
   private OneTimeKey issued(AuthentikAdmin.AdminResult result)
   {
      OneTimeKey key = result.takeSecret();
      assertThat(key).isNotNull();
      assertThat(result.takeSecret()).isNull();
      assertThat(TokenKeyDelivery.tryDeliver(new RunBackendStepOutput(), key)).isTrue();
      tokens.add(key.label());
      result.delivered();
      return (key);
   }



   /*******************************************************************************
    ** New ordinary user with independently owned membership and cleanup.
    *******************************************************************************/
   private int user(String prefix)
   {
      String name = unique(prefix);
      JSONObject created = expect(admin.post("/core/users/", new JSONObject().put("username", name).put("name", name)
         .put("email", name + "@example.test").put("type", "internal").put("path", "users")), 201);
      int pk = created.getInt("pk");
      users.add(pk);
      expect(admin.post("/core/groups/" + appGroup + "/add_user/", new JSONObject().put("pk", pk)), 204);
      return (pk);
   }



   /*******************************************************************************
    ** Merge test attributes, preserving service-account flags.
    *******************************************************************************/
   private void attributes(int owner, JSONObject extra)
   {
      String path = "/core/users/" + owner + "/";
      JSONObject attributes = admin.getOk(path).getJSONObject("attributes");
      extra.keySet().forEach(key -> attributes.put(key, extra.get(key)));
      expect(admin.patch(path, new JSONObject().put("attributes", attributes)), 200);
   }



   /*******************************************************************************
    ** Bootstrap setup can create a credential for another user.
    *******************************************************************************/
   private String appPassword(int owner, int days)
   {
      String identifier = unique("password");
      tokens.add(identifier);
      assertOwner(expect(admin.post("/core/tokens/", tokenBody(identifier, owner, days)), 201), owner);
      return (identifier);
   }



   /*******************************************************************************
    ** API bearer for cap probes, independent of the broker under test.
    *******************************************************************************/
   private TestApi apiAs(int owner)
   {
      String identifier = unique("api");
      tokens.add(identifier);
      expect(admin.post("/core/tokens/", new JSONObject().put("identifier", identifier).put("user", owner).put("intent", "api")), 201);
      return (new TestApi(stack.apiRoot(), admin.getOk(tokenPath(identifier) + "view_key/").getString("key")));
   }



   /*******************************************************************************
    ** Mint an app JWT using the explicitly enabled client-credentials grant.
    *******************************************************************************/
   private String subject(int owner) throws Exception
   {
      String identifier = appPassword(owner, 1);
      String key = admin.getOk(tokenPath(identifier) + "view_key/").getString("key");
      return (expect(credentials(admin.getOk("/core/users/" + owner + "/").getString("username"), key, "openid profile email"), 200).getString("access_token"));
   }



   /*******************************************************************************
    ** Exchange through the production broker, without substituting admin access.
    *******************************************************************************/
   private TestApi exchanged(int owner) throws Exception
   {
      JSONObject response = expect(exchange(subject(owner)), 200);
      assertThat(response.getInt("expires_in")).isBetween(1, 120);
      return (new TestApi(stack.apiRoot(), response.getString("access_token")));
   }



   /*******************************************************************************
    ** The primary provider consumes an app password to authenticate its owner.
    *******************************************************************************/
   private TestApi.Response credentials(String username, String key, String scope) throws Exception
   {
      //////////////////////////////////////////////////////////////////////
      // no client_secret: exactly what a PAT holder sends (the generated  //
      // usage text). 2026.8.3 authenticates client_credentials by the     //
      // username and app password even for a confidential client         //
      //////////////////////////////////////////////////////////////////////
      return (form(Map.of("grant_type", "client_credentials", "client_id", AuthentikTestStack.APP_SLUG,
         "username", username, "password", key, "scope", scope)));
   }



   /*******************************************************************************
    ** RFC 8693 request used by both allowed and denied subject cases.
    *******************************************************************************/
   private TestApi.Response exchange(String subject) throws Exception
   {
      return (form(Map.of("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange", "client_id", "qqq-kof22-token-broker",
         "client_secret", AuthentikTestStack.TOKEN_BROKER_CLIENT_SECRET, "subject_token", subject,
         "subject_token_type", "urn:ietf:params:oauth:token-type:jwt", "scope", "goauthentik.io/api")));
   }



   /*******************************************************************************
    ** HTTP/1.1 avoids Authentik's h2c POST trap. No form in error messages.
    *******************************************************************************/
   private TestApi.Response form(Map<String, String> fields) throws Exception
   {
      String body = fields.entrySet().stream().map(entry -> TestApi.encode(entry.getKey()) + "=" + TestApi.encode(entry.getValue())).collect(Collectors.joining("&"));
      HttpResponse<String> response = HTTP.send(HttpRequest.newBuilder(URI.create(stack.baseUrl() + "/application/o/token/"))
         .timeout(Duration.ofSeconds(30)).header("Content-Type", "application/x-www-form-urlencoded")
         .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
      return (new TestApi.Response(response.statusCode(), response.body()));
   }



   /*******************************************************************************
    ** Pin refusal instead of accepting a silently shortened lifetime.
    *******************************************************************************/
   private void refusedLifetime(TestApi caller, int owner, int days)
   {
      String identifier = unique("too-long");
      tokens.add(identifier);
      JSONObject response = expect(caller.post("/core/tokens/", tokenBody(identifier, owner, days)), 400);
      assertThat(response.getJSONArray("expires").toString()).contains("exceeds maximum lifetime");
   }



   /*******************************************************************************
    ** Match the update by immutable token PK and the service-account actor.
    *******************************************************************************/
   private String setKeyEvent(String identifier)
   {
      String pk = admin.getOk(tokenPath(identifier)).getString("pk");
      expect(stack.serviceAccount().post(tokenPath(identifier) + "set_key/", new JSONObject().put("key", UUID.randomUUID().toString() + UUID.randomUUID())), 204);
      String[] found = { null };
      try
      {
         AuthentikTestStack.waitFor(AuthentikTestStack.ASYNC_TIMEOUT, "token model_updated event", () ->
         {
            //////////////////////////////////////////////////////////////////////
            // set_key logs model_to_dict(token): identifier, intent, user (key  //
            // masked), not the usual (app, model_name, pk) model reference      //
            //////////////////////////////////////////////////////////////////////
            JSONArray events = admin.getOk("/events/events/?action=model_updated&ordering=-created&page_size=50"
               + "&username=" + TestApi.encode(AuthentikTestStack.SERVICE_ACCOUNT)).getJSONArray("results");
            for(int i = 0; i < events.length(); i++)
            {
               JSONObject event = events.getJSONObject(i);
               JSONObject model = event.getJSONObject("context").optJSONObject("model");
               if(model != null && (pk.replace("-", "").equals(model.optString("pk").replace("-", "")) || identifier.equals(model.optString("identifier")))
                  && AuthentikTestStack.SERVICE_ACCOUNT.equals(event.getJSONObject("user").optString("username")))
               {
                  found[0] = event.getString("pk");
                  return (true);
               }
            }
            return (false);
         });
      }
      catch(IllegalStateException e)
      {
         JSONArray recent = admin.getOk("/events/events/?ordering=-created&page_size=15").getJSONArray("results");
         for(int i = 0; i < recent.length(); i++)
         {
            JSONObject event = recent.getJSONObject(i);
            System.getLogger(TokenContractIT.class.getName()).log(System.Logger.Level.WARNING, "recent event " + event.optString("action"));
         }
         throw (e);
      }
      return (found[0]);
   }



   /*******************************************************************************
    ** Exclude unrelated notifications with destination and exact event filters.
    *******************************************************************************/
   private JSONArray notifications(int user, String event)
   {
      return (admin.getOk("/events/notifications/?user=" + user + "&event=" + event).getJSONArray("results"));
   }



   /*******************************************************************************
    ** Status diagnostics include redacted errors, never success bodies.
    *******************************************************************************/
   private static JSONObject expect(TestApi.Response response, int status)
   {
      assertThat(response.status()).as("Expected HTTP %s; %s", status, safeError(response)).isEqualTo(status);
      return (response.json());
   }



   /*******************************************************************************
    ** An unexpected success must not leak a key through assertion diagnostics.
    *******************************************************************************/
   private static String safeError(TestApi.Response response)
   {
      if(response.status() < 400)
      {
         return ("HTTP " + response.status() + " (body withheld)");
      }
      return (com.kingsrook.qbits.authentik.client.AuthentikRedactor.redactText(response.body(), null));
   }



   /*******************************************************************************
    ** Metadata assertions contain no credentials.
    *******************************************************************************/
   private static void assertOwner(JSONObject token, int owner)
   {
      assertThat(token.getInt("user")).isEqualTo(owner);
      assertThat(token.getString("intent")).isEqualTo("app_password");
   }



   /*******************************************************************************
    ** Supply every field whose omission triggers dangerous defaults.
    *******************************************************************************/
   private static JSONObject tokenBody(String identifier, int owner, int days)
   {
      return (new JSONObject().put("identifier", identifier).put("user", owner).put("intent", "app_password")
         .put("description", "Contract test").put("expiring", true).put("expires", expires(days)));
   }



   /*******************************************************************************
    ** Decode the server-issued payload without printing the JWT.
    *******************************************************************************/
   private static JSONObject claims(String jwt)
   {
      return (new JSONObject(new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8)));
   }



   /*******************************************************************************
    ** Identifiers compatible with token URLs and Django slugify.
    *******************************************************************************/
   private static String unique(String prefix)
   {
      return ("tc-" + prefix + "-" + UUID.randomUUID().toString().substring(0, 8));
   }



   /*******************************************************************************
    ** Relative expiry comfortably away from the cap boundary.
    *******************************************************************************/
   private static String expires(int days)
   {
      return (Instant.now().plus(days, ChronoUnit.DAYS).toString());
   }



   /*******************************************************************************
    ** All identifiers here are internally generated safe URL components.
    *******************************************************************************/
   private static String tokenPath(String identifier)
   {
      return ("/core/tokens/" + identifier + "/");
   }
}
