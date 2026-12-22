/*
 * Copyright (c) 2026 Kingsrook, LLC
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Copyright 2026 Kingsrook, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.kingsrook.qbits.authentik.contract;


import java.util.List;
import java.util.Set;
import com.kingsrook.qbits.authentik.AuthentikQBitConfig;
import com.kingsrook.qbits.authentik.AuthentikSessionPolicy;
import com.kingsrook.qbits.authentik.AuthentikTestSupport;
import com.kingsrook.qbits.authentik.RequiresDockerCondition;
import com.kingsrook.qbits.authentik.client.AuthentikActionUtil;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.exceptions.QPermissionDeniedException;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.module.api.model.metadata.APIBackendMetaData;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;


/*******************************************************************************
 ** The session-policy comparison against a real Authentik: what the provider
 ** API returns for the validity settings, and that the service account reads
 ** exactly its own app's provider with an object permission and is refused
 ** without one (the least-privilege grant the health check documents).
 *******************************************************************************/
@ExtendWith(RequiresDockerCondition.class)
@Order(65)
class SessionPolicyContractIT
{
   private static final String CLIENT_ID  = "kof22-website-prod";
   private static final String PERMISSION = "authentik_providers_oauth2.view_oauth2provider";
   private static final String MODEL      = "authentik_providers_oauth2.oauth2provider";



   /*******************************************************************************
    ** Leave no thread context behind.
    *******************************************************************************/
   @AfterEach
   void afterEach()
   {
      QContext.clear();
   }



   /*******************************************************************************
    ** Without the grant the read is refused; with it, the three validity
    ** settings and the grant types come back and compare in seconds.
    *******************************************************************************/
   @Test
   void providerValidityIsReadWithAnObjectPermissionOnly() throws Exception
   {
      AuthentikTestStack stack = AuthentikTestStack.get();
      TestApi            admin = stack.admin();

      AuthentikQBitConfig config = new AuthentikQBitConfig().withBaseUrl(stack.baseUrl()).withAllowInsecureHttp(true)
         .withApiToken(stack.serviceAccountToken()).withAppKey("kof22-admin").withListCacheTtlSeconds(0);
      QInstance instance = AuthentikTestSupport.produce(config);
      AuthentikTestSupport.loginWithPermissions(instance, Set.of("health.read", "health.write"));
      AuthentikActionUtil client = new AuthentikActionUtil();
      client.setBackendMetaData((APIBackendMetaData) instance.getBackend(config.getApiBackendName()));

      ///////////////////////////////////////////////////////////////////////////////
      // seen on 2026.8.3: an account that may view no provider at all gets a 403, //
      // not an empty list (the health check reports both as "unverified")        //
      ///////////////////////////////////////////////////////////////////////////////
      assertThatThrownBy(() -> client.getOAuth2ProviderValidity(CLIENT_ID)).as("no grant: refused").isInstanceOf(QPermissionDeniedException.class);

      String     role  = admin.first("/rbac/roles/?name=" + AuthentikTestStack.SERVICE_ACCOUNT).getString("pk");
      String     pk    = String.valueOf(admin.first("/providers/oauth2/?client_id=" + CLIENT_ID).get("pk"));
      JSONObject grant = new JSONObject().put("permissions", new JSONArray().put(PERMISSION)).put("model", MODEL).put("object_pk", pk);
      assertThat(admin.post("/rbac/permissions/assigned_by_roles/" + role + "/assign/", grant).status()).isEqualTo(200);
      try
      {
         List<JSONObject> providers = client.getOAuth2ProviderValidity(CLIENT_ID);
         assertThat(providers).as("object permission on one provider: exactly that provider").hasSize(1);
         JSONObject provider = providers.getFirst();
         assertThat(provider.keySet()).containsExactlyInAnyOrder("access_token_validity", "refresh_token_validity", "refresh_token_threshold", "grant_types");

         ///////////////////////////////////////////////////////////////////////////////
         // the fixture provider states no validity, so these are Authentik's defaults //
         ///////////////////////////////////////////////////////////////////////////////
         assertThat(AuthentikSessionPolicy.parseValiditySeconds(provider.getString("access_token_validity"))).isEqualTo(3600L);
         assertThat(AuthentikSessionPolicy.parseValiditySeconds(provider.getString("refresh_token_validity"))).isEqualTo(30L * 86400);
         assertThat(AuthentikSessionPolicy.parseValiditySeconds(provider.getString("refresh_token_threshold"))).isEqualTo(0L);

         AuthentikSessionPolicy matching = new AuthentikSessionPolicy().withAccessTokenSeconds(3600).withIdleTimeoutSeconds(30 * 86400).withAbsoluteMaximumSeconds(60 * 86400);
         assertThat(matching.differencesFrom(provider)).isEmpty();
         assertThat(new AuthentikSessionPolicy().withIdleTimeoutSeconds(3600).withAbsoluteMaximumSeconds(43200).differencesFrom(provider))
            .containsExactly("access_token_validity is 3600 s; the access token lifetime needs 600 s", "refresh_token_validity is 2592000 s; the idle timeout needs 3600 s");

         assertThat(client.getOAuth2ProviderValidity("no-such-client")).isEmpty();
      }
      finally
      {
         assertThat(admin.patch("/rbac/permissions/assigned_by_roles/" + role + "/unassign/", grant).status()).isEqualTo(204);
      }
      assertThatThrownBy(() -> client.getOAuth2ProviderValidity(CLIENT_ID)).as("grant removed: refused again").isInstanceOf(QPermissionDeniedException.class);
   }
}
