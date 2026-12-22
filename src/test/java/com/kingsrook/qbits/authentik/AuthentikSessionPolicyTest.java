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

package com.kingsrook.qbits.authentik;


import java.util.ArrayList;
import java.util.List;
import com.kingsrook.qqq.backend.core.model.metadata.QAuthenticationType;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.model.metadata.authentication.OAuth2AuthenticationMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.authentication.QAuthenticationMetaData;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;


/*******************************************************************************
 ** The session policy fails closed on numbers it cannot enforce, and reports
 ** every way a provider or the host's OAuth2 meta-data disagrees with it.
 *******************************************************************************/
class AuthentikSessionPolicyTest
{

   /*******************************************************************************
    ** One hour idle, twelve hours at most, ten-minute access tokens.
    *******************************************************************************/
   private static AuthentikSessionPolicy policy()
   {
      return (new AuthentikSessionPolicy().withIdleTimeoutSeconds(3600).withAbsoluteMaximumSeconds(43200));
   }



   /*******************************************************************************
    ** OAuth2 meta-data that can renew a session.
    *******************************************************************************/
   private static OAuth2AuthenticationMetaData oauth2()
   {
      return (new OAuth2AuthenticationMetaData().withScopes("openid profile email offline_access").withRefreshTokensEnabled(true));
   }



   /*******************************************************************************
    ** A provider that matches policy().
    *******************************************************************************/
   private static JSONObject provider()
   {
      return (new JSONObject().put("access_token_validity", "minutes=10").put("refresh_token_validity", "hours=1")
         .put("refresh_token_threshold", "seconds=0").put("grant_types", new JSONArray(List.of("authorization_code", "refresh_token"))));
   }



   /*******************************************************************************
    ** The access token lifetime has a default; the two limits must be stated.
    *******************************************************************************/
   @Test
   void defaultsAndRequiredNumbers()
   {
      assertThat(policy().getAccessTokenSeconds()).isEqualTo(600);
      assertThat(policy().problems()).isEmpty();
      assertThat(new AuthentikSessionPolicy().problems()).singleElement().asString().contains("idleTimeoutSeconds", "absoluteMaximumSeconds");
      assertThat(policy().withAccessTokenSeconds(null).problems()).hasSize(1);
      assertThat(policy().toString()).contains("idleTimeoutSeconds=3600", "absoluteMaximumSeconds=43200", "accessTokenSeconds=600");
   }



   /*******************************************************************************
    ** Zero, negative, inverted and absurd numbers are all refused.
    *******************************************************************************/
   @Test
   void nonsenseNumbersAreRefused()
   {
      assertThat(policy().withAccessTokenSeconds(119).problems()).anyMatch(p -> p.contains("accessTokenSeconds must be at least 120"));
      assertThat(policy().withAccessTokenSeconds(0).problems()).isNotEmpty();
      assertThat(policy().withIdleTimeoutSeconds(-1).problems()).isNotEmpty();
      assertThat(policy().withIdleTimeoutSeconds(1199).problems()).anyMatch(p -> p.contains("at least twice accessTokenSeconds"));
      assertThat(policy().withIdleTimeoutSeconds(1200).problems()).isEmpty();
      assertThat(policy().withAbsoluteMaximumSeconds(3600).problems()).anyMatch(p -> p.contains("longer than idleTimeoutSeconds"));
      assertThat(policy().withAbsoluteMaximumSeconds(0).problems()).isNotEmpty();
      assertThat(policy().withAbsoluteMaximumSeconds(90 * 86400).problems()).isEmpty();
      assertThat(policy().withAbsoluteMaximumSeconds(90 * 86400 + 1).problems()).anyMatch(p -> p.contains("90 days"));
      ////////////////////////////////////////////////////////////////////////
      // milliseconds given where seconds are meant: twelve hours as 43.2M //
      ////////////////////////////////////////////////////////////////////////
      assertThat(policy().withAbsoluteMaximumSeconds(43_200_000).problems()).isNotEmpty();
      assertThat(policy().withIdleTimeoutSeconds(Integer.MAX_VALUE).withAccessTokenSeconds(Integer.MAX_VALUE).problems()).isNotEmpty();
   }



   /*******************************************************************************
    ** applyTo sets the absolute maximum and refuses meta-data that cannot renew.
    *******************************************************************************/
   @Test
   void applyToOAuth2MetaData()
   {
      OAuth2AuthenticationMetaData metaData = oauth2();
      policy().applyTo(metaData);
      assertThat(metaData.getMaxSessionLifetimeSeconds()).isEqualTo(43200);
      assertThat(policy().differencesFrom(metaData)).isEmpty();

      assertThatThrownBy(() -> policy().applyTo(oauth2().withScopes("openid profile email"))).isInstanceOf(IllegalStateException.class).hasMessageContaining("offline_access");
      assertThatThrownBy(() -> policy().applyTo(oauth2().withScopes(null))).hasMessageContaining("offline_access");
      assertThatThrownBy(() -> policy().applyTo(oauth2().withScopes("openid not_offline_access"))).hasMessageContaining("offline_access");
      assertThatThrownBy(() -> policy().applyTo(oauth2().withRefreshTokensEnabled(false))).hasMessageContaining("refreshTokensEnabled");
      assertThatThrownBy(() -> policy().applyTo(null)).hasMessageContaining("OAuth2 authentication meta-data");
      assertThatThrownBy(() -> policy().withAbsoluteMaximumSeconds(60).applyTo(oauth2())).hasMessageContaining("absoluteMaximumSeconds");
      assertThat(policy().differencesFrom(oauth2().withMaxSessionLifetimeSeconds(1))).singleElement().asString().contains("maxSessionLifetimeSeconds");
   }



   /*******************************************************************************
    ** A stated policy the instance does not carry is a configuration error.
    *******************************************************************************/
   @Test
   void configValidationFailsClosed()
   {
      QInstance oauth = new QInstance();
      OAuth2AuthenticationMetaData metaData = oauth2();
      oauth.withInstanceDefaultAuthentication(metaData);
      policy().applyTo(metaData);
      assertThat(errors(AuthentikTestSupport.unitConfig().withAppClientId("my-app").withSessionPolicy(policy()), oauth)).isEmpty();
      assertThat(errors(AuthentikTestSupport.unitConfig().withSessionPolicy(policy()), oauth)).anyMatch(e -> e.contains("appClientId"));
      assertThat(errors(AuthentikTestSupport.unitConfig().withAppClientId("my-app").withSessionPolicy(policy().withIdleTimeoutSeconds(1)), oauth))
         .anyMatch(e -> e.contains("idleTimeoutSeconds"));

      metaData.setMaxSessionLifetimeSeconds(null);
      assertThat(errors(AuthentikTestSupport.unitConfig().withAppClientId("my-app").withSessionPolicy(policy()), oauth)).anyMatch(e -> e.contains("maxSessionLifetimeSeconds"));

      QInstance mock = new QInstance();
      mock.withInstanceDefaultAuthentication(new QAuthenticationMetaData().withName("mock").withType(QAuthenticationType.MOCK));
      assertThat(errors(AuthentikTestSupport.unitConfig().withAppClientId("my-app").withSessionPolicy(policy()), mock)).anyMatch(e -> e.contains("OAuth2 authentication"));
      assertThat(errors(AuthentikTestSupport.unitConfig().withAppClientId("my-app").withSessionPolicy(policy()), null)).anyMatch(e -> e.contains("OAuth2 authentication"));
      assertThat(errors(AuthentikTestSupport.unitConfig(), mock)).isEmpty();
      assertThat(AuthentikTestSupport.unitConfig().withAppClientId("my-app").withSessionPolicy(policy()).toString()).contains("sessionPolicy=AuthentikSessionPolicy{");
   }



   /*******************************************************************************
    ** Every provider setting the policy depends on is compared, in seconds.
    *******************************************************************************/
   @Test
   void providerDifferences()
   {
      assertThat(policy().differencesFrom(provider())).isEmpty();
      assertThat(policy().differencesFrom(provider().put("access_token_validity", "seconds=600").put("refresh_token_validity", "minutes=60"))).isEmpty();

      assertThat(policy().differencesFrom(provider().put("access_token_validity", "hours=8")))
         .containsExactly("access_token_validity is 28800 s; the access token lifetime needs 600 s");
      assertThat(policy().differencesFrom(provider().put("refresh_token_validity", "days=30")))
         .containsExactly("refresh_token_validity is 2592000 s; the idle timeout needs 3600 s");
      assertThat(policy().differencesFrom(provider().put("refresh_token_threshold", "hours=1")))
         .containsExactly("refresh_token_threshold is 3600 s; the renewal of the refresh token at every use needs 0 s");
      assertThat(policy().differencesFrom(provider().put("grant_types", new JSONArray(List.of("authorization_code"))))).containsExactly("grant_types lacks refresh_token");

      JSONObject bare = provider();
      bare.remove("refresh_token_threshold");
      bare.remove("grant_types");
      assertThat(policy().differencesFrom(bare)).singleElement().asString().startsWith("refresh_token_threshold is missing or unreadable");
      assertThat(policy().differencesFrom(new JSONObject())).hasSize(3);
      assertThat(policy().differencesFrom(provider().put("access_token_validity", "S3NT1NEL"))).singleElement().asString().doesNotContain("S3NT1NEL");
   }



   /*******************************************************************************
    ** Durations are read the way Authentik reads them.
    *******************************************************************************/
   @Test
   void parseValiditySeconds()
   {
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("hours=1;minutes=2;seconds=3")).isEqualTo(3723L);
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("days=30")).isEqualTo(2592000L);
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("weeks=1")).isEqualTo(604800L);
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("seconds=0")).isEqualTo(0L);
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("seconds=600.0")).isEqualTo(600L);
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("Minutes= 10 ")).isEqualTo(600L);
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("milliseconds=1000")).isEqualTo(1L);
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("fortnights=1;minutes=5")).isEqualTo(300L);
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("fortnights=1")).isNull();
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("seconds=0.5")).isNull();
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("minutes=-5")).isNull();
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("minutes=ten")).isNull();
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("minutes")).isNull();
      assertThat(AuthentikSessionPolicy.parseValiditySeconds("")).isNull();
      assertThat(AuthentikSessionPolicy.parseValiditySeconds(null)).isNull();
   }



   /*******************************************************************************
    ** Config errors against a given instance.
    *******************************************************************************/
   private static List<String> errors(AuthentikQBitConfig config, QInstance instance)
   {
      List<String> errors = new ArrayList<>();
      config.validate(instance, errors);
      return (errors);
   }
}
