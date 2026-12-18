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


import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import com.kingsrook.qqq.backend.core.model.metadata.authentication.OAuth2AuthenticationMetaData;
import org.json.JSONArray;
import org.json.JSONObject;


/*******************************************************************************
 ** How long a sign-in lasts, declared by the host application in code.
 **
 ** Three numbers, all in seconds:
 ** - accessTokenSeconds: how long one provider access token lasts. An active
 **   session is renewed (QQQ core's server-side refresh token) each time it
 **   runs out, so this is also the precision of the other two.
 ** - idleTimeoutSeconds: a session nobody uses for this long ends. It is the
 **   provider's refresh-token validity, which restarts at every renewal. A
 **   session ends after between (idle - access token) and idle of no requests,
 **   never later.
 ** - absoluteMaximumSeconds: no renewal this long after sign-in, however busy
 **   the session is; it then ends with its current access token, so at most
 **   (maximum + access token) after sign-in.
 **
 ** The policy is not written to Authentik. The provider states the matching
 ** token validities in its own configuration (a blueprint), and the
 ** authentik.session_policy health check compares the two (differencesFrom).
 ** A request counts as use whoever made it: a page that polls or a device that
 ** sends heartbeats is not idle.
 *******************************************************************************/
public class AuthentikSessionPolicy
{
   public static final int DEFAULT_ACCESS_TOKEN_SECONDS = 600;
   public static final int MIN_ACCESS_TOKEN_SECONDS     = 120;
   public static final int MAX_ABSOLUTE_SECONDS         = 90 * 86400;

   private static final String OFFLINE_ACCESS = "offline_access";

   private static final Map<String, BigDecimal> UNIT_SECONDS = Map.of(
      "microseconds", new BigDecimal("0.000001"),
      "milliseconds", new BigDecimal("0.001"),
      "seconds", BigDecimal.ONE,
      "minutes", BigDecimal.valueOf(60),
      "hours", BigDecimal.valueOf(3600),
      "days", BigDecimal.valueOf(86400),
      "weeks", BigDecimal.valueOf(604800));

   private Integer idleTimeoutSeconds;
   private Integer absoluteMaximumSeconds;
   private Integer accessTokenSeconds = DEFAULT_ACCESS_TOKEN_SECONDS;



   /*******************************************************************************
    ** What is wrong with these numbers; empty when the policy can be enforced.
    ** Messages name settings and never repeat a secret (there is none here).
    *******************************************************************************/
   public List<String> problems()
   {
      List<String> problems = new ArrayList<>();
      if(idleTimeoutSeconds == null || absoluteMaximumSeconds == null || accessTokenSeconds == null)
      {
         problems.add("sessionPolicy needs idleTimeoutSeconds, absoluteMaximumSeconds and accessTokenSeconds");
         return (problems);
      }
      if(accessTokenSeconds < MIN_ACCESS_TOKEN_SECONDS)
      {
         problems.add("sessionPolicy.accessTokenSeconds must be at least " + MIN_ACCESS_TOKEN_SECONDS + " (QQQ renews a token in its last 60 seconds)");
      }
      if((long) idleTimeoutSeconds < 2L * accessTokenSeconds)
      {
         problems.add("sessionPolicy.idleTimeoutSeconds must be at least twice accessTokenSeconds (a session can end one access token early)");
      }
      if(absoluteMaximumSeconds <= idleTimeoutSeconds)
      {
         problems.add("sessionPolicy.absoluteMaximumSeconds must be longer than idleTimeoutSeconds");
      }
      if(absoluteMaximumSeconds > MAX_ABSOLUTE_SECONDS)
      {
         problems.add("sessionPolicy.absoluteMaximumSeconds must be at most " + MAX_ABSOLUTE_SECONDS + " (90 days)");
      }
      return (problems);
   }



   /*******************************************************************************
    ** Put the absolute maximum on the host's OAuth2 meta-data. Refuses meta-data
    ** that cannot keep a session alive: refresh tokens off, or no offline_access
    ** scope (Authentik issues a refresh token only for that scope).
    *******************************************************************************/
   public void applyTo(OAuth2AuthenticationMetaData metaData)
   {
      List<String> problems = problems();
      if(metaData == null)
      {
         problems.add("sessionPolicy needs OAuth2 authentication meta-data");
      }
      else
      {
         metaData.setMaxSessionLifetimeSeconds(absoluteMaximumSeconds);
         problems.addAll(differencesFrom(metaData));
      }
      if(!problems.isEmpty())
      {
         throw (new IllegalStateException(String.join("; ", problems)));
      }
   }



   /*******************************************************************************
    ** Where the host's OAuth2 meta-data does not carry this policy.
    *******************************************************************************/
   public List<String> differencesFrom(OAuth2AuthenticationMetaData metaData)
   {
      List<String> differences = new ArrayList<>();
      if(!Boolean.TRUE.equals(metaData.getRefreshTokensEnabled()))
      {
         differences.add("sessionPolicy needs refreshTokensEnabled on the OAuth2 authentication");
      }
      String scopes = metaData.getScopes();
      if(scopes == null || !Arrays.asList(scopes.trim().split("\\s+")).contains(OFFLINE_ACCESS))
      {
         differences.add("sessionPolicy needs the offline_access scope on the OAuth2 authentication");
      }
      if(absoluteMaximumSeconds != null && !absoluteMaximumSeconds.equals(metaData.getMaxSessionLifetimeSeconds()))
      {
         differences.add("sessionPolicy.absoluteMaximumSeconds is not the OAuth2 authentication's maxSessionLifetimeSeconds (call applyTo)");
      }
      return (differences);
   }



   /*******************************************************************************
    ** Where an Authentik OAuth2 provider (its API object) does not match this
    ** policy; empty when it does. Only the validity settings and the grant types
    ** are read; the texts carry durations, never another field of the provider.
    *******************************************************************************/
   public List<String> differencesFrom(JSONObject provider)
   {
      List<String> differences = new ArrayList<>();
      compare(differences, provider, "access_token_validity", accessTokenSeconds, "access token lifetime");
      compare(differences, provider, "refresh_token_validity", idleTimeoutSeconds, "idle timeout");
      compare(differences, provider, "refresh_token_threshold", 0, "renewal of the refresh token at every use");

      JSONArray grantTypes = provider.optJSONArray("grant_types");
      if(grantTypes != null && !grantTypes.toList().contains("refresh_token"))
      {
         differences.add("grant_types lacks refresh_token");
      }
      return (differences);
   }



   /*******************************************************************************
    ** One validity setting against the seconds the policy needs.
    *******************************************************************************/
   private static void compare(List<String> differences, JSONObject provider, String field, Integer wanted, String meaning)
   {
      Long actual = parseValiditySeconds(provider.optString(field, null));
      if(actual == null)
      {
         differences.add(field + " is missing or unreadable (" + meaning + " needs " + wanted + " s)");
      }
      else if(wanted == null || actual != wanted.longValue())
      {
         differences.add(field + " is " + actual + " s; the " + meaning + " needs " + wanted + " s");
      }
   }



   /*******************************************************************************
    ** Whole seconds of an Authentik duration ("hours=1;minutes=2;seconds=3"), read
    ** the way Authentik reads it (unknown units are skipped); null when it has no
    ** usable part, is negative or is not a whole number of seconds.
    *******************************************************************************/
   public static Long parseValiditySeconds(String expression)
   {
      if(expression == null)
      {
         return (null);
      }
      BigDecimal total = BigDecimal.ZERO;
      boolean    any   = false;
      for(String pair : expression.split(";"))
      {
         String[] parts = pair.split("=");
         if(parts.length != 2)
         {
            return (null);
         }
         BigDecimal unit = UNIT_SECONDS.get(parts[0].trim().toLowerCase(Locale.ROOT));
         if(unit == null)
         {
            continue;
         }
         try
         {
            total = total.add(new BigDecimal(parts[1].trim()).multiply(unit));
            any = true;
         }
         catch(NumberFormatException e)
         {
            return (null);
         }
      }
      try
      {
         return (any && total.signum() >= 0 ? (Long) total.longValueExact() : null);
      }
      catch(ArithmeticException e)
      {
         return (null);
      }
   }



   /*******************************************************************************
    ** Getter for idleTimeoutSeconds.
    *******************************************************************************/
   public Integer getIdleTimeoutSeconds()
   {
      return (this.idleTimeoutSeconds);
   }



   /*******************************************************************************
    ** Setter for idleTimeoutSeconds.
    *******************************************************************************/
   public void setIdleTimeoutSeconds(Integer idleTimeoutSeconds)
   {
      this.idleTimeoutSeconds = idleTimeoutSeconds;
   }



   /*******************************************************************************
    ** Fluent setter for idleTimeoutSeconds.
    *******************************************************************************/
   public AuthentikSessionPolicy withIdleTimeoutSeconds(Integer idleTimeoutSeconds)
   {
      this.idleTimeoutSeconds = idleTimeoutSeconds;
      return (this);
   }



   /*******************************************************************************
    ** Getter for absoluteMaximumSeconds.
    *******************************************************************************/
   public Integer getAbsoluteMaximumSeconds()
   {
      return (this.absoluteMaximumSeconds);
   }



   /*******************************************************************************
    ** Setter for absoluteMaximumSeconds.
    *******************************************************************************/
   public void setAbsoluteMaximumSeconds(Integer absoluteMaximumSeconds)
   {
      this.absoluteMaximumSeconds = absoluteMaximumSeconds;
   }



   /*******************************************************************************
    ** Fluent setter for absoluteMaximumSeconds.
    *******************************************************************************/
   public AuthentikSessionPolicy withAbsoluteMaximumSeconds(Integer absoluteMaximumSeconds)
   {
      this.absoluteMaximumSeconds = absoluteMaximumSeconds;
      return (this);
   }



   /*******************************************************************************
    ** Getter for accessTokenSeconds.
    *******************************************************************************/
   public Integer getAccessTokenSeconds()
   {
      return (this.accessTokenSeconds);
   }



   /*******************************************************************************
    ** Setter for accessTokenSeconds.
    *******************************************************************************/
   public void setAccessTokenSeconds(Integer accessTokenSeconds)
   {
      this.accessTokenSeconds = accessTokenSeconds;
   }



   /*******************************************************************************
    ** Fluent setter for accessTokenSeconds.
    *******************************************************************************/
   public AuthentikSessionPolicy withAccessTokenSeconds(Integer accessTokenSeconds)
   {
      this.accessTokenSeconds = accessTokenSeconds;
      return (this);
   }



   /*******************************************************************************
    ** The three numbers, for logs and config dumps (no secret is held here).
    *******************************************************************************/
   @Override
   public String toString()
   {
      return ("AuthentikSessionPolicy{idleTimeoutSeconds=" + idleTimeoutSeconds + ", absoluteMaximumSeconds=" + absoluteMaximumSeconds
         + ", accessTokenSeconds=" + accessTokenSeconds + "}");
   }
}
