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

package com.kingsrook.qbits.authentik.health;


import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.TreeMap;
import java.util.TreeSet;
import com.kingsrook.qbits.authentik.AuthentikQBitConfig;
import com.kingsrook.qbits.authentik.AuthentikSessionPolicy;
import com.kingsrook.qbits.authentik.client.AuthentikActionUtil;
import com.kingsrook.qbits.authentik.client.AuthentikJson;
import com.kingsrook.qbits.authentik.client.AuthentikTokenBroker;
import com.kingsrook.qbits.authentik.drift.AuthentikDriftReport;
import com.kingsrook.qbits.authentik.drift.DriftFinding;
import com.kingsrook.qqq.backend.core.exceptions.QException;
import com.kingsrook.qqq.backend.core.exceptions.QPermissionDeniedException;
import com.kingsrook.qqq.backend.core.health.HealthCategory;
import com.kingsrook.qqq.backend.core.health.HealthCheckKind;
import com.kingsrook.qqq.backend.core.health.HealthCheckMetaData;
import com.kingsrook.qqq.backend.core.health.HealthCheckOutcome;
import com.kingsrook.qqq.backend.core.health.HealthChecksMetaData;
import com.kingsrook.qqq.backend.core.health.HealthDetails;
import com.kingsrook.qqq.backend.core.health.HealthStatus;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.utils.StringUtils;
import org.json.JSONObject;


/*******************************************************************************
 ** Central identity checks reuse the qbit client and configuration diagnostics.
 *******************************************************************************/
public final class AuthentikHealthChecks
{
   private static final String GROUP_ATTRIBUTES = "group attributes";

   /*******************************************************************************
    ** Utility class.
    *******************************************************************************/
   private AuthentikHealthChecks()
   {
   }



   /*******************************************************************************
    ** Called only after the producer has validated and registered the runtime.
    *******************************************************************************/
   public static void register(QInstance instance, AuthentikQBitConfig config)
   {
      HealthChecksMetaData registry = HealthChecksMetaData.ofOrWithNew(instance);
      /////////////////////////////////////////////////////////////////////////////////////////////////
      // the token broker is only used when tokens are on; with tokens off a registered check        //
      // could only ever report UNKNOWN "not configured", and core cannot remove a registered check. //
      /////////////////////////////////////////////////////////////////////////////////////////////////
      List<String> names = new ArrayList<>(List.of("api", "api_token", "mapper"));
      if(Boolean.TRUE.equals(config.getTokensEnabled()))
      {
         names.add("token_broker");
      }
      ///////////////////////////////////////////////////////////////////////////////////
      // only a host that states a session policy has something to compare the        //
      // provider with; hourly, because a blueprint apply can change the provider.    //
      ///////////////////////////////////////////////////////////////////////////////////
      if(config.getSessionPolicy() != null)
      {
         names.add("session_policy");
      }
      for(String name : names)
      {
         registry.withCheck(new HealthCheckMetaData().withName("authentik." + name).withLabel("Authentik " + name)
            .withComponent("authentik").withCategory(HealthCategory.IDENTITY).withKind(HealthCheckKind.DEPENDENCY)
            .withIntervalSeconds(name.equals("api") || name.equals("token_broker") ? 300 : name.equals("session_policy") ? 3600 : 21600)
            .withTimeoutMs(10000).withCheckInstance(input ->
            {
               try
               {
                  AuthentikActionUtil util = AuthentikActionUtil.forBackend(config.getApiBackendName()).withHealthDeadline(input.getDeadline());
                  HealthCheckOutcome outcome;
                  switch(name)
                  {
                     case "api" -> outcome = api(util, config);
                     case "api_token" -> outcome = apiToken(util, Instant.now());
                     case "mapper" -> outcome = mapper(util, config);
                     case "session_policy" -> outcome = sessionPolicy(util, config);
                     default -> outcome = tokenBroker(util, config);
                  }
                  return (Instant.now().isBefore(input.getDeadline()) && !Thread.currentThread().isInterrupted()
                     ? outcome : HealthCheckOutcome.down("Authentik health deadline exceeded"));
               }
               catch(Exception e)
               {
                  // Never copy exception messages, URLs or credential values into outcomes.
                  return (HealthCheckOutcome.down("Authentik health check failed"));
               }
            }));
      }
   }



   /*******************************************************************************
    ** Version compatibility follows the existing drift report's prefix rule.
    *******************************************************************************/
   private static HealthCheckOutcome api(AuthentikActionUtil util, AuthentikQBitConfig config)
   {
      String version = util.fetchServerVersion().orElse("");
      if(!version.matches("[0-9]{1,4}(\\.[0-9]{1,4}){1,3}"))
      {
         return (HealthCheckOutcome.down("Authentik server version unavailable"));
      }
      String expected = config.getExpectedServerVersion();
      boolean matches = !StringUtils.hasContent(expected) || version.equals(expected) || version.startsWith(expected + ".");
      return ((matches ? HealthCheckOutcome.up("Authentik API reachable") : HealthCheckOutcome.degraded("Authentik server version differs"))
         .withDetails(new HealthDetails().withValue("serverVersion", version)));
   }



   /*******************************************************************************
    ** The service account should have one API token; never read its key.
    *******************************************************************************/
   private static HealthCheckOutcome apiToken(AuthentikActionUtil util, Instant now) throws QException
   {
      List<JSONObject> tokens = util.getServiceAccountApiTokens();
      if(tokens.isEmpty())
      {
         return (HealthCheckOutcome.down("API token missing"));
      }
      if(tokens.size() != 1)
      {
         return (HealthCheckOutcome.unknown("API token cannot be identified uniquely"));
      }
      JSONObject token = tokens.getFirst();
      if(!token.optBoolean("expiring", true))
      {
         return (HealthCheckOutcome.up("API token present without expiry"));
      }
      Instant expires;
      try
      {
         expires = AuthentikJson.parseInstant(token.optString("expires", null));
      }
      catch(java.time.format.DateTimeParseException e)
      {
         return (HealthCheckOutcome.unknown("API token expiry unavailable"));
      }
      if(expires == null)
      {
         return (HealthCheckOutcome.unknown("API token expiry unavailable"));
      }
      HealthCheckOutcome outcome = !expires.isAfter(now) ? HealthCheckOutcome.down("API token expired")
         : expires.isBefore(now.plus(14, ChronoUnit.DAYS)) ? HealthCheckOutcome.degraded("API token expires within 14 days")
         : HealthCheckOutcome.up("API token present");
      return (outcome.withDetails(new HealthDetails().withValue("daysToExpiry", ChronoUnit.DAYS.between(now, expires))));
   }



   /*******************************************************************************
    ** Findings carry fixed codes, plus the flagged group names and each group
    ** finding's safe reason (DriftFinding.reason), so a degraded mapper says
    ** what to fix. Service-account activity subjects (people) stay private.
    *******************************************************************************/
   static HealthCheckOutcome mapper(AuthentikActionUtil util, AuthentikQBitConfig config)
   {
      return (mapperOutcome(new AuthentikDriftReport(util, config).runMapperChecks()));
   }



   /*******************************************************************************
    ** The mapper outcome for a set of drift findings.
    *******************************************************************************/
   static HealthCheckOutcome mapperOutcome(List<DriftFinding> findings)
   {
      HealthStatus                                      status  = HealthStatus.UP;
      TreeSet<String>                                   codes   = new TreeSet<>();
      TreeMap<String, TreeMap<String, TreeSet<String>>> byGroup = new TreeMap<>();
      TreeSet<String>                                   other   = new TreeSet<>();
      for(DriftFinding finding : findings)
      {
         if(finding.severity() != DriftFinding.Severity.ERROR && finding.severity() != DriftFinding.Severity.WARNING)
         {
            continue;
         }
         boolean groupCheck = GROUP_ATTRIBUTES.equals(finding.check());
         codes.add((groupCheck ? "group_attributes" : "service_account_activity") + "." + finding.severity().name().toLowerCase(Locale.ROOT));
         status = finding.severity() == DriftFinding.Severity.ERROR || status == HealthStatus.DOWN ? HealthStatus.DOWN : HealthStatus.DEGRADED;
         if(groupCheck && finding.reason() != null)
         {
            String reason = finding.reason();
            int    colon  = reason.indexOf(": ");
            TreeSet<String> values = byGroup.computeIfAbsent(safeName(finding.subject()), k -> new TreeMap<>())
               .computeIfAbsent(colon < 0 ? reason : reason.substring(0, colon), k -> new TreeSet<>());
            if(colon >= 0)
            {
               values.add(reason.substring(colon + 2));
            }
         }
         else
         {
            other.add(groupCheck ? "group attributes check could not run" : "service-account activity (see the identity drift report)");
         }
      }
      if(status == HealthStatus.UP)
      {
         return (HealthCheckOutcome.up("Mapper checks passed").withDetails(new HealthDetails().withValue("findingCodes", "")));
      }

      List<String> parts = new ArrayList<>();
      byGroup.forEach((group, reasons) ->
      {
         List<String> texts = new ArrayList<>();
         reasons.forEach((label, values) -> texts.add(values.isEmpty() ? label : label + ": " + String.join(", ", values)));
         parts.add(group + " (" + String.join("; ", texts) + ")");
      });
      parts.addAll(other);
      String summary = String.join("; ", parts);
      return (new HealthCheckOutcome().withStatus(status).withMessage(truncate("Mapper drift: " + summary, 500))
         .withDetails(new HealthDetails()
            .withValue("findingCodes", String.join(",", codes))
            .withValue("flaggedGroups", truncate(String.join(", ", byGroup.keySet()), 500))
            .withValue("summary", truncate(summary, 500))));
   }



   /*******************************************************************************
    ** The session policy the host states in code against what the app's Authentik
    ** provider really does. Read only: a difference is reported, never corrected
    ** here, because the provider is owned by its own configuration (a blueprint).
    ** Not being able to read the provider is DOWN: the policy is then unverified.
    *******************************************************************************/
   static HealthCheckOutcome sessionPolicy(AuthentikActionUtil util, AuthentikQBitConfig config) throws QException
   {
      AuthentikSessionPolicy policy  = config.getSessionPolicy();
      HealthDetails          details = new HealthDetails()
         .withValue("idleTimeoutSeconds", policy.getIdleTimeoutSeconds())
         .withValue("absoluteMaximumSeconds", policy.getAbsoluteMaximumSeconds())
         .withValue("renewEverySeconds", policy.getAccessTokenSeconds());

      ///////////////////////////////////////////////////////////////////////////////////
      // Authentik answers 403 to an account that may view no provider at all, and an //
      // empty list to one that may view others but not this one: both are unverified //
      ///////////////////////////////////////////////////////////////////////////////////
      List<JSONObject> providers;
      try
      {
         providers = util.getOAuth2ProviderValidity(config.getAppClientId());
      }
      catch(QPermissionDeniedException e)
      {
         providers = List.of();
      }
      if(providers.size() != 1)
      {
         return (HealthCheckOutcome.down(providers.isEmpty()
            ? "Session policy unverified: the service account cannot view the app's OAuth2 provider (grant view_oauth2provider on that provider)"
            : "Session policy unverified: more than one OAuth2 provider has the app's client id").withDetails(details));
      }

      List<String> differences = policy.differencesFrom(providers.getFirst());
      if(differences.isEmpty())
      {
         return (HealthCheckOutcome.up("Authentik provider matches the session policy").withDetails(details));
      }
      String summary = truncate(String.join("; ", differences), 500);
      return (HealthCheckOutcome.degraded(truncate("Authentik provider differs from the session policy: " + summary, 500))
         .withDetails(details.withValue("differences", summary)));
   }



   /*******************************************************************************
    ** A group name fit for a health message: printable and bounded.
    *******************************************************************************/
   private static String safeName(String name)
   {
      String printable = name == null ? "" : name.replaceAll("\\p{Cntrl}", "").trim();
      return (printable.isEmpty() ? "(unnamed group)" : truncate(printable, 100));
   }



   /*******************************************************************************
    ** Cut a text to a length, marking the cut.
    *******************************************************************************/
   private static String truncate(String text, int max)
   {
      return (text.length() <= max ? text : text.substring(0, max - 3) + "...");
   }



   /*******************************************************************************
    ** Authenticate through the existing broker transport, retaining no bearer.
    *******************************************************************************/
   private static HealthCheckOutcome tokenBroker(AuthentikActionUtil util, AuthentikQBitConfig config) throws QException
   {
      if(!StringUtils.hasContent(config.getTokenBrokerClientId()) || !StringUtils.hasContent(config.getTokenBrokerClientSecret()))
      {
         return (HealthCheckOutcome.unknown("not configured"));
      }
      new AuthentikTokenBroker().probeCredentials(util);
      return (HealthCheckOutcome.up("Token broker authenticated"));
   }
}
