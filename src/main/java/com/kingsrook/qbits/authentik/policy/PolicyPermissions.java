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

package com.kingsrook.qbits.authentik.policy;


import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import com.kingsrook.qbits.authentik.security.IdentityPermission;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import org.json.JSONObject;


/*******************************************************************************
 ** Helpers a host's own authentication customizer can call to turn the policy
 ** claim of a sign-in token into QQQ permissions (docs/POLICY-FORMAT.md).
 *******************************************************************************/
public final class PolicyPermissions
{
   /** Internal parse marker, never a session permission or persisted permission list. */
   public static final String FULL_ACCESS = "<full-access>";

   private static final List<Function<QInstance, Collection<String>>> REGISTERED_HOST_PERMISSIONS = new CopyOnWriteArrayList<>();

   /** Operator-facing description of the wildcard statement. */
   public static final String FULL_ACCESS_LABEL = "Full access (all current and future resources)";

   /** Customizer context key of the ID token claims (QQQ OAuth2 module). */
   public static final String ID_TOKEN_CONTEXT_KEY = "idToken";

   /** Customizer context key of the access token claims. */
   public static final String ACCESS_TOKEN_CONTEXT_KEY = "jwtPayloadJsonObject";



   /*******************************************************************************
    ** Utility class.
    *******************************************************************************/
   private PolicyPermissions()
   {
   }



   /*******************************************************************************
    ** The permissions granted by the policy claim in these token claims; none
    ** when the claim is missing or invalid (fail closed).
    **
    ** @deprecated a plain set cannot tell void from absent or carry a Deny to the
    **             host's other sources; use resultFromClaims(...).apply(others)
    *******************************************************************************/
   @Deprecated
   public static Set<String> fromClaims(JSONObject claims, PolicyFormat format)
   {
      return (fromClaims(claims, format, null));
   }



   /*******************************************************************************
    ** The typed result of the policy claim: the rules (void when the claim is
    ** invalid, empty when there is none) and what they grant now. Use apply() to
    ** union the host's own permissions so a Deny cannot be bypassed.
    *******************************************************************************/
   public static PolicyResult resultFromClaims(JSONObject claims, PolicyFormat format, PolicyCatalog catalog)
   {
      PolicyRules rules = rulesFromClaims(claims, format, catalog);
      if(rules.isVoid() || rules.isEmpty())
      {
         return (PolicyResult.of(rules, () -> Set.of()));
      }
      return (PolicyResult.of(rules, universe(instanceOf(catalog), Set.of())));
   }



   /*******************************************************************************
    ** Read a policy claim with the catalog of registered table features:
    ** Allow expansions minus Deny coverage, expanded against the live instance
    ** now. None when the claim is missing or invalid (fail closed).
    *******************************************************************************/
   @Deprecated
   public static Set<String> fromClaims(JSONObject claims, PolicyFormat format, PolicyCatalog catalog)
   {
      PolicyRules rules = rulesFromClaims(claims, format, catalog);
      if(rules.isVoid() || rules.isEmpty())
      {
         return (Collections.emptySet());
      }
      return (rules.resolve(universe(instanceOf(catalog), Set.of())));
   }



   /*******************************************************************************
    ** The typed rules of the policy claim: empty when the claim is missing,
    ** void when it is invalid. The mapper uses these to apply Deny to every
    ** source of a session, not only to the claim.
    *******************************************************************************/
   public static PolicyRules rulesFromClaims(JSONObject claims, PolicyFormat format, PolicyCatalog catalog)
   {
      PolicyFormat f = format == null ? PolicyFormat.DEFAULT : format;
      if(claims == null || !claims.has(f.claim()))
      {
         return (PolicyRules.EMPTY);
      }
      return (PolicyParser.parse(claims.opt(f.claim()), f, catalog));
   }



   /*******************************************************************************
    ** The instance a catalog was built from, else the current QContext's.
    *******************************************************************************/
   public static QInstance instanceOf(PolicyCatalog catalog)
   {
      return (catalog == null || catalog.getQInstance() == null ? QContext.getQInstance() : catalog.getQInstance());
   }



   /*******************************************************************************
    ** The live universe of an instance: allPermissions, built again on EVERY
    ** names() call and never cached, so instance changes are always visible.
    ** PolicyRules reads it once per resolution (PolicyUniverse.once); a caller
    ** that reads names() itself more than once should wrap it the same way.
    *******************************************************************************/
   public static PolicyUniverse universe(QInstance qInstance, Collection<String> additional)
   {
      return (() -> allPermissions(qInstance, additional));
   }



   /*******************************************************************************
    ** Expand full access at use time, including core names, the qbit catalog
    ** (hidden record actions included), and every identity session permission.
    ** No expanded set is cached, so instance additions and reloads are visible.
    *******************************************************************************/
   public static Set<String> allPermissions(QInstance qInstance, Collection<String> additional)
   {
      Set<String> permissions = new TreeSet<>();
      if(qInstance != null)
      {
         /////////////////////////////////////////////////////////////////////
         // the catalog's names first: they are already sorted, so the set   //
         // is built from them in one pass (the catalog is checked against   //
         // the instance on every call; its names are not walked again)      //
         /////////////////////////////////////////////////////////////////////
         permissions.addAll(PolicyCatalog.of(qInstance).universeNames());
         permissions.addAll(hostPermissions(qInstance));
      }
      else
      {
         permissions.addAll(registeredHostPermissions(null));
      }
      if(additional != null)
      {
         permissions.addAll(additional);
      }
      for(IdentityPermission permission : IdentityPermission.values())
      {
         permissions.add(permission.getSessionPermission());
      }
      permissions.remove(FULL_ACCESS);
      return (permissions);
   }



   /*******************************************************************************
    ** The host-declared permission names (config fullAccessHostPermissions) of
    ** every Authentik runtime whose API backend is in this instance.
    *******************************************************************************/
   static Set<String> hostPermissions(QInstance qInstance)
   {
      Set<String> rs = registeredHostPermissions(qInstance);
      for(com.kingsrook.qbits.authentik.AuthentikRuntime runtime : com.kingsrook.qbits.authentik.AuthentikRuntime.all())
      {
         com.kingsrook.qbits.authentik.AuthentikQBitConfig config = runtime.getConfig();
         if(config.getFullAccessHostPermissions() != null && config.getApiBackendName() != null && qInstance.getBackend(config.getApiBackendName()) != null)
         {
            addNames(rs, config.getFullAccessHostPermissions().apply(qInstance));
         }
      }
      return (rs);
   }



   /*******************************************************************************
    ** The names of every registered host-name function (no runtime needed).
    *******************************************************************************/
   private static Set<String> registeredHostPermissions(QInstance qInstance)
   {
      Set<String> rs = new TreeSet<>();
      for(Function<QInstance, Collection<String>> supplier : REGISTERED_HOST_PERMISSIONS)
      {
         addNames(rs, supplier.apply(qInstance));
      }
      return (rs);
   }



   /*******************************************************************************
    ** Register a host's permission names (custom checkers, named permissions such
    ** as cdn.purge) for the policy universe WITHOUT any Authentik runtime, so a
    ** host that runs only the policy mapper (user management off) keeps its
    ** names. The function runs at every expansion, so names added later are
    ** covered. Registering the same function twice has no extra effect.
    ** Names declared through AuthentikQBitConfig.withFullAccessHostPermissions
    ** still apply, and the two are unioned.
    *******************************************************************************/
   public static void registerHostPermissions(Function<QInstance, Collection<String>> supplier)
   {
      if(supplier != null && !REGISTERED_HOST_PERMISSIONS.contains(supplier))
      {
         REGISTERED_HOST_PERMISSIONS.add(supplier);
      }
   }



   /*******************************************************************************
    ** Forget every registered host-name function (tests, hot reload).
    *******************************************************************************/
   public static void clearRegisteredHostPermissions()
   {
      REGISTERED_HOST_PERMISSIONS.clear();
   }



   /*******************************************************************************
    ** Add non-blank names.
    *******************************************************************************/
   private static void addNames(Set<String> target, Collection<String> names)
   {
      if(names == null)
      {
         return;
      }
      for(String name : names)
      {
         if(name == null || !PolicyParser.PERMISSION_PATTERN.matcher(name).matches())
         {
            throw (new IllegalArgumentException("A host permission name must be dot-separated segments of [A-Za-z0-9_-] (a name was null, blank or malformed)"));
         }
         target.add(name);
      }
   }



   /*******************************************************************************
    ** The claims that carry the policy in a customizer context: the ID token's
    ** when it has the claim (Authentik puts scope-mapping claims there), else the
    ** access token's (the only ones on a session resume). Null when neither has
    ** the claim.
    *******************************************************************************/
   public static JSONObject claimsWithPolicy(Map<String, Object> context, PolicyFormat format)
   {
      PolicyFormat f = format == null ? PolicyFormat.DEFAULT : format;
      if(context == null)
      {
         return (null);
      }
      for(String key : new String[] { ID_TOKEN_CONTEXT_KEY, ACCESS_TOKEN_CONTEXT_KEY })
      {
         JSONObject claims = asClaims(context.get(key));
         if(claims != null && claims.has(f.claim()))
         {
            return (claims);
         }
      }
      return (null);
   }



   /*******************************************************************************
    ** Claims as a JSONObject (QQQ passes a JSONObject; tests may pass a Map).
    *******************************************************************************/
   public static JSONObject asClaims(Object value)
   {
      if(value instanceof JSONObject object)
      {
         return (object);
      }
      if(value instanceof Map<?, ?> map)
      {
         return (new JSONObject(map));
      }
      return (null);
   }
}
