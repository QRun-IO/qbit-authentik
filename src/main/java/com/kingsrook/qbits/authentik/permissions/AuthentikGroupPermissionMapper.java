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

package com.kingsrook.qbits.authentik.permissions;


import java.io.Serializable;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import com.kingsrook.qbits.authentik.AuthentikRuntime;
import com.kingsrook.qbits.authentik.client.AuthentikActionUtil;
import com.kingsrook.qbits.authentik.client.AuthentikRedactor;
import com.kingsrook.qbits.authentik.policy.PolicyCatalog;
import com.kingsrook.qbits.authentik.policy.PolicyFormat;
import com.kingsrook.qbits.authentik.policy.PolicyPermissions;
import com.kingsrook.qbits.authentik.policy.PolicyResult;
import com.kingsrook.qbits.authentik.policy.PolicyRules;
import com.kingsrook.qbits.authentik.security.BootstrapOperators;
import com.kingsrook.qbits.authentik.security.IdentityPermission;
import com.kingsrook.qqq.backend.core.actions.customizers.QCodeLoader;
import com.kingsrook.qqq.backend.core.logging.QLogger;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.model.session.QSession;
import com.kingsrook.qqq.backend.core.modules.authentication.QAuthenticationModuleCustomizerInterface;
import com.kingsrook.qqq.backend.module.api.actions.BaseAPIActionUtil;
import com.kingsrook.qqq.backend.module.api.model.metadata.APIBackendMetaData;
import org.json.JSONArray;
import org.json.JSONObject;
import static com.kingsrook.qqq.backend.core.logging.LogUtils.logPair;


/*******************************************************************************
 ** Sign-in permissions from Authentik groups (DESIGN.md section 5.6). Use as
 ** (or extend in) the host's OAuth2 authentication customizer.
 **
 ** 1. Group names come from the token's "groups" claim (a typical profile
 **    mapping emits direct groups only).
 ** 2. Each group is resolved with its ancestors through the cached group
 **    graph; the union of qqq.io/permissions becomes session permissions,
 **    expanded and checked against the instance's permission catalog.
 ** 3. Static fallbacks (withGroupPermissions) and bootstrapOperatorSubjects are added.
 ** 4. If Authentik cannot be read, only the static fallbacks (and bootstrap
 **    operators) apply: it never grants everything.
 **
 ** The host keeps its own user/full-name handling; this only adds permissions.
 ** QQQ instantiates customizers with no arguments, so the API backend is found
 ** by name (default "authentikApi"; override getApiBackendName for a prefix).
 *******************************************************************************/
public class AuthentikGroupPermissionMapper implements QAuthenticationModuleCustomizerInterface
{
   private static final QLogger LOG = QLogger.getLogger(AuthentikGroupPermissionMapper.class);

   public static final String CLAIMS_CONTEXT_KEY = "jwtPayloadJsonObject";

   private final Map<String, List<String>> staticGroupPermissions = new LinkedHashMap<>();



   /*******************************************************************************
    ** The qbit's API backend name (default: the unprefixed-namespace default).
    *******************************************************************************/
   protected String getApiBackendName()
   {
      return ("authentikApi");
   }

   /*******************************************************************************
    ** Static host grants for current direct groups, without consulting claims.
    *******************************************************************************/
   protected Set<String> configuredStaticPermissions(Collection<String> groups)
   {
      Set<String> permissions = new TreeSet<>();
      groups.forEach(group -> permissions.addAll(staticGroupPermissions.getOrDefault(group, List.of())));
      return (permissions);
   }



   /*******************************************************************************
    ** Static fallback: always grant these permissions to members of a group
    ** (useful in tests and dev, and as the floor when Authentik is down).
    *******************************************************************************/
   public AuthentikGroupPermissionMapper withGroupPermissions(String groupName, List<String> permissions)
   {
      staticGroupPermissions.put(groupName, new ArrayList<>(permissions));
      return (this);
   }



   /*******************************************************************************
    ** Add permissions from the session's token claims.
    *******************************************************************************/
   @Override
   public void customizeSession(QInstance qInstance, QSession qSession, Map<String, Object> context)
   {
      JSONObject claims = context == null ? null : asClaims(context.get(CLAIMS_CONTEXT_KEY));
      if(claims == null)
      {
         return;
      }
      List<String> groups   = groupNames(claims);
      String       email    = claims.optString("email", "").trim();
      String       sub      = claims.optString("sub", "").trim();
      boolean      verified = claims.optBoolean("email_verified", false);

      AuthentikRuntime runtime = runtime();
      PolicyFormat     format  = runtime == null ? PolicyFormat.DEFAULT : runtime.getConfig().getPolicyFormat();
      PolicyCatalog    catalog = qInstance == null ? (runtime == null ? null : runtime.getPolicyCatalog()) : PolicyCatalog.of(qInstance);
      JSONObject       withPolicy = PolicyPermissions.claimsWithPolicy(context, format);
      PolicyRules      claim   = PolicyPermissions.rulesFromClaims(withPolicy, format, catalog);

      qSession.setPermissions(compute(qInstance, runtime, groups, sub, email, verified, claim, withPolicy != null, claims.has("groups"), catalog, qSession.getPermissions(), false));
      com.kingsrook.qbits.authentik.security.AuthentikTokenScopes.apply(qInstance, qSession, claims);
   }



   /*******************************************************************************
    ** The permissions of one sign-in, by the one shared rule
    ** (SessionPermissionRules): the policy claim carries the same group data as the
    ** graph read, and the union also covers an unreachable API; a Deny from either
    ** source removes the grant wherever it came from, also while the cut-over guard
    ** blocks. An invalid policy (or a missing group or parent) leaves only the
    ** bootstrap identity permissions; an unreadable graph with no claim leaves the
    ** configured outage fallbacks.
    **
    ** @param groupsClaimPresent the token has a groups claim (an empty array counts)
    ** @param forcedVoid the caller already knows a group of the user could not be resolved
    *******************************************************************************/
   private Set<String> compute(QInstance qInstance, AuthentikRuntime runtime, List<String> groups, String sub, String email, boolean verified,
      PolicyRules claim, boolean claimPresent, boolean groupsClaimPresent, PolicyCatalog catalog, Collection<String> sessionPermissions, boolean forcedVoid)
   {
      Detailed detailed = resolveDetailed(qInstance, groups, sub, email, verified);
      boolean  voided   = forcedVoid || claim.isVoid() || detailed.denials().isVoid();
      ///////////////////////////////////////////////////////////////////////
      // a token with no groups claim at all (not an empty list) and no     //
      // policy claim tells us nothing about the user's groups              //
      ///////////////////////////////////////////////////////////////////////
      boolean  noPolicyInformation = (detailed.unavailable() || !groupsClaimPresent) && !claimPresent;
      SessionPermissionRules.Knowledge knowledge = voided ? SessionPermissionRules.Knowledge.VOID
         : noPolicyInformation ? SessionPermissionRules.Knowledge.UNAVAILABLE : SessionPermissionRules.Knowledge.KNOWN;
      PolicyRules denials = voided ? PolicyRules.EMPTY : PolicyRules.merge(List.of(claim.denialsOnly(), detailed.denials().denialsOnly()));
      if(voided)
      {
         LOG.warn("An invalid policy (or a group missing from the graph) voids this user's permissions", logPair("source", forcedVoid ? "group lookup" : claim.isVoid() ? "token claim" : "group graph"));
      }
      else if(noPolicyInformation)
      {
         LOG.warn("The group graph could not be read and the token has no policy claim: no Deny can be known; only the configured fallbacks are granted");
      }

      Set<String> fromPolicies = new TreeSet<>();
      if(knowledge == SessionPermissionRules.Knowledge.KNOWN)
      {
         fromPolicies.addAll(detailed.fromGroups());
         fromPolicies.addAll(claim.resolve(PolicyPermissions.universe(qInstance == null ? PolicyPermissions.instanceOf(catalog) : qInstance, Set.of())));
      }

      Set<String> staticFloor = new TreeSet<>(detailed.floor());
      Set<String> host        = new TreeSet<>();
      boolean     enforced    = true;
      if(runtime != null)
      {
         staticFloor.addAll(AccessComparison.staticPermissions(runtime.getConfig(), groups));

         ////////////////////////////////////////////////////////////////////////
         // the cut-over guard (DESIGN.md section 12.8): while it blocks, the   //
         // session gets today's access from the host plus the floor, never    //
         // the policies' own grants; it only matters for valid policies       //
         ////////////////////////////////////////////////////////////////////////
         runtime.markMapperInvoked();
         AccessComparison.State state = guardState(qInstance, runtime);
         enforced = state.enforced();
         if(!enforced)
         {
            AuthentikHostPermissionSource source = runtime.getConfig().getHostPermissionSource();
            if(source != null)
            {
               host.addAll(source.userPermissions(email, groups));
            }
            if(voided)
            {
               LOG.error("A user with an invalid policy signs in while the cut-over guard blocks; they get no permissions beyond break-glass. Fix the policy.", logPair("groups", groups));
            }
            else
            {
               LOG.warn("Policies are not enforced at this sign-in; granting today's access", logPair("reason", state.message()));
            }
         }
      }
      return (SessionPermissionRules.compute(knowledge, denials, enforced, detailed.bootstrap(), staticFloor, host, fromPolicies, sessionPermissions));
   }



   /*******************************************************************************
    ** The cut-over guard state; when the guard cannot run, the last known state
    ** stands, and with none it blocks.
    *******************************************************************************/
   private AccessComparison.State guardState(QInstance qInstance, AuthentikRuntime runtime)
   {
      try
      {
         return (AccessComparison.state(runtime, client(qInstance)));
      }
      catch(Exception e)
      {
         LOG.error("The cut-over guard could not run", logPair("errorType", e.getClass().getSimpleName()));
         return (AccessComparison.lastKnownOrBlocked(runtime, "The cut-over guard could not run"));
      }
   }



   /*******************************************************************************
    ** Automated sessions have no claims. Resolve their email idReference to one
    ** active API user before trusting any groups or immutable bootstrap id.
    *******************************************************************************/
   @Override
   public void customizeAutomatedSessionForUser(QInstance qInstance, QSession session, Serializable userId)
   {
      AuthentikRuntime runtime = runtime();
      Set<String> permissions = new TreeSet<>();
      String email = userId == null ? "" : userId.toString().trim();
      try
      {
         JSONObject found = null;
         int matches = 0;
         List<JSONObject> users = email.isEmpty() ? List.of() : client(qInstance).getAllPages(
            "/core/users/?email=" + URLEncoder.encode(email, StandardCharsets.UTF_8) + "&include_groups=true&include_roles=false", 10);
         for(JSONObject user : users)
         {
            if(email.equalsIgnoreCase(user.optString("email", "").trim()))
            {
               found = user;
               matches++;
            }
         }
         // A bounded, possibly truncated lookup cannot prove uniqueness.
         if(users.size() < 10 && matches == 1 && found.optBoolean("is_active", false))
         {
            List<String> groups = new ArrayList<>();
            boolean unresolvedGroup = false;
            JSONArray groupObjects = found.optJSONArray("groups_obj");
            if(groupObjects != null)
            {
               for(int i = 0; i < groupObjects.length(); i++)
               {
                  groups.add(groupObjects.getJSONObject(i).getString("name"));
               }
            }
            else if(found.opt("groups") instanceof JSONArray groupPks && !groupPks.isEmpty())
            {
               GroupGraph graph = client(qInstance).groupGraph();
               for(int i = 0; i < groupPks.length(); i++)
               {
                  GroupGraph.Node group = graph.byPk(groupPks.getString(i));
                  if(group == null)
                  {
                     unresolvedGroup = true;
                  }
                  else
                  {
                     groups.add(group.name());
                  }
               }
            }
            String pk = found.optString("pk", "");
            String sub = runtime != null && runtime.getConfig().getResolvedBootstrapSubjects().contains(pk) ? pk : found.optString("uuid", pk);
            String userEmail = found.getString("email").trim();
            boolean verified = found.optBoolean("email_verified", false);
            PolicyCatalog catalog = qInstance == null ? (runtime == null ? null : runtime.getPolicyCatalog()) : PolicyCatalog.of(qInstance);
            ///////////////////////////////////////////////////////////////////
            // a group pk the graph does not know may hold a Deny: void      //
            ///////////////////////////////////////////////////////////////////
            permissions = compute(qInstance, runtime, groups, sub, userEmail, verified, PolicyRules.EMPTY, false, true, catalog, session.getPermissions(), unresolvedGroup);
         }
         else
         {
            LOG.info("Automated session has no unique active Authentik user; granting no permissions");
         }
      }
      catch(Exception e)
      {
         permissions.clear();
         // Exception messages can contain the lookup email; log only the type.
         LOG.warn("Authentik could not be read for an automated session; granting no permissions", logPair("errorType", e.getClass().getSimpleName()));
      }
      session.setPermissions(permissions);
   }



   /*******************************************************************************
    ** The permissions for a user's group names and token identity (sub, email,
    ** email_verified). Bootstrap operators are matched on immutable ids only.
    ** The static group fallbacks are subject to a Deny like any other grant;
    ** the bootstrap identity permissions are not.
    **
    ** NOT FOR SIGN-IN ASSEMBLY: sign-in, automated sessions and refresh go through
    ** SessionPermissionRules.compute (customizeSession); this is a read helper.
    **
    ** @deprecated a plain set cannot tell void from absent or carry a Deny to the
    **             host's other sources; use resolveResult(...).apply(others)
    *******************************************************************************/
   @Deprecated
   public Set<String> resolve(QInstance qInstance, Collection<String> groupNames, String sub, String email, boolean emailVerified)
   {
      Detailed    detailed = resolveDetailed(qInstance, groupNames, sub, email, emailVerified);
      Set<String> floor    = new TreeSet<>(detailed.floor());
      if(detailed.denials().isVoid())
      {
         floor.clear();
      }
      else
      {
         floor.removeIf(detailed.denials()::denies);
      }
      Set<String> rs = new TreeSet<>(detailed.bootstrap());
      rs.addAll(floor);
      rs.addAll(detailed.denials().isVoid() ? Set.of() : detailed.fromGroups());
      return (rs);
   }



   /*******************************************************************************
    ** The typed policy result for a user's groups: the full rules (void when a
    ** policy is invalid or a group or parent is not in the graph) and what the
    ** groups' policies and qqq.io/permissions grant; UNAVAILABLE when the graph
    ** cannot be read. The static and bootstrap floor is NOT included; pass it, and
    ** the host's own service permissions, to PolicyResult.apply so a Deny cannot
    ** be bypassed. NOT FOR SIGN-IN ASSEMBLY: customizeSession applies the one shared
    ** rule (SessionPermissionRules.compute) itself; use this only for a host
    ** customizer that builds its own permission set.
    *******************************************************************************/
   public PolicyResult resolveResult(QInstance qInstance, Collection<String> groupNames, String sub, String email, boolean emailVerified)
   {
      Detailed detailed = resolveDetailed(qInstance, groupNames, sub, email, emailVerified);
      if(detailed.unavailable())
      {
         return (PolicyResult.unreadable());
      }
      return (new PolicyResult(detailed.rules(), detailed.denials().isVoid() ? Set.of() : detailed.fromGroups()));
   }



   /*******************************************************************************
    ** What the graph read found, kept apart so a Deny, an invalid policy and an
    ** unreadable graph can each be applied across sources.
    **
    ** @param floor       static group permissions (host-owned, subject to a Deny)
    ** @param bootstrap   bootstrap identity permissions (break-glass, exempt)
    ** @param fromGroups  what the groups' policies and qqq.io/permissions grant, with
    **                    Deny already applied; empty when voided or unavailable
    ** @param denials     the Deny side of the user's policies (void when any is
    **                    invalid or a group or parent is missing); empty when unavailable
    ** @param rules       the full merged rules (Allow and Deny)
    ** @param unavailable the graph could not be read: nothing is known about Deny
    *******************************************************************************/
   private record Detailed(Set<String> floor, Set<String> bootstrap, Set<String> fromGroups, PolicyRules denials, PolicyRules rules, boolean unavailable)
   {
   }



   /*******************************************************************************
    ** Resolve into floor, bootstrap, group-derived grants and denials.
    *******************************************************************************/
   private Detailed resolveDetailed(QInstance qInstance, Collection<String> groupNames, String sub, String email, boolean emailVerified)
   {
      Set<String> floor = new TreeSet<>();
      for(String group : groupNames)
      {
         floor.addAll(staticGroupPermissions.getOrDefault(group, List.of()));
      }

      Set<String>      bootstrap = new TreeSet<>();
      AuthentikRuntime runtime   = runtime();
      if(runtime != null && !runtime.getConfig().getResolvedBootstrapSubjects().isEmpty() && isBootstrap(qInstance, runtime, sub, email, emailVerified))
      {
         LOG.warn("bootstrapOperatorSubjects grants all identity permissions; empty it once an identity administrator is set up in Authentik", logPair("sub", sub));
         for(IdentityPermission permission : IdentityPermission.values())
         {
            bootstrap.add(permission.getSessionPermission());
         }
      }

      try
      {
         AuthentikActionUtil         client   = client(qInstance);
         GroupGraph                  graph    = client.groupGraph();
         EffectivePermissionResolver resolver = new EffectivePermissionResolver(graph, runtime == null ? null : runtime.getPermissionCatalog(), qInstance);
         List<String>                pks      = new ArrayList<>();
         for(String name : groupNames)
         {
            GroupGraph.Node node = graph.byName(name);
            if(node == null)
            {
               ///////////////////////////////////////////////////////////////////
               // a group the graph does not know may carry a Deny we cannot see: //
               // void the policy grants rather than skip it                      //
               ///////////////////////////////////////////////////////////////////
               LOG.warn("A group of the user is not in the Authentik group graph; its policy cannot be read, so the user's policy grants are voided");
               PolicyRules voided = PolicyRules.voided("a group of the user is not in the group graph");
               return (new Detailed(floor, bootstrap, new TreeSet<>(), voided, voided, false));
            }
            pks.add(node.pk());
         }
         EffectivePermissionResolver.Resolution resolution = resolver.resolveGroups(pks);
         if(!resolution.unknown().isEmpty())
         {
            LOG.info("Group attributes name permissions this app does not have", logPair("unknown", resolution.unknown()));
         }
         return (new Detailed(floor, bootstrap, new TreeSet<>(resolution.sessionPermissions()), resolution.denials(), resolution.rules(), false));
      }
      catch(Exception e)
      {
         LOG.warn("Authentik groups could not be read at sign-in; granting only the static fallbacks", logPair("error", AuthentikRedactor.redactText(e.getMessage(), runtime == null ? null : runtime.getConfig().getResolvedApiToken())));
      }
      return (new Detailed(floor, bootstrap, new TreeSet<>(), PolicyRules.EMPTY, PolicyRules.EMPTY, true));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private boolean isBootstrap(QInstance qInstance, AuthentikRuntime runtime, String sub, String email, boolean emailVerified)
   {
      try
      {
         return (BootstrapOperators.matches(runtime.getConfig().getResolvedBootstrapSubjects(), client(qInstance), sub, email, emailVerified));
      }
      catch(Exception e)
      {
         return (false);
      }
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private AuthentikRuntime runtime()
   {
      try
      {
         return (AuthentikRuntime.forBackend(getApiBackendName()));
      }
      catch(IllegalStateException e)
      {
         return (null);
      }
   }



   /*******************************************************************************
    ** A client bound to the qbit backend of the given instance.
    *******************************************************************************/
   protected AuthentikActionUtil client(QInstance qInstance)
   {
      if(qInstance == null || !(qInstance.getBackend(getApiBackendName()) instanceof APIBackendMetaData backend))
      {
         throw (new IllegalStateException("No Authentik API backend named " + getApiBackendName()));
      }
      BaseAPIActionUtil util = QCodeLoader.getAdHoc(BaseAPIActionUtil.class, backend.getActionUtil());
      util.setBackendMetaData(backend);
      return ((AuthentikActionUtil) util);
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private static JSONObject asClaims(Object value)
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



   /*******************************************************************************
    ** Group names from the "groups" claim (array, or a single string).
    *******************************************************************************/
   static List<String> groupNames(JSONObject claims)
   {
      List<String> rs     = new ArrayList<>();
      Object       groups = claims.opt("groups");
      if(groups instanceof JSONArray array)
      {
         for(int i = 0; i < array.length(); i++)
         {
            String name = array.optString(i, "").trim();
            if(!name.isEmpty())
            {
               rs.add(name);
            }
         }
      }
      else if(groups instanceof String name && !name.isBlank())
      {
         rs.add(name.trim());
      }
      return (rs);
   }

}
