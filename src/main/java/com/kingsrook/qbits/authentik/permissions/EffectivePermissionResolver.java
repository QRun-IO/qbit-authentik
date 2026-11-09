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


import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import com.kingsrook.qbits.authentik.policy.PolicyPermissions;
import com.kingsrook.qbits.authentik.policy.PolicyRules;
import com.kingsrook.qbits.authentik.policy.PolicyTerm;
import com.kingsrook.qbits.authentik.policy.PolicyUniverse;
import com.kingsrook.qbits.authentik.security.IdentityPermission;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;


/*******************************************************************************
 ** Turns groups (and their ancestors) into QQQ permissions (DESIGN.md
 ** section 5.6). Full access uses the explicit instance or current QContext.
 **
 ** Rules:
 ** - Policies are typed rules (policy.PolicyRules). Allow terms expand against
 **   the live universe (full access, prefix resources); Deny terms subtract
 **   from EVERYTHING the user's groups grant, qqq.io/permissions included. A
 **   Deny anywhere wins; there is no ordering.
 ** - ONE invalid policy among the groups (and ancestors) voids all of them:
 **   the user gets no permissions and no app access. Dropping only the bad
 **   group could drop a Deny while other groups' Allow statements survive.
 ** - Full access expands to all current instance/catalog names.
 ** - A group confers the union of qqq.io/permissions on itself and every
 **   ancestor ("inherited parents").
 ** - "authentik.*" expands to every identity permission; an identity short
 **   name ("authentik.users.read") becomes its session form
 **   ("authentik.users.read.hasAccess").
 ** - Any other name ending in ".*" expands against the catalog (prefix match);
 **   with no catalog it is dropped, never granted as a literal wildcard.
 ** - Names not in the catalog are reported as unknown and NOT granted (when a
 **   catalog is given); with no catalog they pass through unchanged.
 *******************************************************************************/
public class EffectivePermissionResolver
{
   private final GroupGraph  graph;
   private final Set<String> catalog;
   private final QInstance qInstance;
   private final PolicyUniverse universe;



   /*******************************************************************************
    ** Result for a set of groups.
    *******************************************************************************/
   public record Resolution(Set<String> sessionPermissions, Map<String, Set<String>> grantedBy, Set<String> unknown, Set<String> appAccess, PolicyRules denials, PolicyRules rules)
   {
      /*******************************************************************************
       ** A resolution whose rules are only its denials.
       *******************************************************************************/
      public Resolution(Set<String> sessionPermissions, Map<String, Set<String>> grantedBy, Set<String> unknown, Set<String> appAccess, PolicyRules denials)
      {
         this(sessionPermissions, grantedBy, unknown, appAccess, denials, denials);
      }


      /*******************************************************************************
       ** A resolution with no policy denials.
       *******************************************************************************/
      public Resolution(Set<String> sessionPermissions, Map<String, Set<String>> grantedBy, Set<String> unknown, Set<String> appAccess)
      {
         this(sessionPermissions, grantedBy, unknown, appAccess, PolicyRules.EMPTY);
      }



      /*******************************************************************************
       ** Whether an invalid policy voided this user's access (the permissions are
       ** empty and the denials are void).
       *******************************************************************************/
      public boolean voided()
      {
         return (denials.isVoid());
      }
   }



   /*******************************************************************************
    ** Constructor.
    **
    ** @param graph   the group hierarchy
    ** @param catalog QQQ permission names that may be granted (session form,
    **                e.g. from PermissionsHelper.getAllAvailablePermissionNames);
    **                null to pass non-identity names through unchecked
    *******************************************************************************/
   public EffectivePermissionResolver(GroupGraph graph, Collection<String> catalog)
   {
      this(graph, catalog, null);
   }



   /*******************************************************************************
    ** Resolve against an explicit sign-in instance, or the current QContext.
    *******************************************************************************/
   public EffectivePermissionResolver(GroupGraph graph, Collection<String> catalog, QInstance qInstance)
   {
      this(graph, catalog, qInstance, null);
   }



   /*******************************************************************************
    ** Resolve with an explicit permission universe (the test seam for golden
    ** vectors); null means the live universe of the instance or QContext.
    *******************************************************************************/
   public EffectivePermissionResolver(GroupGraph graph, Collection<String> catalog, QInstance qInstance, PolicyUniverse universe)
   {
      this.universe = universe;
      this.graph = graph;
      this.qInstance = qInstance;
      this.catalog = catalog == null ? null : new TreeSet<>(catalog);
      if(this.catalog != null)
      {
         for(IdentityPermission permission : IdentityPermission.values())
         {
            this.catalog.add(permission.getSessionPermission());
         }
      }
   }



   /*******************************************************************************
    ** Effective permissions of a set of groups (e.g. a user's direct groups).
    *******************************************************************************/
   public Resolution resolveGroups(Collection<String> groupPks)
   {
      return (resolveGroups(groupPks, null));
   }



   /*******************************************************************************
    ** Resolve normally, except for one group's policy document. Its named
    ** permissions and every other group's policy still contribute.
    *******************************************************************************/
   public Resolution resolveGroups(Collection<String> groupPks, String excludePolicyOfGroupPk)
   {
      Set<String>              permissions = new TreeSet<>();
      Map<String, Set<String>> grantedBy   = new LinkedHashMap<>();
      Set<String>              unknown     = new TreeSet<>();
      Set<String>              appAccess   = new TreeSet<>();
      List<PolicyRules>        policies    = new ArrayList<>();
      PolicyUniverse           live        = memoized(universe());

      Set<String> visited       = new LinkedHashSet<>();
      boolean     missingParent = false;
      for(String pk : groupPks)
      {
         for(GroupGraph.Node node : graph.selfAndAncestors(pk))
         {
            if(!visited.add(node.pk()))
            {
               continue;
            }
            for(String parent : node.parentPks())
            {
               missingParent |= graph.byPk(parent) == null;
            }
            appAccess.addAll(node.appAccess());
            for(String raw : node.permissions())
            {
               grant(expand(raw), raw, node, permissions, grantedBy, unknown);
            }
            if(!node.pk().equals(excludePolicyOfGroupPk))
            {
               policies.add(node.policy());
               for(PolicyTerm term : node.policy().allowTerms())
               {
                  grant(term.expand(live), term instanceof PolicyTerm.Exact exact ? exact.name() : null, node, permissions, grantedBy, unknown);
               }
            }
         }
      }

      ////////////////////////////////////////////////////////////////////////
      // one invalid policy voids every group of the user; a Deny anywhere  //
      // removes what any source (policy or qqq.io/permissions) granted     //
      ////////////////////////////////////////////////////////////////////////
      //////////////////////////////////////////////////////////////////////
      // a parent the graph does not know may hold a Deny: void, like a    //
      // missing group                                                      //
      //////////////////////////////////////////////////////////////////////
      PolicyRules merged  = missingParent ? PolicyRules.voided("a parent group is not in the group graph") : PolicyRules.merge(policies);
      PolicyRules denials = merged.denialsOnly();
      if(denials.isVoid())
      {
         return (new Resolution(new TreeSet<>(), new LinkedHashMap<>(), unknown, new TreeSet<>(), denials, merged));
      }
      permissions.removeIf(denials::denies);
      grantedBy.keySet().removeIf(denials::denies);
      return (new Resolution(permissions, grantedBy, unknown, appAccess, denials, merged));
   }



   /*******************************************************************************
    ** Record what a node granted; a name that expanded to nothing is unknown.
    *******************************************************************************/
   private static void grant(Set<String> expanded, String raw, GroupGraph.Node node, Set<String> permissions, Map<String, Set<String>> grantedBy, Set<String> unknown)
   {
      if(expanded.isEmpty() && raw != null)
      {
         unknown.add(raw);
      }
      for(String permission : expanded)
      {
         permissions.add(permission);
         grantedBy.computeIfAbsent(permission, k -> new TreeSet<>()).add(node.name());
      }
   }



   /*******************************************************************************
    ** The universe symbolic terms expand against: the explicit one, else every
    ** current permission of the instance (never cached across calls).
    *******************************************************************************/
   public PolicyUniverse universe()
   {
      if(universe != null)
      {
         return (universe);
      }
      return (() -> PolicyPermissions.allPermissions(qInstance == null ? QContext.getQInstance() : qInstance, catalog));
   }



   /*******************************************************************************
    ** Evaluate a universe at most once.
    *******************************************************************************/
   private static PolicyUniverse memoized(PolicyUniverse source)
   {
      List<Set<String>> cache = new ArrayList<>();
      return (() ->
      {
         if(cache.isEmpty())
         {
            cache.add(source.names());
         }
         return (cache.get(0));
      });
   }



   /*******************************************************************************
    ** Every permission full access grants now (the live universe).
    *******************************************************************************/
   public Set<String> fullAccessPermissions()
   {
      return (new TreeSet<>(universe().names()));
   }



   /*******************************************************************************
    ** Effective permissions of a user from the graph's memberships.
    *******************************************************************************/
   public Resolution resolveUser(int userPk)
   {
      return (resolveGroups(graph.groupsOfUser(userPk)));
   }



   /*******************************************************************************
    ** Expand one attribute entry into session permissions (empty when it
    ** grants nothing known).
    *******************************************************************************/
   public Set<String> expand(String raw)
   {
      Set<String> rs = new TreeSet<>();
      if(raw == null || raw.isBlank())
      {
         return (rs);
      }
      String name = raw.trim();
      if(name.equals(IdentityPermission.WILDCARD))
      {
         for(IdentityPermission permission : IdentityPermission.values())
         {
            rs.add(permission.getSessionPermission());
         }
         return (rs);
      }

      if(IdentityPermission.fromName(name).isPresent())
      {
         rs.add(IdentityPermission.fromName(name).get().getSessionPermission());
         return (rs);
      }

      if(name.endsWith(".*"))
      {
         String prefix = name.substring(0, name.length() - 1);
         if(catalog != null)
         {
            catalog.stream().filter(c -> c.startsWith(prefix)).forEach(rs::add);
         }
         return (rs);
      }

      if(catalog == null || catalog.contains(name))
      {
         rs.add(name);
      }
      return (rs);
   }



   /*******************************************************************************
    ** Whether a resolution holds every given identity permission.
    *******************************************************************************/
   public static boolean holdsAll(Resolution resolution, List<IdentityPermission> required)
   {
      return (required.stream().allMatch(p -> resolution.sessionPermissions().contains(p.getSessionPermission())));
   }

}
