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
import java.util.Set;
import java.util.TreeSet;


/*******************************************************************************
 ** What the policies of one user grant, keeping the typed rules so a host
 ** customizer can tell VOID (an invalid policy), EMPTY (no policy) and DENY
 ** apart, which a plain set of names cannot.
 **
 ** A host that adds permissions of its own (service permissions, a static
 ** floor) must pass them through apply(), so a Deny can never be bypassed by a
 ** union done afterwards.
 **
 ** @param rules   the typed Allow and Deny terms (void when any policy was invalid)
 ** @param granted Allow minus Deny, expanded against the live universe now; empty when void
 ** @param unavailable the policies could not be read, so nothing is known about Deny
 *******************************************************************************/
public record PolicyResult(PolicyRules rules, Set<String> granted, boolean unavailable)
{
   /*******************************************************************************
    ** A readable result (not unavailable).
    *******************************************************************************/
   public PolicyResult(PolicyRules rules, Set<String> granted)
   {
      this(rules, granted, false);
   }



   /*******************************************************************************
    ** The result of resolving rules against a universe.
    *******************************************************************************/
   public static PolicyResult of(PolicyRules rules, PolicyUniverse universe)
   {
      return (new PolicyResult(rules, rules.isVoid() || rules.isEmpty() ? Set.of() : rules.resolve(universe)));
   }



   /*******************************************************************************
    ** The policies could not be read (for example the group graph is unreachable),
    ** so no Deny can be known: apply() gives nothing.
    *******************************************************************************/
   public static PolicyResult unreadable()
   {
      return (new PolicyResult(PolicyRules.EMPTY, Set.of(), true));
   }



   /*******************************************************************************
    ** Whether an invalid policy voided the user (they get no permissions).
    *******************************************************************************/
   public boolean isVoid()
   {
      return (rules.isVoid());
   }



   /*******************************************************************************
    ** Whether the policies could not be read.
    *******************************************************************************/
   public boolean isUnavailable()
   {
      return (unavailable);
   }



   /*******************************************************************************
    ** Whether the user has no policy at all (neither Allow nor Deny; not void,
    ** not unavailable).
    *******************************************************************************/
   public boolean isAbsent()
   {
      return (!unavailable && !rules.isVoid() && rules.isEmpty());
   }



   /*******************************************************************************
    ** The permissions granted here plus the other sources the host supplies,
    ** minus every Deny. Empty when void or unavailable: an invalid or unreadable
    ** policy never lets other sources through unfiltered. The other sources are
    ** not modified. NOT FOR SIGN-IN ASSEMBLY by this qbit's mappers (they use
    ** SessionPermissionRules.compute); it is for a host customizer's own sources.
    **
    ** This is a UNION: apply(session.getPermissions()) keeps everything the session
    ** already held that no Deny covers. A host whose sessions take their permissions
    ** from the policies alone must call replacement() instead.
    *******************************************************************************/
   public Set<String> apply(Collection<String> otherSources)
   {
      if(rules.isVoid() || unavailable)
      {
         return (new TreeSet<>());
      }
      Set<String> rs = new TreeSet<>(granted);
      if(otherSources != null)
      {
         rs.addAll(otherSources);
      }
      rs.removeIf(rules::denies);
      return (rs);
   }



   /*******************************************************************************
    ** The complete permission set of a session whose ONLY source is these
    ** policies: exactly what they grant (Allow minus Deny) and nothing else, so
    ** nothing the session held before survives. Empty when void or unavailable.
    ** For a host that replaces the session's permissions at every authentication
    ** ("permissions come only from the token"): session.setPermissions(replacement()).
    ** Unlike apply(), it takes no other source, so it cannot union by accident.
    ** The set is new on every call; the caller may keep or change it.
    *******************************************************************************/
   public Set<String> replacement()
   {
      return (apply(null));
   }
}
