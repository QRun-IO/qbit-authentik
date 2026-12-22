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


import java.util.Collection;
import java.util.Set;
import java.util.TreeSet;
import com.kingsrook.qbits.authentik.policy.PolicyRules;


/*******************************************************************************
 ** THE rule that turns what is known about a user's policies, and every source of
 ** permissions, into one session permission set. Sign-in, automated sessions and
 ** the refreshing mapper all call compute(), so they cannot disagree.
 **
 ** - VOID (an invalid document, or a group or parent missing from the graph or
 **   mirror): only the bootstrap identity permissions (break-glass). The floors,
 **   the host source and the session's earlier permissions are cleared, even
 **   while the cut-over guard blocks.
 ** - UNAVAILABLE (the graph or mirror cannot be read and there is no claim, so
 **   no Deny can be known): the explicitly configured outage fallbacks (static
 **   group permissions) minus any Deny already known, plus bootstrap. The host
 **   source, the session's earlier permissions and any directory grants are
 **   withheld.
 ** - KNOWN: bootstrap, plus the static floor, plus the policies' grants while the
 **   policies are enforced (or the host source while the guard blocks), plus the
 **   session's earlier permissions, all minus every Deny. A Deny only removes
 **   access, so the guard's BLOCKED state never switches it off.
 *******************************************************************************/
public final class SessionPermissionRules
{
   /*******************************************************************************
    ** What is known about the user's policies.
    *******************************************************************************/
   public enum Knowledge
   {
      /** Rules were read; denials are valid. */
      KNOWN,
      /** A policy is invalid, or a group or parent is missing. */
      VOID,
      /** The policies could not be read at all. */
      UNAVAILABLE
   }



   /*******************************************************************************
    ** Utility class.
    *******************************************************************************/
   private SessionPermissionRules()
   {
   }



   /*******************************************************************************
    ** The session permissions.
    **
    ** @param knowledge     what is known about the policies
    ** @param denials       the valid Deny rules (ignored unless KNOWN or UNAVAILABLE with a claim)
    ** @param enforced      whether policies are enforced (the guard is not blocking)
    ** @param bootstrap     bootstrap identity permissions (break-glass, never subtracted)
    ** @param staticFloor   the explicitly configured static group permissions
    ** @param host          the host permission source's grants (used only while blocked)
    ** @param policyGrants  what the policies (and the mirror's directory grants) grant
    ** @param existing      permissions already on the session
    *******************************************************************************/
   public static Set<String> compute(Knowledge knowledge, PolicyRules denials, boolean enforced, Collection<String> bootstrap, Collection<String> staticFloor,
      Collection<String> host, Collection<String> policyGrants, Collection<String> existing)
   {
      Set<String> rs = new TreeSet<>(bootstrap);
      if(knowledge == Knowledge.VOID)
      {
         return (rs);
      }
      PolicyRules rules = denials == null ? PolicyRules.EMPTY : denials;
      add(rs, staticFloor, rules);
      if(knowledge == Knowledge.UNAVAILABLE)
      {
         return (rs);
      }
      add(rs, enforced ? policyGrants : host, rules);
      add(rs, existing, rules);
      return (rs);
   }



   /*******************************************************************************
    ** Add the names no Deny covers.
    *******************************************************************************/
   private static void add(Set<String> target, Collection<String> names, PolicyRules rules)
   {
      if(names == null)
      {
         return;
      }
      for(String name : names)
      {
         if(!rules.denies(name))
         {
            target.add(name);
         }
      }
   }
}
