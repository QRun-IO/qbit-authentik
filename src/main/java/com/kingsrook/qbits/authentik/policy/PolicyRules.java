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


import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;


/*******************************************************************************
 ** The typed result of parsing policy documents: Allow terms and Deny terms,
 ** or VOID when any document was invalid. There is no way to read these as a
 ** plain set of permission names: the only ways to get permissions are
 ** resolve() (Allow minus Deny, against a universe) and, for tests and
 ** documents known to be plain, exactGrants(), which refuses to answer when a
 ** Deny or a symbolic term is present.
 **
 ** The rules of docs/POLICY-FORMAT.md: result = union(Allow expansions) minus
 ** union(Deny expansions); a Deny anywhere wins; no ordering. Merging rules
 ** (several groups, several documents) voids the lot when any one is void.
 *******************************************************************************/
public final class PolicyRules
{
   /** Nothing allowed, nothing denied, valid. */
   public static final PolicyRules EMPTY = new PolicyRules(Set.of(), Set.of(), null);

   private final Set<PolicyTerm> allow;
   private final Set<PolicyTerm> deny;
   private final String          voidReason;



   /*******************************************************************************
    ** Constructor. Full access makes every other Allow redundant.
    *******************************************************************************/
   private PolicyRules(Set<PolicyTerm> allow, Set<PolicyTerm> deny, String voidReason)
   {
      this.voidReason = voidReason;
      this.deny = Set.copyOf(deny);
      this.allow = allow.contains(new PolicyTerm.Everything()) ? Set.of(new PolicyTerm.Everything()) : Set.copyOf(allow);
   }



   /*******************************************************************************
    ** Rules from terms.
    *******************************************************************************/
   public static PolicyRules of(Collection<PolicyTerm> allow, Collection<PolicyTerm> deny)
   {
      return (new PolicyRules(new LinkedHashSet<>(allow), new LinkedHashSet<>(deny), null));
   }



   /*******************************************************************************
    ** Allow exactly these permission names (and full access when the set holds
    ** the internal FULL_ACCESS marker). The one bridge from plain name sets,
    ** used to generate documents; it never carries a Deny.
    *******************************************************************************/
   public static PolicyRules allowing(Collection<String> names)
   {
      Set<PolicyTerm> allow = new LinkedHashSet<>();
      for(String name : names)
      {
         allow.add(PolicyPermissions.FULL_ACCESS.equals(name) ? new PolicyTerm.Everything() : new PolicyTerm.Exact(name));
      }
      return (new PolicyRules(allow, Set.of(), null));
   }



   /*******************************************************************************
    ** Rules that grant nothing and void every set they are merged into.
    *******************************************************************************/
   public static PolicyRules voided(String reason)
   {
      return (new PolicyRules(Set.of(), Set.of(), reason == null || reason.isBlank() ? "invalid policy" : reason));
   }



   /*******************************************************************************
    ** Merge the rules of every document of one user. ONE void member voids the
    ** result: dropping only a bad group could drop a Deny while the other
    ** groups' Allow statements survive.
    *******************************************************************************/
   public static PolicyRules merge(Collection<PolicyRules> all)
   {
      Set<PolicyTerm> allow = new LinkedHashSet<>();
      Set<PolicyTerm> deny  = new LinkedHashSet<>();
      for(PolicyRules rules : all)
      {
         if(rules.isVoid())
         {
            return (voided(rules.voidReason));
         }
         allow.addAll(rules.allow);
         deny.addAll(rules.deny);
      }
      return (new PolicyRules(allow, deny, null));
   }



   /*******************************************************************************
    ** Whether a document was invalid (the user gets nothing).
    *******************************************************************************/
   public boolean isVoid()
   {
      return (voidReason != null);
   }



   /*******************************************************************************
    ** Why the rules are void, or null.
    *******************************************************************************/
   public String voidReason()
   {
      return (voidReason);
   }



   /*******************************************************************************
    ** Whether no Allow and no Deny term exists.
    *******************************************************************************/
   public boolean isEmpty()
   {
      return (allow.isEmpty() && deny.isEmpty());
   }



   /*******************************************************************************
    ** Whether the Allow side is full access (all current and future resources).
    *******************************************************************************/
   public boolean hasFullAccess()
   {
      return (allow.contains(new PolicyTerm.Everything()));
   }



   /*******************************************************************************
    ** Whether any Deny term exists.
    *******************************************************************************/
   public boolean hasDeny()
   {
      return (!deny.isEmpty());
   }



   /*******************************************************************************
    ** The Allow terms.
    *******************************************************************************/
   public Set<PolicyTerm> allowTerms()
   {
      return (allow);
   }



   /*******************************************************************************
    ** The Deny terms.
    *******************************************************************************/
   public Set<PolicyTerm> denyTerms()
   {
      return (deny);
   }



   /*******************************************************************************
    ** Only the Deny side (and the void state): what to subtract from sources
    ** that are not policy documents, such as static fallbacks.
    *******************************************************************************/
   public PolicyRules denialsOnly()
   {
      return (new PolicyRules(Set.of(), deny, voidReason));
   }



   /*******************************************************************************
    ** Whether a Deny term covers this permission. A void rule set denies
    ** everything (fail closed).
    *******************************************************************************/
   public boolean denies(String permission)
   {
      if(isVoid())
      {
         return (true);
      }
      for(PolicyTerm term : deny)
      {
         if(term.matches(permission))
         {
            return (true);
         }
      }
      return (false);
   }



   /*******************************************************************************
    ** The Allow expansion alone (before Deny), against the universe. Empty
    ** when void. Callers that hold other sources must still subtract denies().
    *******************************************************************************/
   public Set<String> allowed(PolicyUniverse universe)
   {
      Set<String> rs = new TreeSet<>();
      if(isVoid())
      {
         return (rs);
      }

      ////////////////////////////////////////////////////////////////////////
      // every term expands against ONE reading of the universe: a live      //
      // universe builds its names on each names() call, so reading it per   //
      // term made the cost grow with the number of terms (one catalog check //
      // and one full name set for each named permission of a role)          //
      ////////////////////////////////////////////////////////////////////////
      PolicyUniverse once = PolicyUniverse.once(universe);
      for(PolicyTerm term : allow)
      {
         rs.addAll(term.expand(once));
      }
      return (rs);
   }



   /*******************************************************************************
    ** What these rules grant: Allow expansions minus Deny coverage. Empty when
    ** void.
    *******************************************************************************/
   public Set<String> resolve(PolicyUniverse universe)
   {
      Set<String> rs = allowed(universe);
      rs.removeIf(this::denies);
      return (rs);
   }



   /*******************************************************************************
    ** The permission names the Deny side withholds: names in the universe or
    ** granted by an Allow that a Deny term covers. Removing a Deny releases
    ** these (the subset rule).
    *******************************************************************************/
   public Set<String> withheld(PolicyUniverse universe)
   {
      Set<String> rs = new TreeSet<>();
      if(isVoid())
      {
         ///////////////////////////////////////////////////////////////////////
         // an invalid document voids its members: it may have held a Deny, so //
         // making it valid (or removing it) releases everything               //
         ///////////////////////////////////////////////////////////////////////
         rs.addAll(universe.names());
         return (rs);
      }
      if(deny.isEmpty())
      {
         return (rs);
      }
      PolicyUniverse once       = PolicyUniverse.once(universe);
      Set<String>    candidates = new TreeSet<>(once.names());
      candidates.addAll(allowed(once));
      for(String name : candidates)
      {
         if(denies(name))
         {
            rs.add(name);
         }
      }
      return (rs);
   }



   /*******************************************************************************
    ** The exact permission names of rules that are plain: no Deny, no prefix,
    ** no full access. Throws rather than silently ignoring a Deny or a
    ** symbolic term, so a caller that cannot handle them fails loudly. Void
    ** rules give the empty set.
    *******************************************************************************/
   public Set<String> exactGrants()
   {
      Set<String> rs = new TreeSet<>();
      if(isVoid())
      {
         return (rs);
      }
      if(!deny.isEmpty())
      {
         throw (new IllegalStateException("The policy has a Deny; resolve() it instead of reading names"));
      }
      for(PolicyTerm term : allow)
      {
         if(!(term instanceof PolicyTerm.Exact exact))
         {
            throw (new IllegalStateException("The policy has a symbolic term; resolve() it instead of reading names"));
         }
         rs.add(exact.name());
      }
      return (rs);
   }



   /*******************************************************************************
    ** Operator-facing labels of the Deny terms, sorted ("billing_*: all
    ** actions", "billing_invoice.delete").
    *******************************************************************************/
   public List<String> denyLabels()
   {
      return (labels(deny));
   }



   /*******************************************************************************
    ** Operator-facing labels of the Allow terms, sorted.
    *******************************************************************************/
   public List<String> allowLabels()
   {
      return (labels(allow));
   }



   /*******************************************************************************
    ** Sorted labels of terms.
    *******************************************************************************/
   private static List<String> labels(Set<PolicyTerm> terms)
   {
      List<String> rs = new ArrayList<>();
      for(PolicyTerm term : terms)
      {
         if(term instanceof PolicyTerm.Exact exact)
         {
            rs.add(exact.name());
         }
         else if(term instanceof PolicyTerm.Everything)
         {
            rs.add("* (all current and future resources)");
         }
         else if(term instanceof PolicyTerm.Base base)
         {
            rs.add(base.base() + ": all actions");
         }
         else if(term instanceof PolicyTerm.Prefix prefix)
         {
            rs.add(prefix.prefix() + "*: " + (prefix.action() == null ? "all actions" : prefix.action()));
         }
      }
      rs.sort(String::compareTo);
      return (rs);
   }



   /*******************************************************************************
    ** Same terms and same void state.
    *******************************************************************************/
   @Override
   public boolean equals(Object other)
   {
      return (other instanceof PolicyRules rules && allow.equals(rules.allow) && deny.equals(rules.deny) && Objects.equals(voidReason, rules.voidReason));
   }



   /*******************************************************************************
    ** Hash of the terms.
    *******************************************************************************/
   @Override
   public int hashCode()
   {
      return (Objects.hash(allow, deny, voidReason));
   }



   /*******************************************************************************
    ** Never prints terms into logs beyond their count.
    *******************************************************************************/
   @Override
   public String toString()
   {
      return (isVoid() ? "PolicyRules[void]" : "PolicyRules[allow=" + allow.size() + ", deny=" + deny.size() + "]");
   }

}
