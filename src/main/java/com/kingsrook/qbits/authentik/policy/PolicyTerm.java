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


import java.util.Set;


/*******************************************************************************
 ** One symbolic term of a parsed policy. A term is NOT a permission name: it
 ** can only be turned into permissions through PolicyRules, which applies Deny
 ** across all terms. Allow terms expand against a PolicyUniverse; Deny terms
 ** are predicates over permission names, so a Deny is at least as broad as
 ** what it names whether or not the name exists in the universe.
 *******************************************************************************/
public sealed interface PolicyTerm
{

   /*******************************************************************************
    ** The resource a permission name belongs to: the text before its final dot up
    ** to the first dot ("billing_audit" for "billing_audit.export.run"), or null
    ** for a name with no action. A Deny of a wildcard or named resource covers the
    ** dotted host names it owns, which an Allow of the same resource never grants.
    *******************************************************************************/
   static String ownerOf(String permission)
   {
      int dot = permission == null ? -1 : permission.lastIndexOf('.');
      if(dot <= 0)
      {
         return (null);
      }
      int first = permission.indexOf('.');
      return (permission.substring(0, first));
   }


   /*******************************************************************************
    ** Whether this term covers the permission name (the Deny test).
    *******************************************************************************/
   boolean matches(String permission);



   /*******************************************************************************
    ** The permission names this term grants (the Allow expansion).
    *******************************************************************************/
   Set<String> expand(PolicyUniverse universe);



   /*******************************************************************************
    ** An exact permission name: "billing_invoice.read", "cdn.purge". It grants
 ** only when the universe has it (an action a resource does not have is
 ** silently dropped); as a Deny it matches by name, universe or not.
    *******************************************************************************/
   record Exact(String name) implements PolicyTerm
   {
      /*******************************************************************************
       ** {@inheritDoc}
       *******************************************************************************/
      @Override
      public boolean matches(String permission)
      {
         return (name.equals(permission));
      }



      /*******************************************************************************
       ** {@inheritDoc}
       *******************************************************************************/
      @Override
      public Set<String> expand(PolicyUniverse universe)
      {
         return (universe.names().contains(name) ? Set.of(name) : Set.of());
      }
   }



   /*******************************************************************************
    ** Every permission that exists (Resource "*"). As Deny, every name.
    *******************************************************************************/
   record Everything() implements PolicyTerm
   {
      /*******************************************************************************
       ** {@inheritDoc}
       *******************************************************************************/
      @Override
      public boolean matches(String permission)
      {
         return (true);
      }



      /*******************************************************************************
       ** {@inheritDoc}
       *******************************************************************************/
      @Override
      public Set<String> expand(PolicyUniverse universe)
      {
         return (universe.names());
      }
   }



   /*******************************************************************************
    ** Every action of one named resource, features included (Deny "*" on a
    ** named resource). Never an Allow term.
    *******************************************************************************/
   record Base(String base) implements PolicyTerm
   {
      /*******************************************************************************
       ** {@inheritDoc}
       *******************************************************************************/
      @Override
      public boolean matches(String permission)
      {
         String owner = ownerOf(permission);
         return (owner != null && owner.equals(base));
      }



      /*******************************************************************************
       ** {@inheritDoc}
       *******************************************************************************/
      @Override
      public Set<String> expand(PolicyUniverse universe)
      {
         return (Set.of());
      }
   }



   /*******************************************************************************
    ** A prefix resource ("utils_" for "utils_*") with one action, or every
    ** action when action is null (Deny "*"). Matches names whose base (the
    ** text before the last dot) starts with the prefix and has no dot.
    *******************************************************************************/
   record Prefix(String prefix, String action) implements PolicyTerm
   {
      /*******************************************************************************
       ** {@inheritDoc}
       *******************************************************************************/
      @Override
      public boolean matches(String permission)
      {
         String owner = ownerOf(permission);
         return (owner != null && owner.startsWith(prefix) && actionMatches(permission));
      }



      /*******************************************************************************
       ** Whether the Allow expansion grants this name: the base (the text before
       ** the final dot) starts with the prefix and has no dot itself.
       *******************************************************************************/
      boolean grants(String permission)
      {
         int dot = permission == null ? -1 : permission.lastIndexOf('.');
         if(dot <= 0)
         {
            return (false);
         }
         String base = permission.substring(0, dot);
         return (base.startsWith(prefix) && base.indexOf('.') < 0 && actionMatches(permission));
      }



      /*******************************************************************************
       ** Whether the name's final segment is this term's action (or any action).
       *******************************************************************************/
      private boolean actionMatches(String permission)
      {
         return (action == null || action.equals(permission.substring(permission.lastIndexOf('.') + 1)));
      }



      /*******************************************************************************
       ** {@inheritDoc}
       *******************************************************************************/
      @Override
      public Set<String> expand(PolicyUniverse universe)
      {
         Set<String> rs = new java.util.TreeSet<>();
         for(String name : universe.names())
         {
            if(grants(name))
            {
               rs.add(name);
            }
         }
         return (rs);
      }
   }

}
