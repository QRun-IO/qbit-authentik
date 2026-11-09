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
         int dot = permission == null ? -1 : permission.lastIndexOf('.');
         return (dot > 0 && permission.substring(0, dot).equals(base));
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
         int dot = permission == null ? -1 : permission.lastIndexOf('.');
         if(dot <= 0)
         {
            return (false);
         }
         String base = permission.substring(0, dot);
         return (base.startsWith(prefix) && base.indexOf('.') < 0 && (action == null || action.equals(permission.substring(dot + 1))));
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
            if(matches(name))
            {
               rs.add(name);
            }
         }
         return (rs);
      }
   }

}
