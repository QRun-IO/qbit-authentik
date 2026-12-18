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
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;


/*******************************************************************************
 ** The flat set of QQQ permission names that exist right now, which symbolic
 ** policy terms (full access, prefix resources) expand against. Evaluated
 ** lazily so a policy with only exact names never needs the instance.
 **
 ** This is also the test seam: the golden vectors give a fixed flat universe.
 *******************************************************************************/
@FunctionalInterface
public interface PolicyUniverse
{

   /*******************************************************************************
    ** Every permission name that exists, in session form.
    *******************************************************************************/
   Set<String> names();



   /*******************************************************************************
    ** A fixed universe.
    *******************************************************************************/
   static PolicyUniverse of(Collection<String> names)
   {
      Set<String> copy = new TreeSet<>(names);
      return (() -> copy);
   }



   /*******************************************************************************
    ** A universe that asks the given one for its names at most once, and then
    ** answers with that same read-only set. For ONE resolution: a live universe
    ** (PolicyPermissions.universe) builds its names again on every names() call,
    ** and one resolution must cost one universe however many terms it expands.
    ** Nothing is read until the first names() call. Never keep the result after
    ** the resolution, or instance changes would be hidden. Not thread-safe: a
    ** resolution runs on one thread.
    *******************************************************************************/
   static PolicyUniverse once(PolicyUniverse universe)
   {
      return (new PolicyUniverse()
      {
         private Set<String> names;



         /*******************************************************************************
          ** {@inheritDoc}
          *******************************************************************************/
         @Override
         public Set<String> names()
         {
            if(names == null)
            {
               //////////////////////////////////////////////////////////////////
               // a sorted set stays a sorted set, so a result built from the   //
               // whole universe (full access) is built in one pass             //
               //////////////////////////////////////////////////////////////////
               Set<String> read = universe.names();
               names = read instanceof SortedSet<String> sorted ? Collections.unmodifiableSortedSet(sorted) : Collections.unmodifiableSet(read);
            }
            return (names);
         }
      });
   }

}
