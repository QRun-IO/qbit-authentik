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

}
