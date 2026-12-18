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
import java.util.TreeSet;


/*******************************************************************************
 ** Test helper: the pre-1.1.0 view of plain rules (a set of names, or the
 ** FULL_ACCESS marker for full access). It throws for a Deny or a prefix, so a
 ** test that uses it cannot silently ignore one.
 *******************************************************************************/
public final class PolicyTestSupport
{
   /*******************************************************************************
    ** Utility class.
    *******************************************************************************/
   private PolicyTestSupport()
   {
   }



   /*******************************************************************************
    ** The names of plain rules; the marker alone for full access; empty for void.
    *******************************************************************************/
   public static Set<String> names(PolicyRules rules)
   {
      if(rules.hasFullAccess() && !rules.hasDeny())
      {
         return (new TreeSet<>(Set.of(PolicyPermissions.FULL_ACCESS)));
      }
      return (rules.exactGrants());
   }
}
