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


import java.util.List;
import java.util.Set;
import com.kingsrook.qbits.authentik.permissions.SessionPermissionRules.Knowledge;
import com.kingsrook.qbits.authentik.policy.PolicyRules;
import com.kingsrook.qbits.authentik.policy.PolicyTerm;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;


/*******************************************************************************
 ** The one rule every sign-in path uses.
 *******************************************************************************/
class SessionPermissionRulesTest
{
   private static final PolicyRules DENY = PolicyRules.of(Set.of(), Set.of(new PolicyTerm.Exact("denied.x")));
   private static final List<String> BOOT = List.of("boot.a");
   private static final List<String> STATIC = List.of("static.keep", "denied.x");
   private static final List<String> HOST = List.of("host.keep", "denied.x");
   private static final List<String> POLICY = List.of("policy.keep", "denied.x");
   private static final List<String> EXISTING = List.of("existing.keep", "denied.x");



   /*******************************************************************************
    ** VOID leaves only break-glass, enforced or blocked.
    *******************************************************************************/
   @Test
   void voidLeavesOnlyBootstrapEvenWhileBlocked()
   {
      for(boolean enforced : List.of(true, false))
      {
         assertThat(SessionPermissionRules.compute(Knowledge.VOID, PolicyRules.EMPTY, enforced, BOOT, STATIC, HOST, POLICY, EXISTING)).containsExactly("boot.a");
      }
   }



   /*******************************************************************************
    ** UNAVAILABLE keeps the configured outage fallbacks (minus a known Deny) and
    ** withholds the host source, the policies' grants and the earlier permissions.
    *******************************************************************************/
   @Test
   void unavailableKeepsOnlyOutageFallbacks()
   {
      for(boolean enforced : List.of(true, false))
      {
         assertThat(SessionPermissionRules.compute(Knowledge.UNAVAILABLE, PolicyRules.EMPTY, enforced, BOOT, STATIC, HOST, POLICY, EXISTING))
            .containsExactlyInAnyOrder("boot.a", "static.keep", "denied.x");
         assertThat(SessionPermissionRules.compute(Knowledge.UNAVAILABLE, DENY, enforced, BOOT, STATIC, HOST, POLICY, EXISTING))
            .containsExactlyInAnyOrder("boot.a", "static.keep");
      }
   }



   /*******************************************************************************
    ** KNOWN applies the Deny to every source, in both guard states; bootstrap is
    ** never subtracted.
    *******************************************************************************/
   @Test
   void knownAppliesDenyToEverySource()
   {
      assertThat(SessionPermissionRules.compute(Knowledge.KNOWN, DENY, true, BOOT, STATIC, HOST, POLICY, EXISTING))
         .containsExactlyInAnyOrder("boot.a", "static.keep", "policy.keep", "existing.keep");
      assertThat(SessionPermissionRules.compute(Knowledge.KNOWN, DENY, false, BOOT, STATIC, HOST, POLICY, EXISTING))
         .containsExactlyInAnyOrder("boot.a", "static.keep", "host.keep", "existing.keep");
      PolicyRules denyBoot = PolicyRules.of(Set.of(), Set.of(new PolicyTerm.Exact("boot.a")));
      assertThat(SessionPermissionRules.compute(Knowledge.KNOWN, denyBoot, true, BOOT, STATIC, HOST, POLICY, EXISTING)).contains("boot.a");
   }
}
