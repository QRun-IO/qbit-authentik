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


import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.function.Supplier;
import com.kingsrook.qbits.authentik.security.IdentityPermission;
import com.kingsrook.qqq.backend.core.model.metadata.QBackendMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.model.metadata.dashboard.QWidgetMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.fields.QFieldMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.fields.QFieldType;
import com.kingsrook.qqq.backend.core.model.metadata.layout.QAppMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.permissions.PermissionLevel;
import com.kingsrook.qqq.backend.core.model.metadata.permissions.QPermissionRules;
import com.kingsrook.qqq.backend.core.model.metadata.processes.QProcessMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.tables.QTableMetaData;
import com.kingsrook.qqq.backend.core.model.session.QSession;
import com.kingsrook.qqq.backend.core.modules.backend.implementations.memory.MemoryBackendModule;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static com.kingsrook.qbits.authentik.policy.PolicyParserTest.document;
import static com.kingsrook.qbits.authentik.policy.PolicyParserTest.statement;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;


/*******************************************************************************
 ** What one policy resolution costs. QQQ runs a host's authentication
 ** customizer on every request of a session, so the work of turning a policy
 ** claim into permissions must not grow with the number of permissions the
 ** policy names. These tests count that work: the live permission universe is
 ** built ONCE per resolution, whatever the policy holds, and the memory one
 ** resolution allocates stays flat. They also pin that reading the universe once
 ** grants exactly what expanding each term against its own reading grants.
 **
 ** The counter is a registered host-name function: the qbit calls every one of
 ** them each time it builds the live universe (PolicyPermissions.allPermissions).
 *******************************************************************************/
class PolicyResolutionCostTest
{
   private static final PolicyFormat FORMAT = PolicyFormat.DEFAULT;

   private static final int HOST_NAMES = 40;

   private final AtomicInteger universes = new AtomicInteger();

   private final Function<QInstance, Collection<String>> counter = qInstance ->
   {
      universes.incrementAndGet();
      List<String> names = new ArrayList<>();
      for(int i = 0; i < HOST_NAMES; i++)
      {
         names.add("svc.action" + i);
      }
      return (names);
   };



   /*******************************************************************************
    ** Count every build of the live universe.
    *******************************************************************************/
   @BeforeEach
   void countUniverses()
   {
      PolicyPermissions.clearRegisteredHostPermissions();
      PolicyPermissions.registerHostPermissions(counter);
      universes.set(0);
   }



   /*******************************************************************************
    ** Leave no host-name function behind for other tests.
    *******************************************************************************/
   @AfterEach
   void forgetCounter()
   {
      PolicyPermissions.clearRegisteredHostPermissions();
   }



   /*******************************************************************************
    ** An instance about the size of a real host: 200 tables, 1,000 hidden record
    ** actions, 200 widgets and 20 apps, all protected.
    *******************************************************************************/
   private static QInstance largeInstance()
   {
      QInstance instance = new QInstance();
      instance.addBackend(new QBackendMetaData().withName("memory").withBackendType(MemoryBackendModule.class));
      List<QAppMetaData> apps = new ArrayList<>();
      for(int a = 0; a < 20; a++)
      {
         apps.add(new QAppMetaData().withName("app" + a).withLabel("App " + a).withSortOrder(a).withPermissionRules(rules(PermissionLevel.HAS_ACCESS_PERMISSION)));
      }
      for(int t = 0; t < 200; t++)
      {
         QTableMetaData table = new QTableMetaData().withName("svc" + (t % 20) + "_table" + t).withLabel("Table " + t).withBackendName("memory").withPrimaryKeyField("id")
            .withField(new QFieldMetaData("id", QFieldType.INTEGER)).withPermissionRules(rules(PermissionLevel.READ_INSERT_EDIT_DELETE_PERMISSIONS));
         instance.addTable(table);
         apps.get(t % 20).withChild(table);
      }
      for(int p = 0; p < 1000; p++)
      {
         int t = p % 200;
         instance.addProcess(new QProcessMetaData().withName("svc" + (t % 20) + "_table" + t + "Action" + p).withLabel("Action " + p).withTableName("svc" + (t % 20) + "_table" + t)
            .withIsHidden(true).withPermissionRules(rules(PermissionLevel.HAS_ACCESS_PERMISSION)));
      }
      for(int w = 0; w < 200; w++)
      {
         instance.addWidget(new QWidgetMetaData().withName("widget" + w).withLabel("Widget " + w).withPermissionRules(rules(PermissionLevel.HAS_ACCESS_PERMISSION)));
      }
      apps.forEach(instance::addApp);
      return (instance);
   }



   /*******************************************************************************
    ** Permission rules of a level.
    *******************************************************************************/
   private static QPermissionRules rules(PermissionLevel level)
   {
      return (new QPermissionRules().withLevel(level));
   }



   /*******************************************************************************
    ** A role of this many named permissions (host names the counter declares), as
    ** the claims of a token.
    *******************************************************************************/
   private static JSONObject namedRole(int count)
   {
      JSONArray names = new JSONArray();
      for(int i = 0; i < count; i++)
      {
         names.put("svc.action" + i);
      }
      return (claims(document(new JSONObject().put("Effect", "Allow").put("Permission", names))));
   }



   /*******************************************************************************
    ** Token claims carrying one policy document.
    *******************************************************************************/
   private static JSONObject claims(JSONObject policy)
   {
      return (new JSONObject().put("email", "a@example.test").put(FORMAT.claim(), policy));
   }



   /*******************************************************************************
    ** A named-permission statement.
    *******************************************************************************/
   private static JSONObject named(String effect, String... names)
   {
      return (new JSONObject().put("Effect", effect).put("Permission", new JSONArray(List.of(names))));
   }



   /*******************************************************************************
    ** How many times the live universe was built by this work.
    *******************************************************************************/
   private int universesBuiltBy(Runnable work)
   {
      universes.set(0);
      work.run();
      return (universes.get());
   }



   /*******************************************************************************
    ** The reported defect: a role of nine named permissions built nine universes
    ** on every request. Every entry point a host customizer can call builds one,
    ** for one name or thirty.
    *******************************************************************************/
   @Test
   void oneUniversePerResolutionWhateverTheNumberOfNamedPermissions()
   {
      QInstance instance = largeInstance();
      for(int count : new int[] { 1, 9, 30 })
      {
         JSONObject claims = namedRole(count);

         assertThat(universesBuiltBy(() -> assertThat(PolicyPermissions.resultFromClaims(claims, FORMAT, PolicyCatalog.of(instance)).granted()).hasSize(count)))
            .as("resultFromClaims, %s named permissions", count).isEqualTo(1);

         assertThat(universesBuiltBy(() -> assertThat(deprecatedFromClaims(claims, instance)).hasSize(count)))
            .as("fromClaims, %s named permissions", count).isEqualTo(1);

         assertThat(universesBuiltBy(() ->
         {
            QSession session = new QSession();
            new AuthentikPolicyClaimMapper().customizeSession(instance, session, Map.of(PolicyPermissions.ID_TOKEN_CONTEXT_KEY, claims));
            assertThat(session.getPermissions()).hasSize(count);
         })).as("AuthentikPolicyClaimMapper, %s named permissions", count).isEqualTo(1);
      }
   }



   /*******************************************************************************
    ** The deprecated plain-set read, still used by hosts.
    *******************************************************************************/
   @SuppressWarnings("deprecation")
   private static Set<String> deprecatedFromClaims(JSONObject claims, QInstance instance)
   {
      return (PolicyPermissions.fromClaims(claims, FORMAT, PolicyCatalog.of(instance)));
   }



   /*******************************************************************************
    ** Every kind of term together (exact resources, a prefix, named permissions,
    ** a Deny) is still one universe; a void or absent claim needs none.
    *******************************************************************************/
   @Test
   void mixedTermsReadOneUniverseAndVoidOrAbsentClaimsReadNone()
   {
      QInstance  instance = largeInstance();
      JSONObject mixed    = claims(document(
         statement("Allow", List.of("read", "edit"), List.of("svc1_table1", "svc2_table2", "svc3_table3")),
         statement("Allow", List.of("read"), List.of("svc4_*")),
         named("Allow", "svc.action1", "svc.action2", "svc.action3", "not.declared"),
         statement("Deny", List.of("edit"), List.of("svc2_table2")),
         named("Deny", "svc.action3")));

      PolicyResult[] result = new PolicyResult[1];
      assertThat(universesBuiltBy(() -> result[0] = PolicyPermissions.resultFromClaims(mixed, FORMAT, PolicyCatalog.of(instance)))).isEqualTo(1);
      assertThat(result[0].granted()).contains("svc1_table1.read", "svc1_table1.edit", "svc2_table2.read", "svc4_table4.read", "svc4_table24.read", "svc.action1", "svc.action2")
         .doesNotContain("svc2_table2.edit", "svc.action3", "not.declared", "svc4_table4.edit");

      JSONObject voided = claims(new JSONObject().put("PolicySpec", "not-the-format"));
      assertThat(universesBuiltBy(() -> assertThat(PolicyPermissions.resultFromClaims(voided, FORMAT, PolicyCatalog.of(instance)).isVoid()).isTrue())).isZero();

      JSONObject absent = new JSONObject().put("email", "a@example.test");
      assertThat(universesBuiltBy(() -> assertThat(PolicyPermissions.resultFromClaims(absent, FORMAT, PolicyCatalog.of(instance)).isAbsent()).isTrue())).isZero();
   }



   /*******************************************************************************
    ** The rule set itself reads whatever universe it is given once per call:
    ** allowed, resolve and withheld, however many terms there are.
    *******************************************************************************/
   @Test
   void rulesReadTheUniverseOncePerCall()
   {
      Set<String>    names = new TreeSet<>(List.of("a_one.read", "a_one.edit", "a_two.read", "b_one.read", "svc.x", "svc.y", "svc.z"));
      AtomicInteger  reads = new AtomicInteger();
      PolicyUniverse universe = () ->
      {
         reads.incrementAndGet();
         return (new TreeSet<>(names));
      };
      PolicyRules rules = PolicyParser.parse(document(
         statement("Allow", List.of("read", "edit"), List.of("a_one", "a_two", "b_one")),
         statement("Allow", List.of("read"), List.of("a_*")),
         named("Allow", "svc.x", "svc.y", "svc.z"),
         named("Deny", "svc.z")), FORMAT);
      assertThat(rules.allowTerms()).hasSizeGreaterThan(8);

      assertThat(rules.allowed(universe)).containsExactly("a_one.edit", "a_one.read", "a_two.read", "b_one.read", "svc.x", "svc.y", "svc.z");
      assertThat(reads.getAndSet(0)).as("allowed").isEqualTo(1);

      assertThat(rules.resolve(universe)).containsExactly("a_one.edit", "a_one.read", "a_two.read", "b_one.read", "svc.x", "svc.y");
      assertThat(reads.getAndSet(0)).as("resolve").isEqualTo(1);

      assertThat(rules.withheld(universe)).containsExactly("svc.z");
      assertThat(reads.getAndSet(0)).as("withheld").isEqualTo(1);

      assertThat(PolicyRules.voided("bad").resolve(universe)).isEmpty();
      assertThat(PolicyRules.EMPTY.resolve(universe)).isEmpty();
      assertThat(reads.get()).as("void and empty rules need no universe").isZero();
   }



   /*******************************************************************************
    ** The editor's save-time checks (every named permission, prefix and Deny must
    ** match something) read the universe once for the whole document.
    *******************************************************************************/
   @Test
   void saveTimeChecksReadTheUniverseOnce() throws Exception
   {
      Set<String>    names = new TreeSet<>(List.of("a_one.read", "a_one.edit", "a_two.read", "svc.x", "svc.y"));
      AtomicInteger  reads = new AtomicInteger();
      PolicyUniverse universe = () ->
      {
         reads.incrementAndGet();
         return (names);
      };
      JSONObject valid = document(statement("Allow", List.of("read"), List.of("a_*")), named("Allow", "svc.x", "svc.y"),
         statement("Deny", List.of("edit"), List.of("a_one")), statement("Deny", List.of("*"), List.of("a_*")));
      PolicyParser.parseForSave(valid, FORMAT, PolicyCatalog.ofPermissionNames(names), universe);
      assertThat(reads.getAndSet(0)).isEqualTo(1);

      JSONObject mistyped = document(named("Allow", "svc.x", "svc.mistyped"));
      assertThatThrownBy(() -> PolicyParser.parseForSave(mistyped, FORMAT, PolicyCatalog.ofPermissionNames(names), universe))
         .isInstanceOf(PolicyParseException.class).hasMessageContaining("svc.mistyped");
      assertThat(reads.get()).isEqualTo(1);
   }



   /*******************************************************************************
    ** The one-resolution universe: nothing is read before the first use, the
    ** source is read once, and the names it hands out cannot be changed (no term
    ** can alter what a later term sees).
    *******************************************************************************/
   @Test
   void theUniverseOfOneResolutionIsReadLazilyOnceAndIsReadOnly()
   {
      AtomicInteger  reads  = new AtomicInteger();
      PolicyUniverse sorted = PolicyUniverse.once(() ->
      {
         reads.incrementAndGet();
         return (new TreeSet<>(List.of("b.read", "a.read")));
      });
      assertThat(reads.get()).isZero();
      assertThat(sorted.names()).containsExactly("a.read", "b.read");
      assertThat(sorted.names()).isSameAs(sorted.names());
      assertThat(reads.get()).isEqualTo(1);
      assertThatThrownBy(() -> sorted.names().add("c.read")).isInstanceOf(UnsupportedOperationException.class);

      PolicyUniverse unsorted = PolicyUniverse.once(() -> Set.of("a.read"));
      assertThat(unsorted.names()).containsExactly("a.read");
      assertThatThrownBy(() -> unsorted.names().clear()).isInstanceOf(UnsupportedOperationException.class);

      assertThat(PolicyUniverse.once(sorted).names()).containsExactly("a.read", "b.read");
      assertThat(reads.get()).isEqualTo(1);
   }



   /*******************************************************************************
    ** Reading the universe once changes nothing a policy grants: for documents of
    ** every shape, on the large instance, resolve() gives exactly the union of each
    ** Allow term expanded against its own fresh reading of the live universe, minus
    ** the Deny terms (how resolution worked before it read the universe once).
    *******************************************************************************/
   @Test
   void oneReadingGrantsExactlyWhatAReadingPerTermGrants()
   {
      QInstance      instance = largeInstance();
      PolicyCatalog  catalog  = PolicyCatalog.of(instance);
      PolicyUniverse live     = PolicyPermissions.universe(instance, Set.of());
      List<JSONObject> documents = List.of(
         document(statement("Allow", List.of("*"), List.of("*"))),
         document(statement("Allow", List.of("*"), List.of("*")), statement("Deny", List.of("*"), List.of("svc3_*")), named("Deny", "svc.action7")),
         document(named("Allow", "svc.action0", "svc.action1", "svc.action2", "svc.action3", "svc.action4", "svc.action5", "svc.action6", "svc.action7", "svc.action8")),
         document(statement("Allow", List.of("read", "insert", "edit", "delete"), List.of("svc1_table1", "svc2_table2", "noSuchTable"))),
         document(statement("Allow", List.of("read"), List.of("svc5_*", "svc6_*")), statement("Deny", List.of("read"), List.of("svc5_table5"))),
         document(statement("Allow", List.of("hasAccess"), List.of("app3", "widget17", "svc0_table0Action0")), named("Allow", "not.declared")),
         document(named("Deny", "svc.action1")),
         document());

      for(JSONObject document : documents)
      {
         PolicyRules rules = PolicyParser.parse(document, FORMAT, catalog);
         assertThat(rules.isVoid()).isFalse();

         Set<String> perTerm = new TreeSet<>();
         for(PolicyTerm term : rules.allowTerms())
         {
            perTerm.addAll(term.expand(live));
         }
         perTerm.removeIf(rules::denies);

         assertThat(rules.resolve(live)).as(document.toString()).isEqualTo(perTerm);
         assertThat(PolicyPermissions.resultFromClaims(claims(document), FORMAT, catalog).granted()).as(document.toString()).isEqualTo(perTerm);
      }
      assertThat(PolicyRules.allowing(List.of("svc.action0")).resolve(live)).containsExactly("svc.action0");
   }



   /*******************************************************************************
    ** The live universe itself is unchanged by keeping the catalog's names: the
    ** catalog's available names, its grantable names, the host names and the
    ** identity names, and a later instance change is visible on the next call.
    *******************************************************************************/
   @Test
   void theLiveUniverseHoldsTheSameNamesAndStillFollowsTheInstance()
   {
      QInstance     instance = largeInstance();
      PolicyCatalog catalog  = PolicyCatalog.of(instance);
      Set<String>   expected = new TreeSet<>(catalog.availableNames());
      expected.addAll(catalog.permissionNames());
      for(int i = 0; i < HOST_NAMES; i++)
      {
         expected.add("svc.action" + i);
      }
      for(IdentityPermission permission : IdentityPermission.values())
      {
         expected.add(permission.getSessionPermission());
      }
      expected.add("extra.name");
      assertThat(PolicyPermissions.allPermissions(instance, List.of("extra.name", PolicyPermissions.FULL_ACCESS))).isEqualTo(expected);

      Set<String> names = catalog.permissionNames();
      names.clear();
      assertThat(catalog.permissionNames()).as("permissionNames() is the caller's own copy").isNotEmpty();

      instance.addProcess(new QProcessMetaData().withName("addedLater").withPermissionRules(rules(PermissionLevel.HAS_ACCESS_PERMISSION)));
      assertThat(PolicyPermissions.allPermissions(instance, Set.of())).contains("addedLater.hasAccess");
      assertThat(PolicyPermissions.resultFromClaims(claims(document(statement("Allow", List.of("hasAccess"), List.of("addedLater")))), FORMAT, PolicyCatalog.of(instance)).granted())
         .containsExactly("addedLater.hasAccess");
   }



   /*******************************************************************************
    ** An allocation budget for one resolution on the large instance: it does not
    ** grow with the number of named permissions (thirty names cost about what one
    ** costs), and it stays under 2 MB. Before the universe was read once, nine
    ** names allocated about 8 MB and thirty about 25 MB on this instance; now
    ** about 0.15 MB whatever the count. The bounds leave room for differences
    ** between JVMs; they catch a return to one universe per term.
    *******************************************************************************/
   @Test
   void theMemoryOneResolutionAllocatesDoesNotGrowWithTheNumberOfNamedPermissions()
   {
      assumeTrue(ManagementFactory.getThreadMXBean() instanceof com.sun.management.ThreadMXBean bean && bean.isThreadAllocatedMemorySupported(), "needs per-thread allocation counts");
      QInstance  instance = largeInstance();
      JSONObject one      = namedRole(1);
      JSONObject thirty   = namedRole(30);

      long allocatedForOne    = medianAllocatedBytes(() -> PolicyPermissions.resultFromClaims(one, FORMAT, PolicyCatalog.of(instance)));
      long allocatedForThirty = medianAllocatedBytes(() -> PolicyPermissions.resultFromClaims(thirty, FORMAT, PolicyCatalog.of(instance)));

      assertThat(allocatedForThirty).as("thirty named permissions against one (%s bytes)", allocatedForOne).isLessThan(3 * allocatedForOne);
      assertThat(allocatedForThirty).as("bytes allocated by one resolution of thirty named permissions").isLessThan(2L * 1024 * 1024);
   }



   /*******************************************************************************
    ** The median number of bytes this thread allocates for one run of the work,
    ** after the work has run enough to be compiled.
    *******************************************************************************/
   private static long medianAllocatedBytes(Supplier<Object> work)
   {
      com.sun.management.ThreadMXBean bean   = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
      long                            thread = Thread.currentThread().threadId();
      for(int i = 0; i < 200; i++)
      {
         assertThat(work.get()).isNotNull();
      }
      long[] allocated = new long[21];
      for(int i = 0; i < allocated.length; i++)
      {
         long   before = bean.getThreadAllocatedBytes(thread);
         Object result = work.get();
         allocated[i] = bean.getThreadAllocatedBytes(thread) - before;
         assertThat(result).isNotNull();
      }
      Arrays.sort(allocated);
      return (allocated[allocated.length / 2]);
   }
}
