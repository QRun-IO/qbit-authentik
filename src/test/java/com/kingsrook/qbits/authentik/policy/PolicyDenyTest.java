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
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import com.kingsrook.qbits.authentik.permissions.EffectivePermissionResolver;
import com.kingsrook.qbits.authentik.permissions.GroupGraph;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;


/*******************************************************************************
 ** Properties of Deny, prefix resources and the universe: order independence,
 ** idempotent canonicalization that never drops a Deny, one bad group voiding
 ** the user, host names without a runtime, the catalog cache, claim shape.
 *******************************************************************************/
class PolicyDenyTest
{
   private static final PolicyFormat FORMAT   = new PolicyFormat("qqq-iam", "1.1.0", "qqq.io/policy", "qqq_policy");
   private static final Set<String>  NAMES    = Set.of("billing_invoice.hasAccess", "billing_invoice.read", "billing_invoice.insert", "billing_invoice.edit", "billing_invoice.delete",
      "billing_report.hasAccess", "utils_log.hasAccess", "utils_log.read", "utils_log.analyze", "cdn.purge", "document-generation.print");
   private static final Set<String>  HOST     = Set.of("cdn.purge", "document-generation.print");
   private static final PolicyCatalog CATALOG = PolicyCatalog.ofPermissionNames(NAMES, HOST);
   private static final PolicyUniverse UNIVERSE = PolicyUniverse.of(NAMES);



   /*******************************************************************************
    **
    *******************************************************************************/
   @AfterEach
   void cleanUp()
   {
      PolicyPermissions.clearRegisteredHostPermissions();
   }



   /*******************************************************************************
    ** One statement as JSON text.
    *******************************************************************************/
   private static JSONObject stmt(String effect, String action, String... resources)
   {
      return (new JSONObject().put("Effect", effect).put("Action", new JSONArray().put(action)).put("Resource", new JSONArray(resources)));
   }



   /*******************************************************************************
    ** A document of statements.
    *******************************************************************************/
   private static JSONObject doc(List<JSONObject> statements)
   {
      return (new JSONObject().put("PolicySpec", "qqq-iam").put("PolicyVersion", "1.1.0").put("Statement", new JSONArray(statements)));
   }



   /*******************************************************************************
    ** The statements every property below shuffles.
    *******************************************************************************/
   private static List<JSONObject> statements()
   {
      return (new ArrayList<>(List.of(
         stmt("Allow", "*", "*"),
         stmt("Deny", "*", "billing_*"),
         stmt("Deny", "read", "utils_log"),
         stmt("Allow", "read", "billing_invoice"),
         new JSONObject().put("Effect", "Deny").put("Permission", new JSONArray(List.of("cdn.purge"))),
         stmt("Deny", "*", "utils_log"))));
   }



   /*******************************************************************************
    ** Statement order, document order and splitting across groups never change
    ** the result.
    *******************************************************************************/
   @Test
   void orderDoesNotMatter() throws Exception
   {
      Set<String> expected = PolicyParser.parseStrict(doc(statements()), FORMAT, CATALOG).rules().resolve(UNIVERSE);
      assertThat(expected).containsExactlyInAnyOrder("document-generation.print");
      Random random = new Random(42);
      for(int i = 0; i < 60; i++)
      {
         List<JSONObject> shuffled = statements();
         Collections.shuffle(shuffled, random);
         int split = random.nextInt(shuffled.size() + 1);
         PolicyRules merged = PolicyRules.merge(List.of(
            PolicyParser.parseStrict(doc(shuffled.subList(0, split)), FORMAT, CATALOG).rules(),
            PolicyParser.parseStrict(doc(shuffled.subList(split, shuffled.size())), FORMAT, CATALOG).rules()));
         assertThat(merged.resolve(UNIVERSE)).isEqualTo(expected);
      }
   }



   /*******************************************************************************
    ** Canonicalizing twice equals canonicalizing once, keeps every Deny, and
    ** parses back to the same rules.
    *******************************************************************************/
   @Test
   void canonicalizationIsIdempotentAndKeepsEveryDeny() throws Exception
   {
      Random random = new Random(7);
      for(int i = 0; i < 40; i++)
      {
         List<JSONObject> shuffled = statements();
         Collections.shuffle(shuffled, random);
         JSONObject  input = doc(shuffled);
         PolicyRules rules = PolicyParser.parseStrict(input, FORMAT, CATALOG).rules();
         JSONObject  once  = PolicyGenerator.canonical(input, FORMAT, CATALOG);
         JSONObject  twice = PolicyGenerator.canonical(once, FORMAT, CATALOG);
         assertThat(PolicyGenerator.toCompact(twice)).isEqualTo(PolicyGenerator.toCompact(once));
         assertThat(PolicyParser.parseStrict(once, FORMAT, CATALOG).rules()).isEqualTo(rules);
         assertThat(rules.denyTerms()).hasSize(4);
         assertThat(PolicyGenerator.toCompact(once)).contains("\"Effect\":\"Deny\"");
      }
      JSONObject full = PolicyGenerator.canonical(doc(statements()), FORMAT, CATALOG);
      assertThat(full.getJSONArray("Statement").getJSONObject(0).getString("Effect")).as("one full-access Allow first").isEqualTo("Allow");
      assertThat(PolicyGenerator.toCompact(full)).doesNotContain("\"read\"],\"Resource\":[\"billing_invoice\"]},{\"Effect\":\"Allow\"");
      long allows = java.util.stream.IntStream.range(0, full.getJSONArray("Statement").length())
         .filter(n -> "Allow".equals(full.getJSONArray("Statement").getJSONObject(n).getString("Effect"))).count();
      assertThat(allows).as("no other Allow beside full access").isEqualTo(1);
   }



   /*******************************************************************************
    ** The typed model cannot be read as names when it holds a Deny or a symbol.
    *******************************************************************************/
   @Test
   void denyCannotBeReadAsPlainNames() throws Exception
   {
      PolicyRules rules = PolicyParser.parseStrict(doc(statements()), FORMAT, CATALOG).rules();
      assertThatThrownBy(rules::exactGrants).isInstanceOf(IllegalStateException.class);
      assertThat(PolicyRules.voided("x").exactGrants()).isEmpty();
      assertThat(PolicyRules.voided("x").denies("anything.read")).as("void denies everything").isTrue();
   }



   /*******************************************************************************
    ** One bad group among a user's groups voids all of them, Deny or not.
    *******************************************************************************/
   @Test
   void oneBadGroupVoidsTheUser()
   {
      JSONObject good = doc(List.of(stmt("Allow", "*", "billing_invoice")));
      JSONObject bad  = doc(List.of(stmt("Deny", "read", "bad name")));
      List<JSONObject> groups = List.of(
         new JSONObject().put("pk", "1").put("name", "good").put("users", new JSONArray().put(9)).put("attributes", new JSONObject().put(FORMAT.attribute(), good.toString())),
         new JSONObject().put("pk", "2").put("name", "bad").put("users", new JSONArray().put(9)).put("attributes", new JSONObject().put(FORMAT.attribute(), bad.toString())),
         new JSONObject().put("pk", "3").put("name", "other").put("users", new JSONArray().put(10)).put("attributes", new JSONObject().put(FORMAT.attribute(), good.toString())));
      GroupGraph                  graph    = GroupGraph.fromGroups(groups, FORMAT, CATALOG);
      EffectivePermissionResolver resolver = new EffectivePermissionResolver(graph, null, null, UNIVERSE);
      assertThat(resolver.resolveUser(9).sessionPermissions()).isEmpty();
      assertThat(resolver.resolveUser(9).voided()).isTrue();
      assertThat(resolver.resolveUser(10).sessionPermissions()).hasSize(5);
   }



   /*******************************************************************************
    ** A Deny in one group removes what another group grants, including grants
    ** from qqq.io/permissions and from a parent.
    *******************************************************************************/
   @Test
   void denyRemovesEveryKindOfGrant()
   {
      JSONObject allowDoc = doc(List.of(stmt("Allow", "*", "billing_*")));
      JSONObject denyDoc  = doc(List.of(stmt("Deny", "*", "billing_invoice")));
      List<JSONObject> groups = List.of(
         new JSONObject().put("pk", "p").put("name", "parent").put("users", new JSONArray()).put("attributes", new JSONObject().put(FORMAT.attribute(), allowDoc.toString())),
         new JSONObject().put("pk", "c").put("name", "child").put("users", new JSONArray().put(1)).put("parents", new JSONArray().put("p"))
            .put("attributes", new JSONObject().put("qqq.io/permissions", new JSONArray().put("utils_log.read"))),
         new JSONObject().put("pk", "d").put("name", "deny").put("users", new JSONArray().put(1)).put("attributes", new JSONObject().put(FORMAT.attribute(), denyDoc.toString()).put("qqq.io/permissions", new JSONArray().put("billing_invoice.read"))));
      GroupGraph graph = GroupGraph.fromGroups(groups, FORMAT, CATALOG);
      EffectivePermissionResolver.Resolution resolution = new EffectivePermissionResolver(graph, NAMES, null, UNIVERSE).resolveUser(1);
      assertThat(resolution.sessionPermissions()).containsExactlyInAnyOrder("billing_report.hasAccess", "utils_log.read");
      assertThat(resolution.grantedBy()).doesNotContainKey("billing_invoice.read");
   }



   /*******************************************************************************
    ** Host-declared names reach the universe with no Authentik runtime and no
    ** instance configuration, and are granted only through Permission.
    *******************************************************************************/
   @Test
   void hostNamesWorkWithoutARuntime() throws Exception
   {
      assertThat(PolicyPermissions.allPermissions(null, Set.of())).doesNotContain("email.send");
      PolicyPermissions.registerHostPermissions(instance -> List.of("email.send", "echo.use"));
      assertThat(PolicyPermissions.allPermissions(null, Set.of())).contains("email.send", "echo.use");
      assertThat(PolicyPermissions.allPermissions(new QInstance(), Set.of())).contains("email.send", "echo.use");

      PolicyUniverse live    = PolicyPermissions.universe(null, Set.of());
      JSONObject     allowed = doc(List.of(new JSONObject().put("Effect", "Allow").put("Permission", new JSONArray(List.of("email.send", "alerts.admin")))));
      assertThat(PolicyParser.parseStrict(allowed, FORMAT, CATALOG).rules().resolve(live)).as("alerts.admin is not in the universe").containsExactly("email.send");
      assertThatThrownBy(() -> PolicyParser.parseForSave(allowed, FORMAT, CATALOG, live)).hasMessageContaining("matches nothing");
   }



   /*******************************************************************************
    ** A dotted host name is never a table feature.
    *******************************************************************************/
   @Test
   void hostNamesAreNotFeatures()
   {
      PolicyCatalog catalog = PolicyCatalog.ofPermissionNames(Set.of("email.send", "email_log.read"), Set.of("email.send"));
      assertThatThrownBy(() -> PolicyParser.parseStrict(doc(List.of(stmt("Allow", "send", "email"))), FORMAT, catalog)).hasMessageContaining("unknown action");
      assertThat(catalog.hasFeature("email", "send")).isFalse();
   }



   /*******************************************************************************
    ** One merged document, as an object or as a string; an array is rejected.
    *******************************************************************************/
   @Test
   void claimIsOneMergedDocument()
   {
      JSONObject one = doc(List.of(stmt("Allow", "read", "billing_invoice")));
      PolicyRules fromObject = PolicyPermissions.rulesFromClaims(new JSONObject().put("qqq_policy", one), FORMAT, CATALOG);
      PolicyRules fromString = PolicyPermissions.rulesFromClaims(new JSONObject().put("qqq_policy", one.toString()), FORMAT, CATALOG);
      assertThat(fromObject.isVoid()).isFalse();
      assertThat(fromObject).isEqualTo(fromString);
      assertThat(PolicyPermissions.rulesFromClaims(new JSONObject().put("qqq_policy", new JSONArray().put(one).put(one)), FORMAT, CATALOG).isVoid()).isTrue();
      assertThat(PolicyPermissions.rulesFromClaims(new JSONObject().put("qqq_policy", new JSONArray().put(one).toString()), FORMAT, CATALOG).isVoid()).isTrue();
   }



   /*******************************************************************************
    ** The cached catalog and universe equal an uncached build; a metadata change
    ** is picked up; clearing the cache forces a rebuild.
    *******************************************************************************/
   @Test
   void cachedCatalogEqualsUncached()
   {
      PolicyCatalog.clearCache();
      QInstance instance = PolicyCatalogTest.instance();
      PolicyCatalog first = PolicyCatalog.of(instance);
      assertThat(PolicyCatalog.of(instance)).as("second call is a cache hit").isSameAs(first);
      PolicyCatalog uncached = PolicyCatalog.build(instance);
      assertThat(uncached).isNotSameAs(first);
      assertThat(uncached.permissionNames()).isEqualTo(first.permissionNames());
      assertThat(uncached.availableNames()).isEqualTo(first.availableNames());
      assertThat(uncached.toJson().toString()).isEqualTo(first.toJson().toString());

      Set<String> withCache = PolicyPermissions.allPermissions(instance, Set.of());
      PolicyCatalog.clearCache();
      assertThat(PolicyPermissions.allPermissions(instance, Set.of())).isEqualTo(new TreeSet<>(withCache));

      PolicyCatalog before = PolicyCatalog.of(instance);
      instance.addProcess(new com.kingsrook.qqq.backend.core.model.metadata.processes.QProcessMetaData().withName("freshProcess").withLabel("Fresh")
         .withPermissionRules(new com.kingsrook.qqq.backend.core.model.metadata.permissions.QPermissionRules()
            .withLevel(com.kingsrook.qqq.backend.core.model.metadata.permissions.PermissionLevel.HAS_ACCESS_PERMISSION)));
      assertThat(PolicyPermissions.allPermissions(instance, Set.of())).as("a new process is visible through the cache").contains("freshProcess.hasAccess");
      assertThat(PolicyCatalog.of(instance)).isNotSameAs(before);
   }



   /*******************************************************************************
    ** Save-time zero-match rules, including a Deny of a missing named resource.
    *******************************************************************************/
   @Test
   void saveRejectsZeroMatchDeny() throws Exception
   {
      assertThatThrownBy(() -> PolicyParser.parseForSave(doc(List.of(stmt("Deny", "*", "billng_invoice"))), FORMAT, CATALOG, UNIVERSE)).hasMessageContaining("matches nothing");
      assertThatThrownBy(() -> PolicyParser.parseForSave(doc(List.of(stmt("Deny", "delete", "billing_report"))), FORMAT, CATALOG, UNIVERSE)).hasMessageContaining("matches nothing");
      assertThat(PolicyParser.parseForSave(doc(List.of(stmt("Deny", "delete", "billing_invoice"))), FORMAT, CATALOG, UNIVERSE).rules().hasDeny()).isTrue();
   }


   /*******************************************************************************
    ** In-place changes (a permission rule, a feature added to the instance's
    ** feature metadata) are seen by the cache without clearing it.
    *******************************************************************************/
   @Test
   void inPlaceMetadataChangesAreSeenByTheCache()
   {
      PolicyCatalog.clearCache();
      QInstance instance = PolicyCatalogTest.instance();
      assertThat(PolicyCatalog.of(instance).get("publishPage")).isNotNull();
      instance.getProcess("publishPage").getPermissionRules().setLevel(com.kingsrook.qqq.backend.core.model.metadata.permissions.PermissionLevel.NOT_PROTECTED);
      assertThat(PolicyCatalog.of(instance).get("publishPage")).as("process rule changed in place").isNull();

      assertThat(PolicyCatalog.of(instance).get("cms_page").features()).isEmpty();
      com.kingsrook.qqq.backend.core.model.metadata.permissions.TableFeaturePermissionsMetaData.ofOrWithNew(instance)
         .withPermission(new com.kingsrook.qqq.backend.core.model.metadata.permissions.TableFeaturePermission().withSuffix("analyze").withLabel("Analyze")
            .withAppliesTo((i, table) -> "cms_page".equals(table.getName())));
      assertThat(PolicyCatalog.of(instance).get("cms_page").features()).as("feature added in place").hasSize(1);
      assertThat(PolicyCatalog.of(instance).permissionNames()).isEqualTo(PolicyCatalog.build(instance).permissionNames());
   }



   /*******************************************************************************
    ** A Deny with a wildcard resource also covers dotted host names whose first
    ** segment matches; an Allow prefix never grants them.
    *******************************************************************************/
   @Test
   void denyPrefixCoversDottedHostNamesButAllowDoesNot() throws Exception
   {
      Set<String> universe = new TreeSet<>(NAMES);
      universe.add("billing_audit.export.run");
      PolicyUniverse live = PolicyUniverse.of(universe);
      PolicyRules rules = PolicyParser.parseStrict(doc(List.of(stmt("Allow", "*", "*"), stmt("Deny", "*", "billing_*"))), FORMAT, CATALOG).rules();
      assertThat(rules.resolve(live)).doesNotContain("billing_audit.export.run").contains("cdn.purge");
      PolicyRules allowOnly = PolicyParser.parseStrict(doc(List.of(stmt("Allow", "*", "billing_*"))), FORMAT, CATALOG).rules();
      assertThat(allowOnly.resolve(live)).doesNotContain("billing_audit.export.run");
      PolicyRules named = PolicyParser.parseStrict(doc(List.of(stmt("Allow", "*", "*"), stmt("Deny", "*", "billing_audit"))), FORMAT, CATALOG).rules();
      assertThat(named.resolve(live)).doesNotContain("billing_audit.export.run");
   }



   /*******************************************************************************
    ** A host name outside dot-separated [A-Za-z0-9_-] segments is rejected loudly.
    *******************************************************************************/
   @Test
   void invalidHostNamesAreRejected()
   {
      PolicyPermissions.registerHostPermissions(instance -> List.of("fine.name", "bad name"));
      assertThatThrownBy(() -> PolicyPermissions.allPermissions(null, Set.of())).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("host permission");
   }



   /*******************************************************************************
    ** An empty Resource, Permission or Action array is a silent no-op (a Deny that
    ** does nothing), so it rejects the document.
    *******************************************************************************/
   @Test
   void emptyArraysAreRejected()
   {
      JSONObject emptyResource = new JSONObject().put("Effect", "Deny").put("Action", new JSONArray().put("*")).put("Resource", new JSONArray());
      JSONObject emptyAction   = new JSONObject().put("Effect", "Allow").put("Action", new JSONArray()).put("Resource", new JSONArray().put("billing_invoice"));
      JSONObject emptyNamed    = new JSONObject().put("Effect", "Deny").put("Permission", new JSONArray());
      for(JSONObject statement : List.of(emptyResource, emptyAction, emptyNamed))
      {
         assertThatThrownBy(() -> PolicyParser.parseStrict(doc(List.of(statement)), FORMAT, CATALOG)).hasMessageContaining("empty");
      }
   }



   /*******************************************************************************
    ** A void rule set withholds everything: un-voiding is a release.
    *******************************************************************************/
   @Test
   void voidRulesWithholdTheWholeUniverse()
   {
      assertThat(PolicyRules.voided("x").withheld(UNIVERSE)).containsExactlyInAnyOrderElementsOf(NAMES);
      assertThat(PolicyRules.EMPTY.withheld(UNIVERSE)).isEmpty();
   }





   /*******************************************************************************
    ** PolicyResult.apply subtracts a Deny from the host's own sources and a void
    ** result gives nothing.
    *******************************************************************************/
   @Test
   void policyResultAppliesDenyToOtherSources() throws Exception
   {
      PolicyRules rules  = PolicyParser.parseStrict(doc(List.of(stmt("Allow", "read", "billing_invoice"), stmt("Deny", "*", "utils_log"))), FORMAT, CATALOG).rules();
      PolicyResult result = PolicyResult.of(rules, UNIVERSE);
      assertThat(result.granted()).containsExactly("billing_invoice.read");
      assertThat(result.apply(List.of("utils_log.read", "service.send"))).containsExactlyInAnyOrder("billing_invoice.read", "service.send");
      assertThat(PolicyResult.of(PolicyRules.voided("x"), UNIVERSE).apply(List.of("service.send"))).isEmpty();
      assertThat(PolicyResult.of(PolicyRules.EMPTY, UNIVERSE).isAbsent()).isTrue();
   }



   /*******************************************************************************
    ** PolicyResult.replacement is the whole permission set of a session whose only
    ** source is the policies: exactly Allow minus Deny, with no way to carry over
    ** what a session held before (apply(session.getPermissions()) is a union and
    ** keeps it). Void and unreadable policies give nothing. A Deny is applied even
    ** to a result built by hand, and the set is the caller's own each time.
    *******************************************************************************/
   @Test
   void policyResultReplacementIsExactlyTheGrantAndNothingCarriedOver() throws Exception
   {
      PolicyRules  rules  = PolicyParser.parseStrict(doc(List.of(stmt("Allow", "read", "billing_invoice"), stmt("Deny", "*", "utils_log"))), FORMAT, CATALOG).rules();
      PolicyResult result = PolicyResult.of(rules, UNIVERSE);
      List<String> held   = List.of("held_before.read", "service.send", "utils_log.read");

      assertThat(result.apply(held)).as("apply is a union with what the host passes").containsExactlyInAnyOrder("billing_invoice.read", "held_before.read", "service.send");
      assertThat(result.replacement()).as("replacement is the grant alone").containsExactly("billing_invoice.read").isEqualTo(result.granted());

      Set<String> mine = result.replacement();
      mine.add("added.by.caller");
      assertThat(result.replacement()).as("a new set on every call").containsExactly("billing_invoice.read");
      assertThat(result.granted()).containsExactly("billing_invoice.read");

      assertThat(PolicyResult.of(PolicyRules.voided("x"), UNIVERSE).replacement()).isEmpty();
      assertThat(PolicyResult.unreadable().replacement()).isEmpty();
      assertThat(PolicyResult.of(PolicyRules.EMPTY, UNIVERSE).replacement()).isEmpty();
      assertThat(new PolicyResult(rules, Set.of("billing_invoice.read", "utils_log.read")).replacement()).as("a Deny also covers a hand-built result").containsExactly("billing_invoice.read");
      assertThat(new PolicyResult(PolicyRules.voided("x"), Set.of("billing_invoice.read")).replacement()).as("void gives nothing whatever it was built with").isEmpty();
   }





   /*******************************************************************************
    ** A missing parent may hold a Deny, so it voids the user like a missing group.
    *******************************************************************************/
   @Test
   void missingParentVoidsTheUser()
   {
      JSONObject good = doc(List.of(stmt("Allow", "*", "billing_invoice")));
      List<JSONObject> groups = List.of(
         new JSONObject().put("pk", "1").put("name", "child").put("users", new JSONArray().put(9)).put("parents", new JSONArray().put("ghost"))
            .put("attributes", new JSONObject().put(FORMAT.attribute(), good.toString())));
      GroupGraph                  graph    = GroupGraph.fromGroups(groups, FORMAT, CATALOG);
      EffectivePermissionResolver resolver = new EffectivePermissionResolver(graph, null, null, UNIVERSE);
      assertThat(resolver.resolveUser(9).voided()).isTrue();
      assertThat(resolver.resolveUser(9).sessionPermissions()).isEmpty();
   }



   /*******************************************************************************
    ** A duplicate key is rejected by the parser too (so the blueprint and the
    ** parser agree).
    *******************************************************************************/
   @Test
   void duplicateKeysAreRejectedByTheParserToo()
   {
      String dup = "{\"PolicySpec\":\"x\",\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[]}";
      assertThat(PolicyParser.parse(dup, FORMAT).isVoid()).isTrue();
   }

}
