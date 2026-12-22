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


import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;
import com.kingsrook.qbits.authentik.permissions.EffectivePermissionResolver;
import com.kingsrook.qbits.authentik.permissions.GroupGraph;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;


/*******************************************************************************
 ** Runs every golden vector of policy-vectors-1.1.0.json (docs/POLICY-FORMAT.md)
 ** through the real parser and resolver, in two ways: directly (parse each
 ** document, merge, resolve) and through the group graph and the effective
 ** permission resolver (one group per document, the user in all of them). The
 ** only seam is the flat universe.
 *******************************************************************************/
class PolicyVectorsTest
{
   private static final PolicyFormat FORMAT = new PolicyFormat("qqq-iam", "1.1.0", "qqq.io/policy", "qqq_policy");



   /*******************************************************************************
    ** One dynamic test per vector and path.
    *******************************************************************************/
   @TestFactory
   Stream<DynamicTest> vectors() throws IOException
   {
      JSONObject  file      = load();
      Set<String> universe  = strings(file.getJSONArray("universe"));
      Set<String> hostNames = strings(file.getJSONArray("hostNames"));
      PolicyCatalog  catalog = PolicyCatalog.ofPermissionNames(universe, hostNames);
      PolicyUniverse live    = PolicyUniverse.of(universe);
      assertThat(file.getString("version")).isEqualTo(PolicyFormat.DEFAULT_VERSION);

      List<DynamicTest> tests = new ArrayList<>();
      JSONArray         vectors = file.getJSONArray("vectors");
      for(int i = 0; i < vectors.length(); i++)
      {
         JSONObject vector = vectors.getJSONObject(i);
         String     name   = vector.getString("name");
         tests.add(dynamicTest(name + " (parser)", () -> checkParser(vector, catalog, live)));
         if("runtime".equals(vector.getString("mode")))
         {
            tests.add(dynamicTest(name + " (graph resolver)", () -> checkGraph(vector, catalog, live)));
         }
      }
      return (tests.stream());
   }



   /*******************************************************************************
    ** Parse each document (save mode adds the zero-match checks), merge, resolve.
    *******************************************************************************/
   private void checkParser(JSONObject vector, PolicyCatalog catalog, PolicyUniverse universe) throws Exception
   {
      boolean         save     = "save".equals(vector.getString("mode"));
      JSONObject      expect   = vector.getJSONObject("expect");
      List<PolicyRules> rules  = new ArrayList<>();
      String          problem  = null;
      for(JSONObject document : documents(vector))
      {
         try
         {
            rules.add(save ? PolicyParser.parseForSave(document, FORMAT, catalog, universe).rules() : PolicyParser.parseStrict(document, FORMAT, catalog).rules());
         }
         catch(PolicyParseException e)
         {
            problem = e.getMessage();
            break;
         }
      }
      if(expect.getBoolean("valid"))
      {
         assertThat(problem).as("unexpected rejection").isNull();
         PolicyRules merged = PolicyRules.merge(rules);
         assertThat(merged.isVoid()).isFalse();
         if(expect.has("permissions"))
         {
            assertThat(merged.resolve(universe)).containsExactlyInAnyOrderElementsOf(strings(expect.getJSONArray("permissions")));
         }
      }
      else
      {
         assertThat(problem).as("should be rejected").isNotNull().contains(expect.getString("error"));
         ///////////////////////////////////////////////////////////
         // the non-throwing parse voids, and a void merge voids   //
         ///////////////////////////////////////////////////////////
         List<PolicyRules> lenient = new ArrayList<>();
         for(JSONObject document : documents(vector))
         {
            lenient.add(PolicyParser.parse(document, FORMAT, catalog));
         }
         if(!save)
         {
            PolicyRules merged = PolicyRules.merge(lenient);
            assertThat(merged.isVoid()).isTrue();
            assertThat(merged.resolve(universe)).isEmpty();
         }
      }
   }



   /*******************************************************************************
    ** The same vector through GroupGraph and EffectivePermissionResolver: one
    ** group per document, the user a member of all of them.
    *******************************************************************************/
   private void checkGraph(JSONObject vector, PolicyCatalog catalog, PolicyUniverse universe) throws Exception
   {
      JSONObject expect = vector.getJSONObject("expect");
      List<JSONObject> groups = new ArrayList<>();
      int n = 0;
      for(JSONObject document : documents(vector))
      {
         n++;
         groups.add(new JSONObject().put("pk", "g" + n).put("name", "group-" + n).put("users", new JSONArray().put(7))
            .put("attributes", new JSONObject().put(FORMAT.attribute(), document.toString())));
      }
      GroupGraph                           graph      = GroupGraph.fromGroups(groups, FORMAT, catalog);
      EffectivePermissionResolver          resolver   = new EffectivePermissionResolver(graph, null, null, universe);
      EffectivePermissionResolver.Resolution resolution = resolver.resolveUser(7);
      if(expect.getBoolean("valid"))
      {
         assertThat(resolution.voided()).isFalse();
         assertThat(resolution.sessionPermissions()).containsExactlyInAnyOrderElementsOf(strings(expect.getJSONArray("permissions")));
      }
      else
      {
         assertThat(resolution.voided()).as("one bad group voids the user").isTrue();
         assertThat(resolution.sessionPermissions()).isEmpty();
         assertThat(resolution.appAccess()).isEmpty();
      }
   }



   /*******************************************************************************
    ** The vector's documents, each a full policy document.
    *******************************************************************************/
   private static List<JSONObject> documents(JSONObject vector)
   {
      List<JSONObject> rs = new ArrayList<>();
      if(vector.has("rawDocuments"))
      {
         JSONArray raw = vector.getJSONArray("rawDocuments");
         for(int i = 0; i < raw.length(); i++)
         {
            rs.add(raw.getJSONObject(i));
         }
         return (rs);
      }
      JSONArray docs = vector.getJSONArray("documents");
      for(int i = 0; i < docs.length(); i++)
      {
         rs.add(new JSONObject().put("PolicySpec", FORMAT.spec()).put("PolicyVersion", FORMAT.version()).put("Statement", docs.getJSONArray(i)));
      }
      return (rs);
   }



   /*******************************************************************************
    ** The vectors file.
    *******************************************************************************/
   private static JSONObject load() throws IOException
   {
      try(InputStream in = PolicyVectorsTest.class.getResourceAsStream("/policy-vectors-1.1.0.json"))
      {
         assertThat(in).isNotNull();
         return (new JSONObject(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
      }
   }



   /*******************************************************************************
    ** A JSON array of strings.
    *******************************************************************************/
   private static Set<String> strings(JSONArray array)
   {
      Set<String> rs = new TreeSet<>();
      for(int i = 0; i < array.length(); i++)
      {
         rs.add(array.getString(i));
      }
      return (rs);
   }
}
