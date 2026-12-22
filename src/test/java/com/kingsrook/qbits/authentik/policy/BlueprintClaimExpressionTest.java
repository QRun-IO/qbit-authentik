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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;


/*******************************************************************************
 ** Runs the example claim blueprint's Python expression (the one Authentik
 ** executes) against crafted group attributes, then feeds the claim it emits
 ** to the real parser. Skipped when no python interpreter is installed.
 **
 ** Known difference: the parser reads JSON with org.json (lenient syntax, last
 ** duplicate key wins) and the blueprint with Python's json (strict syntax;
 ** the blueprint rejects duplicate keys). A document only one of them accepts
 ** voids the claim at the stricter side.
 *******************************************************************************/
class BlueprintClaimExpressionTest
{
   private static final PolicyFormat FORMAT = new PolicyFormat("qqq-iam", "1.1.0", "qqq.io/policy", "qqq_policy");

   private static final String HARNESS = """
      import json, sys
      source = open(sys.argv[1], encoding="utf-8").read()
      exec("def evaluate(request):\\n" + "".join("    " + line for line in source.splitlines(True)), globals())
      class G:
          def __init__(self, attributes):
              self.attributes = attributes
      class U:
          def __init__(self, groups):
              self.groups = groups
          def all_groups(self):
              return self.groups
      class R:
          def __init__(self, groups):
              self.user = U(groups)
      out = []
      for case in json.load(sys.stdin):
          out.append(evaluate(R([G({"qqq.io/policy": raw}) for raw in case])))
      print(json.dumps(out))
      """;



   /*******************************************************************************
    ** A statement list as a document text.
    *******************************************************************************/
   private static String document(String spec, String version, String statements)
   {
      return ("{\"PolicySpec\":" + (spec == null ? "null" : "\"" + spec + "\"") + ",\"PolicyVersion\":\"" + version + "\",\"Statement\":[" + statements + "]}");
   }



   /*******************************************************************************
    ** Every document that does not carry exactly the configured spec, a supported
    ** version and a clean statement list voids the claim; good documents merge.
    *******************************************************************************/
   @Test
   void badDocumentsVoidTheClaim() throws Exception
   {
      String python = pythonOrFail();

      String deny  = "{\"Effect\":\"Deny\",\"Action\":[\"*\"],\"Resource\":[\"billing_*\"]}";
      String allow = "{\"Effect\":\"Allow\",\"Action\":[\"read\"],\"Resource\":[\"billing_invoice\"]}";
      String good  = document("qqq-iam", "1.1.0", allow);

      List<List<Object>> cases = new ArrayList<>();
      List<String>       names = new ArrayList<>();
      add(cases, names, "mistyped spec", good, document("qqq-iamm", "1.1.0", deny));
      add(cases, names, "missing spec", good, document(null, "1.1.0", deny));
      add(cases, names, "different case", good, document("QQQ-IAM", "1.1.0", deny));
      add(cases, names, "trailing space", good, document("qqq-iam ", "1.1.0", deny));
      add(cases, names, "wrong version", good, document("qqq-iam", "1.0.0", deny));
      add(cases, names, "duplicate keys", good, "{\"PolicySpec\":\"x\",\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[" + deny + "]}");
      add(cases, names, "unparsable", good, "{not json");
      add(cases, names, "not an object", good, "[1,2]");
      add(cases, names, "statement not a list", good, "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":{}}");

      add(cases, names, "nested duplicate keys", good, "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Effect\":\"Deny\",\"Action\":[\"read\"],\"Resource\":[\"a\"]}]}");
      add(cases, names, "extra top-level key", good, "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[],\"Extra\":true}");
      add(cases, names, "missing Statement", good, "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\"}");
      add(cases, names, "misspelled Statement", good, "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statments\":[]}");
      add(cases, names, "blank string", good, "   ");
      add(cases, names, "number", good, 5);
      add(cases, names, "boolean", good, true);
      add(cases, names, "list value", good, List.of(1, 2));
      JSONArray claims = run(python, cases, false);
      for(int i = 0; i < names.size(); i++)
      {
         PolicyRules rules = PolicyParser.parse(claims.getJSONObject(i).get("qqq_policy"), FORMAT);
         assertThat(rules.isVoid()).as(names.get(i)).isTrue();
      }

      List<List<Object>> valid = List.of(List.of(good, document("qqq-iam", "1.1.0", deny), new JSONObject(document("qqq-iam", "1.1.0", allow)).toMap(), ""));
      PolicyRules merged = PolicyParser.parse(run(python, valid, false).getJSONObject(0).get("qqq_policy"), FORMAT);
      assertThat(merged.isVoid()).isFalse();
      assertThat(merged.hasDeny()).isTrue();
      assertThat(merged.denies("billing_invoice.read")).isTrue();
   }



   /*******************************************************************************
    ** With the opt-in, a document that declares ANOTHER spec is skipped; a missing
    ** or non-string spec is still bad.
    *******************************************************************************/
   @Test
   void skipOtherSpecsIsAnExplicitOptIn() throws Exception
   {
      String python = pythonOrFail();
      String allow  = "{\"Effect\":\"Allow\",\"Action\":[\"read\"],\"Resource\":[\"billing_invoice\"]}";
      String good   = document("qqq-iam", "1.1.0", allow);
      String other  = document("other-app", "9.9.9", allow);
      String missing = document(null, "1.1.0", allow);

      PolicyRules byDefault = PolicyParser.parse(run(python, List.of(List.of(good, other)), false).getJSONObject(0).get("qqq_policy"), FORMAT);
      assertThat(byDefault.isVoid()).as("off by default").isTrue();
      PolicyRules optedIn = PolicyParser.parse(run(python, List.of(List.of(good, other)), true).getJSONObject(0).get("qqq_policy"), FORMAT);
      assertThat(optedIn.isVoid()).isFalse();
      assertThat(optedIn.allowTerms()).hasSize(1);
      assertThat(PolicyParser.parse(run(python, List.of(List.of(good, missing)), true).getJSONObject(0).get("qqq_policy"), FORMAT).isVoid()).as("a missing spec is never skipped").isTrue();
   }



   /*******************************************************************************
    ** Adds a case: every document is an attribute value of one group.
    *******************************************************************************/
   private static void add(List<List<Object>> cases, List<String> names, String name, Object... documents)
   {
      names.add(name);
      cases.add(List.of(documents));
   }



   /*******************************************************************************
    ** The expression text of the blueprint, run once for all cases.
    *******************************************************************************/
   private static JSONArray run(String python, List<List<Object>> cases, boolean skipOtherSpecs) throws IOException, InterruptedException
   {
      String yaml;
      try(InputStream in = BlueprintClaimExpressionTest.class.getResourceAsStream("/blueprints/qqq-policy-claim.yaml"))
      {
         yaml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
      }
      StringBuilder expression = new StringBuilder();
      boolean       inside     = false;
      for(String line : yaml.split("\\R", -1))
      {
         if(line.trim().equals("expression: |"))
         {
            inside = true;
         }
         else if(inside)
         {
            expression.append(line.length() >= 8 ? line.substring(8) : "").append("\n");
         }
      }
      String text = expression.toString();
      if(skipOtherSpecs)
      {
         assertThat(text).contains("skip_other_specs = False");
         text = text.replace("skip_other_specs = False", "skip_other_specs = True");
      }
      Path dir = Files.createTempDirectory("blueprint-claim");
      try
      {
         Path source  = dir.resolve("expression.txt");
         Path harness = dir.resolve("harness.py");
         Files.writeString(source, text);
         Files.writeString(harness, HARNESS);
         Process process = new ProcessBuilder(python, "-I", harness.toString(), source.toString()).redirectErrorStream(true).start();
         JSONArray input = new JSONArray();
         for(List<Object> one : cases)
         {
            JSONArray group = new JSONArray();
            one.forEach(group::put);
            input.put(group);
         }
         process.getOutputStream().write(input.toString().getBytes(StandardCharsets.UTF_8));
         process.getOutputStream().close();
         String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
         assertThat(process.waitFor(30, TimeUnit.SECONDS)).isTrue();
         assertThat(process.exitValue()).as(output).isZero();
         JSONArray claims = new JSONArray(output.trim());
         JSONArray rs     = new JSONArray();
         for(int i = 0; i < claims.length(); i++)
         {
            rs.put(new JSONObject().put("qqq_policy", new JSONObject(claims.getJSONObject(i).getString("qqq_policy")).toString()));
         }
         return (rs);
      }
      finally
      {
         try(var files = Files.list(dir))
         {
            for(Path file : files.toList())
            {
               Files.deleteIfExists(file);
            }
         }
         Files.deleteIfExists(dir);
      }
   }



   /*******************************************************************************
    ** A python interpreter, or the test is SKIPPED: the shared CI runner image has
    ** no python3, and a missing interpreter is not a defect of the code under test.
    ** Set BLUEPRINT_PYTHON_REQUIRED=true (a dev machine, a CI image with python)
    ** to make its absence a failure. blueprintKeepsItsSafetyShape runs everywhere.
    *******************************************************************************/
   private static String pythonOrFail()
   {
      String python = python();
      if(python == null && !"true".equalsIgnoreCase(System.getenv("BLUEPRINT_PYTHON_REQUIRED")))
      {
         Assumptions.assumeTrue(false, "no python interpreter (set BLUEPRINT_PYTHON_REQUIRED=true to require it)");
      }
      assertThat(python).as("BLUEPRINT_PYTHON_REQUIRED=true but no python3/python interpreter works").isNotNull();
      return (python);
   }



   /*******************************************************************************
    ** Without python, the blueprint expression still has to keep the guards the
    ** python run proves: strict duplicate keys, the exact-spec check behind the
    ** opt-in, the three-key shape with a required Statement, version and list checks,
    ** and the void claim it emits.
    *******************************************************************************/
   @Test
   void blueprintKeepsItsSafetyShape() throws IOException
   {
      String yaml;
      try(InputStream in = BlueprintClaimExpressionTest.class.getResourceAsStream("/blueprints/qqq-policy-claim.yaml"))
      {
         yaml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
      }
      assertThat(yaml).contains("skip_other_specs = False", "object_pairs_hook=no_duplicate_keys", "raise ValueError(\"duplicate key\")",
         "document.get(\"PolicySpec\") != spec", "\"Statement\" not in document", "(\"PolicySpec\", \"PolicyVersion\", \"Statement\")",
         "document.get(\"PolicyVersion\") != version", "not isinstance(found, list)", "\"PolicyVersion\": \"invalid\"");
   }



   /*******************************************************************************
    ** A working python interpreter, or null.
    *******************************************************************************/
   private static String python()
   {
      for(String candidate : List.of("python3", "python"))
      {
         try
         {
            Process process = new ProcessBuilder(candidate, "--version").redirectErrorStream(true).start();
            process.getInputStream().readAllBytes();
            if(process.waitFor(10, TimeUnit.SECONDS) && process.exitValue() == 0)
            {
               return (candidate);
            }
         }
         catch(IOException | InterruptedException e)
         {
            // try the next one
         }
      }
      return (null);
   }
}
