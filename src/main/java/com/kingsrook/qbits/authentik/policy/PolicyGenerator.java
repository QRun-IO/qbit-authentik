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
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.json.JSONArray;
import org.json.JSONObject;


/*******************************************************************************
 ** Writes the canonical policy document (docs/POLICY-FORMAT.md, "Canonical
 ** form") for typed rules, and compact or pretty JSON in a fixed key order.
 ** Canonicalization NEVER drops a Deny; it drops only Allow terms that full
 ** access makes redundant.
 *******************************************************************************/
public final class PolicyGenerator
{

   /*******************************************************************************
    ** Utility class.
    *******************************************************************************/
   private PolicyGenerator()
   {
   }



   /*******************************************************************************
    ** The canonical document that allows exactly these permission names (and
    ** full access when the set holds the internal FULL_ACCESS marker). Names
    ** that are not {resource}.{action} are written as named permissions.
    **
    ** @throws PolicyParseException when the document does not round-trip
    *******************************************************************************/
   public static JSONObject generate(Collection<String> permissions, PolicyFormat format) throws PolicyParseException
   {
      return (generate(permissions, format, null));
   }



   /*******************************************************************************
    ** Generate with the catalog of explicitly grantable table features.
    *******************************************************************************/
   public static JSONObject generate(Collection<String> permissions, PolicyFormat format, PolicyCatalog catalog) throws PolicyParseException
   {
      for(String permission : permissions)
      {
         if(permission == null)
         {
            throw (new PolicyParseException("null is not a permission name"));
         }
      }
      return (generate(PolicyRules.allowing(permissions), format, catalog));
   }



   /*******************************************************************************
    ** The canonical document for typed rules.
    **
    ** @throws PolicyParseException when the rules are void or the document does
    **         not round-trip (parsing it must give back exactly the same rules)
    *******************************************************************************/
   public static JSONObject generate(PolicyRules rules, PolicyFormat format, PolicyCatalog catalog) throws PolicyParseException
   {
      PolicyFormat f = format == null ? PolicyFormat.DEFAULT : format;
      if(rules.isVoid())
      {
         throw (new PolicyParseException("An invalid policy cannot be written: " + rules.voidReason()));
      }

      JSONArray statements = new JSONArray();
      if(rules.hasFullAccess())
      {
         statements.put(statement(PolicyParser.ALLOW, new JSONArray().put("*"), new JSONArray().put("*")));
      }
      else
      {
         addStatements(statements, PolicyParser.ALLOW, rules.allowTerms(), catalog);
      }
      addStatements(statements, PolicyParser.DENY, rules.denyTerms(), catalog);

      JSONObject document = new JSONObject()
         .put("PolicySpec", f.spec())
         .put("PolicyVersion", f.version())
         .put("Statement", statements);

      PolicyRules parsed = PolicyParser.parseStrict(toCompact(document), f, catalog).rules();
      if(!parsed.equals(rules))
      {
         throw (new PolicyParseException("The generated document does not round-trip: " + rules + " became " + parsed));
      }
      return (document);
   }



   /*******************************************************************************
    ** The statements of one effect: per-action statements in the order hasAccess,
    ** read, insert, edit, delete then features by name, each with sorted
    ** resources; Deny additionally has an all-actions statement first; names
    ** that cannot be written as {resource}.{action} go in a Permission
    ** statement last.
    *******************************************************************************/
   private static void addStatements(JSONArray statements, String effect, Set<PolicyTerm> terms, PolicyCatalog catalog)
   {
      boolean                  isDeny    = PolicyParser.DENY.equals(effect);
      Set<String>              all       = new TreeSet<>();
      Map<String, Set<String>> byAction  = new LinkedHashMap<>();
      Map<String, Set<String>> byFeature = new TreeMap<>();
      Set<String>              named     = new TreeSet<>();
      for(PolicyAction action : PolicyAction.values())
      {
         byAction.put(action.getJsonName(), new TreeSet<>());
      }

      for(PolicyTerm term : terms)
      {
         if(term instanceof PolicyTerm.Everything)
         {
            all.add("*");
         }
         else if(term instanceof PolicyTerm.Base base)
         {
            all.add(base.base());
         }
         else if(term instanceof PolicyTerm.Prefix prefix)
         {
            if(prefix.action() == null)
            {
               all.add(prefix.prefix() + "*");
            }
            else
            {
               bucket(byAction, byFeature, prefix.action()).add(prefix.prefix() + "*");
            }
         }
         else if(term instanceof PolicyTerm.Exact exact)
         {
            int     dot     = exact.name().lastIndexOf('.');
            String  base    = dot > 0 ? exact.name().substring(0, dot) : "";
            String  action  = dot > 0 ? exact.name().substring(dot + 1) : "";
            boolean written = PolicyParser.RESOURCE_PATTERN.matcher(base).matches()
               && (PolicyAction.fromJsonName(action).isPresent() || (catalog != null && catalog.hasFeature(base, action)));
            if(written)
            {
               bucket(byAction, byFeature, action).add(base);
            }
            else
            {
               named.add(exact.name());
            }
         }
      }

      if(isDeny && !all.isEmpty())
      {
         statements.put(statement(effect, new JSONArray().put("*"), new JSONArray(all)));
      }
      byAction.putAll(byFeature);
      for(Map.Entry<String, Set<String>> entry : byAction.entrySet())
      {
         if(!entry.getValue().isEmpty())
         {
            statements.put(statement(effect, new JSONArray().put(entry.getKey()), new JSONArray(entry.getValue())));
         }
      }
      if(!named.isEmpty())
      {
         statements.put(new JSONObject().put("Effect", effect).put("Permission", new JSONArray(named)));
      }
   }



   /*******************************************************************************
    ** The resource set of an action: the five standard actions keep their
    ** order, features sort after them.
    *******************************************************************************/
   private static Set<String> bucket(Map<String, Set<String>> byAction, Map<String, Set<String>> byFeature, String action)
   {
      Map<String, Set<String>> target = byAction.containsKey(action) ? byAction : byFeature;
      return (target.computeIfAbsent(action, key -> new TreeSet<>()));
   }



   /*******************************************************************************
    ** An Action and Resource statement.
    *******************************************************************************/
   private static JSONObject statement(String effect, JSONArray actions, JSONArray resources)
   {
      return (new JSONObject().put("Effect", effect).put("Action", actions).put("Resource", resources));
   }



   /*******************************************************************************
    ** Re-generate any valid document in canonical form (parse, then generate).
    *******************************************************************************/
   public static JSONObject canonical(Object document, PolicyFormat format) throws PolicyParseException
   {
      return (canonical(document, format, null));
   }



   /*******************************************************************************
    ** Canonicalize a document using the registered table features.
    *******************************************************************************/
   public static JSONObject canonical(Object document, PolicyFormat format, PolicyCatalog catalog) throws PolicyParseException
   {
      return (generate(PolicyParser.parseStrict(document, format, catalog).rules(), format, catalog));
   }



   /*******************************************************************************
    ** Compact JSON in a fixed key order (PolicySpec, PolicyVersion, Statement;
    ** Effect, Action, Resource or Effect, Permission), as stored in the group
    ** attribute.
    *******************************************************************************/
   public static String toCompact(JSONObject document)
   {
      return (write(document, false));
   }



   /*******************************************************************************
    ** Pretty JSON (2-space indent, LF, trailing newline) in the fixed key order.
    *******************************************************************************/
   public static String toPretty(JSONObject document)
   {
      return (write(document, true));
   }



   /*******************************************************************************
    ** Write in the fixed key order (org.json does not keep insertion order).
    *******************************************************************************/
   private static String write(JSONObject document, boolean pretty)
   {
      String nl  = pretty ? "\n" : "";
      String i1  = pretty ? "  " : "";
      String i2  = pretty ? "    " : "";
      String i3  = pretty ? "      " : "";
      String sep = pretty ? ": " : ":";

      StringBuilder sb = new StringBuilder("{").append(nl);
      sb.append(i1).append(JSONObject.quote("PolicySpec")).append(sep).append(JSONObject.quote(document.optString("PolicySpec"))).append(",").append(nl);
      sb.append(i1).append(JSONObject.quote("PolicyVersion")).append(sep).append(JSONObject.quote(document.optString("PolicyVersion"))).append(",").append(nl);
      sb.append(i1).append(JSONObject.quote("Statement")).append(sep).append("[");

      JSONArray statements = document.optJSONArray("Statement");
      int       count      = statements == null ? 0 : statements.length();
      for(int s = 0; s < count; s++)
      {
         JSONObject statement = statements.getJSONObject(s);
         sb.append(s == 0 ? nl : "," + nl).append(i2).append("{").append(nl);
         sb.append(i3).append(JSONObject.quote("Effect")).append(sep).append(JSONObject.quote(statement.optString("Effect"))).append(",").append(nl);
         if(statement.has("Permission"))
         {
            sb.append(i3).append(JSONObject.quote("Permission")).append(sep).append(list(statement.optJSONArray("Permission"), pretty, i3)).append(nl);
         }
         else
         {
            sb.append(i3).append(JSONObject.quote("Action")).append(sep).append(inline(statement.optJSONArray("Action"), pretty)).append(",").append(nl);
            sb.append(i3).append(JSONObject.quote("Resource")).append(sep).append(list(statement.optJSONArray("Resource"), pretty, i3)).append(nl);
         }
         sb.append(i2).append("}");
      }
      sb.append(count == 0 ? "" : nl + i1).append("]").append(nl);
      sb.append("}").append(nl);
      return (sb.toString());
   }



   /*******************************************************************************
    ** A string array with one entry per line when pretty.
    *******************************************************************************/
   private static String list(JSONArray array, boolean pretty, String indent)
   {
      String        nl = pretty ? "\n" : "";
      String        in = pretty ? indent + "  " : "";
      StringBuilder sb = new StringBuilder("[");
      int           n  = array == null ? 0 : array.length();
      for(int i = 0; i < n; i++)
      {
         sb.append(i == 0 ? nl : "," + nl).append(in).append(JSONObject.quote(array.optString(i)));
      }
      return (sb.append(n == 0 ? "" : nl + indent).append("]").toString());
   }



   /*******************************************************************************
    ** A short string array on one line.
    *******************************************************************************/
   private static String inline(JSONArray array, boolean pretty)
   {
      StringBuilder sb = new StringBuilder("[");
      int           n  = array == null ? 0 : array.length();
      for(int i = 0; i < n; i++)
      {
         sb.append(i == 0 ? "" : (pretty ? ", " : ",")).append(JSONObject.quote(array.optString(i)));
      }
      return (sb.append("]").toString());
   }
}
