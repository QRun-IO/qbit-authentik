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
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import com.kingsrook.qqq.backend.core.logging.QLogger;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import static com.kingsrook.qqq.backend.core.logging.LogUtils.logPair;


/*******************************************************************************
 ** Parses policy documents (docs/POLICY-FORMAT.md) into typed PolicyRules,
 ** never into plain permission names: a Deny or a prefix cannot be mistaken
 ** for a grant.
 **
 ** parse() FAILS CLOSED: any problem (unknown spec, unsupported version, an
 ** unknown effect or key, an unknown action, a bad resource or prefix,
 ** malformed JSON, ...) gives void rules, which grant nothing, and logs a
 ** warning. parseStrict() throws a PolicyParseException naming the problem
 ** instead (for the editor). parseAll() merges the documents of one user and
 ** voids the whole merge when any one is invalid.
 *******************************************************************************/
public final class PolicyParser
{
   private static final QLogger LOG = QLogger.getLogger(PolicyParser.class);

   /** A valid resource: a QQQ permission base name. */
   public static final Pattern RESOURCE_PATTERN = Pattern.compile("[A-Za-z0-9_]+");

   /** A valid prefix resource: at least two characters before the "*", the literal part ending in an underscore. */
   public static final Pattern PREFIX_PATTERN = Pattern.compile("([A-Za-z0-9_]+_)\\*");

   /** A valid exact permission name: dot-separated segments of [A-Za-z0-9_-]; a bare name has no dot. */
   public static final Pattern PERMISSION_PATTERN = Pattern.compile("[A-Za-z0-9_-]+(\\.[A-Za-z0-9_-]+)*");

   /** The effect that grants. */
   public static final String ALLOW = "Allow";

   /** The effect that withholds; it always wins. */
   public static final String DENY = "Deny";

   private static final Set<String> STATEMENT_KEYS = Set.of("Effect", "Action", "Resource", "Permission");

   private static final Set<String> DOCUMENT_KEYS = Set.of("PolicySpec", "PolicyVersion", "Statement");



   /*******************************************************************************
    ** The result of a successful parse.
    **
    ** @param rules     the typed Allow and Deny terms
    ** @param resources every resource named, in document order
    ** @param named     exact names given through the Permission key
    *******************************************************************************/
   public record Parsed(PolicyRules rules, Set<String> resources, Set<String> named)
   {
   }



   /*******************************************************************************
    ** Utility class.
    *******************************************************************************/
   private PolicyParser()
   {
   }



   /*******************************************************************************
    ** The rules of a document, or void rules (with a warning) when it is
    ** invalid in any way. A null or JSON-null document is valid and empty.
    **
    ** @param document a JSONObject, a Map, or a JSON string (as stored in a group
    **                 attribute or a token claim)
    *******************************************************************************/
   public static PolicyRules parse(Object document, PolicyFormat format)
   {
      return (parse(document, format, null));
   }



   /*******************************************************************************
    ** Parse with the catalog of explicitly grantable table features; an invalid
    ** document gives void rules.
    *******************************************************************************/
   public static PolicyRules parse(Object document, PolicyFormat format, PolicyCatalog catalog)
   {
      if(document == null || JSONObject.NULL.equals(document))
      {
         return (PolicyRules.EMPTY);
      }
      try
      {
         return (parseStrict(document, format, catalog).rules());
      }
      catch(PolicyParseException e)
      {
         LOG.warn("Policy document rejected; it voids the user's policies", logPair("reason", e.getMessage()));
         return (PolicyRules.voided(e.getMessage()));
      }
   }



   /*******************************************************************************
    ** Parse every document of one user (the policies of their groups, direct
    ** and inherited) and merge. ONE invalid document voids the lot.
    *******************************************************************************/
   public static PolicyRules parseAll(Collection<?> documents, PolicyFormat format, PolicyCatalog catalog)
   {
      List<PolicyRules> all = new ArrayList<>();
      for(Object document : documents)
      {
         all.add(parse(document, format, catalog));
      }
      return (PolicyRules.merge(all));
   }



   /*******************************************************************************
    ** Parse, throwing a PolicyParseException that names the first problem.
    *******************************************************************************/
   public static Parsed parseStrict(Object document, PolicyFormat format) throws PolicyParseException
   {
      return (parseStrict(document, format, null));
   }



   /*******************************************************************************
    ** Parse standard actions and features registered for every listed resource.
    ** Without a catalog only standard actions and full access are accepted.
    *******************************************************************************/
   public static Parsed parseStrict(Object document, PolicyFormat format, PolicyCatalog catalog) throws PolicyParseException
   {
      return (parseStrict(document, format, catalog, null));
   }



   /*******************************************************************************
    ** The editor's save-time parse: as parseStrict, and additionally refuses a
    ** prefix, a named permission, or a Deny of a named resource that matches
    ** nothing in the universe (a mistyped Deny that silently does nothing is
    ** the dangerous case).
    *******************************************************************************/
   public static Parsed parseForSave(Object document, PolicyFormat format, PolicyCatalog catalog, PolicyUniverse universe) throws PolicyParseException
   {
      if(universe == null)
      {
         throw (new IllegalArgumentException("A universe is required for save-time checks"));
      }
      ///////////////////////////////////////////////////////////////////////
      // one reading of the universe for the whole document, not one for    //
      // each named permission, prefix and Deny it checks                   //
      ///////////////////////////////////////////////////////////////////////
      return (parseStrict(document, format, catalog, PolicyUniverse.once(universe)));
   }



   /*******************************************************************************
    ** The shared parse; a non-null universe turns on the save-time checks.
    *******************************************************************************/
   private static Parsed parseStrict(Object document, PolicyFormat format, PolicyCatalog catalog, PolicyUniverse universe) throws PolicyParseException
   {
      JSONObject   json = asObject(document);
      PolicyFormat f    = format == null ? PolicyFormat.DEFAULT : format;

      Object spec = json.opt("PolicySpec");
      if(!(spec instanceof String s) || !s.equals(f.spec()))
      {
         throw (new PolicyParseException("PolicySpec must be \"" + f.spec() + "\" (found " + describe(spec) + ")"));
      }
      Object version = json.opt("PolicyVersion");
      if(!(version instanceof String v) || !v.equals(f.version()))
      {
         throw (new PolicyParseException("PolicyVersion must be \"" + f.version() + "\" (found " + describe(version) + ")"));
      }

      for(String key : json.keySet())
      {
         if(!DOCUMENT_KEYS.contains(key))
         {
            throw (new PolicyParseException("unknown top-level key \"" + shorten(key) + "\" (only PolicySpec, PolicyVersion and Statement are supported; a misspelled Statement would otherwise read as an empty policy)"));
         }
      }

      Set<PolicyTerm> allow      = new LinkedHashSet<>();
      Set<PolicyTerm> deny       = new LinkedHashSet<>();
      Set<String>     resources  = new LinkedHashSet<>();
      Set<String>     named      = new LinkedHashSet<>();
      Object          statements = json.opt("Statement");
      if(statements == null)
      {
         throw (new PolicyParseException("Statement is required (an array; an empty array grants nothing)"));
      }
      if(!(statements instanceof JSONArray array))
      {
         throw (new PolicyParseException("Statement must be an array"));
      }

      for(int i = 0; i < array.length(); i++)
      {
         if(!(array.opt(i) instanceof JSONObject statement))
         {
            throw (new PolicyParseException("Statement " + (i + 1) + " must be an object"));
         }
         parseStatement("Statement " + (i + 1), statement, catalog, universe, allow, deny, resources, named);
      }
      return (new Parsed(PolicyRules.of(allow, deny), resources, named));
   }



   /*******************************************************************************
    ** One statement into the Allow or Deny terms.
    *******************************************************************************/
   private static void parseStatement(String where, JSONObject statement, PolicyCatalog catalog, PolicyUniverse universe,
      Set<PolicyTerm> allow, Set<PolicyTerm> deny, Set<String> resources, Set<String> named) throws PolicyParseException
   {
      for(String key : statement.keySet())
      {
         if(!STATEMENT_KEYS.contains(key))
         {
            throw (new PolicyParseException(where + ": unknown key \"" + shorten(key) + "\" (only Effect, Action, Resource and Permission are supported)"));
         }
      }
      Object effect = statement.opt("Effect");
      if(!ALLOW.equals(effect) && !DENY.equals(effect))
      {
         throw (new PolicyParseException(where + ": Effect must be \"Allow\" or \"Deny\" (found " + describe(effect) + ")"));
      }
      boolean         isDeny = DENY.equals(effect);
      Set<PolicyTerm> target = isDeny ? deny : allow;

      if(statement.has("Permission"))
      {
         if(statement.has("Action") || statement.has("Resource"))
         {
            throw (new PolicyParseException(where + ": Permission cannot be combined with Action or Resource"));
         }
         Set<String> names = strings(statement.opt("Permission"), where + ": Permission");
         if(names.isEmpty())
         {
            throw (new PolicyParseException(where + ": Permission is empty (a statement that names nothing does nothing)"));
         }
         for(String name : names)
         {
            if(!PERMISSION_PATTERN.matcher(name).matches())
            {
               throw (new PolicyParseException(where + ": permission \"" + shorten(name) + "\" must be dot-separated names of [A-Za-z0-9_-]"));
            }
            if(universe != null && !universe.names().contains(name))
            {
               throw (new PolicyParseException(where + ": permission \"" + name + "\" matches nothing in this app"));
            }
            target.add(new PolicyTerm.Exact(name));
            named.add(name);
         }
         return;
      }

      Set<String> statementResources = strings(statement.opt("Resource"), where + ": Resource");
      Set<String> statementActions   = strings(statement.opt("Action"), where + ": Action");
      if(statementResources.contains("*") && !statementActions.equals(Set.of("*")))
      {
         throw (new PolicyParseException(where + ": Resource \"*\" requires Action [\"*\"] (full access)"));
      }
      if(statementResources.isEmpty() || statementActions.isEmpty())
      {
         throw (new PolicyParseException(where + ": " + (statementResources.isEmpty() ? "Resource" : "Action") + " is empty (a statement that names nothing does nothing)"));
      }
      for(String resource : statementResources)
      {
         if(!resource.equals("*") && resource.indexOf('*') >= 0 && !PREFIX_PATTERN.matcher(resource).matches())
         {
            throw (new PolicyParseException(where + ": \"" + shorten(resource) + "\" is not a valid prefix (at least two characters before the \"*\", the literal part ending in \"_\", and the \"*\" last)"));
         }
      }
      checkActions(where, statementActions, statementResources, catalog);

      boolean     star   = statementActions.contains(PolicyAction.WILDCARD);
      Set<String> listed = concreteActions(statementActions);
      for(String resource : statementResources)
      {
         if(resource.equals("*"))
         {
            target.add(new PolicyTerm.Everything());
            resources.add(resource);
            continue;
         }
         Matcher prefixMatch = PREFIX_PATTERN.matcher(resource);
         if(prefixMatch.matches())
         {
            String prefix = prefixMatch.group(1);
            resources.add(resource);
            if(isDeny && star)
            {
               target.add(new PolicyTerm.Prefix(prefix, null));
            }
            else
            {
               for(String action : listed)
               {
                  target.add(new PolicyTerm.Prefix(prefix, action));
               }
            }
            if(universe != null && !prefixMatchesSomething(universe, prefix, listed, isDeny && star))
            {
               throw (new PolicyParseException(where + ": prefix \"" + resource + "\" matches nothing in this app"));
            }
            continue;
         }
         if(!RESOURCE_PATTERN.matcher(resource).matches())
         {
            throw (new PolicyParseException(where + ": resource \"" + shorten(resource) + "\" must match [A-Za-z0-9_]+"));
         }
         resources.add(resource);
         if(isDeny && star)
         {
            target.add(new PolicyTerm.Base(resource));
         }
         else
         {
            for(String action : listed)
            {
               target.add(new PolicyTerm.Exact(resource + "." + action));
            }
         }
         if(isDeny && universe != null && !namedResourceExists(universe, resource, statementActions))
         {
            throw (new PolicyParseException(where + ": Deny of \"" + resource + "\" matches nothing in this app"));
         }
      }
   }



   /*******************************************************************************
    ** The concrete action names of a statement: "*" is the five standard
    ** actions (a Deny gets a Base or Prefix term for everything else besides,
    ** added by the caller).
    *******************************************************************************/
   private static Set<String> concreteActions(Set<String> statementActions)
   {
      Set<String> actions = new LinkedHashSet<>();
      for(String name : statementActions)
      {
         if(PolicyAction.WILDCARD.equals(name))
         {
            for(PolicyAction action : PolicyAction.values())
            {
               actions.add(action.getJsonName());
            }
         }
         else
         {
            actions.add(name);
         }
      }
      return (actions);
   }



   /*******************************************************************************
    ** Every action must be standard, "*", or a feature registered for every
    ** listed resource (for a prefix: for at least one match).
    *******************************************************************************/
   private static void checkActions(String where, Set<String> statementActions, Set<String> statementResources, PolicyCatalog catalog) throws PolicyParseException
   {
      for(String name : statementActions)
      {
         if(PolicyAction.WILDCARD.equals(name) || PolicyAction.fromJsonName(name).isPresent())
         {
            continue;
         }
         boolean registered = catalog != null && !statementResources.isEmpty() && statementResources.stream().allMatch(resource ->
         {
            Matcher prefixMatch = PREFIX_PATTERN.matcher(resource);
            return (prefixMatch.matches() ? catalog.hasFeatureUnderPrefix(prefixMatch.group(1), name) : catalog.hasFeature(resource, name));
         });
         if(!registered)
         {
            throw (new PolicyParseException(where + ": unknown action \"" + shorten(name) + "\""));
         }
      }
   }



   /*******************************************************************************
    ** Whether a prefix matches any name of the universe, for the listed actions
    ** (or any action).
    *******************************************************************************/
   private static boolean prefixMatchesSomething(PolicyUniverse universe, String prefix, Set<String> actions, boolean anyAction)
   {
      if(anyAction)
      {
         return (!new PolicyTerm.Prefix(prefix, null).expand(universe).isEmpty());
      }
      return (actions.stream().anyMatch(action -> !new PolicyTerm.Prefix(prefix, action).expand(universe).isEmpty()));
   }



   /*******************************************************************************
    ** Whether the universe has any permission of a named resource for the
    ** listed actions ("*" counts as any action).
    *******************************************************************************/
   private static boolean namedResourceExists(PolicyUniverse universe, String resource, Set<String> statementActions)
   {
      boolean any = statementActions.contains(PolicyAction.WILDCARD);
      for(String name : universe.names())
      {
         if(new PolicyTerm.Base(resource).matches(name) && (any || statementActions.contains(name.substring(name.lastIndexOf('.') + 1))))
         {
            return (true);
         }
      }
      return (false);
   }



   /*******************************************************************************
    ** The document as a JSON object.
    *******************************************************************************/
   static JSONObject asObject(Object document) throws PolicyParseException
   {
      if(document instanceof JSONObject object)
      {
         return (object);
      }
      if(document instanceof Map<?, ?> map)
      {
         return (new JSONObject(map));
      }
      if(document instanceof String text)
      {
         if(text.isBlank())
         {
            throw (new PolicyParseException("The document is empty"));
         }
         try
         {
            return (new JSONObject(text));
         }
         catch(JSONException e)
         {
            throw (new PolicyParseException("The document is not a JSON object"));
         }
      }
      throw (new PolicyParseException("The document is not a JSON object"));
   }



   /*******************************************************************************
    ** An array of strings, or a PolicyParseException.
    *******************************************************************************/
   private static Set<String> strings(Object value, String what) throws PolicyParseException
   {
      if(!(value instanceof JSONArray array))
      {
         throw (new PolicyParseException(what + " must be an array of strings"));
      }
      Set<String> rs = new LinkedHashSet<>();
      for(int i = 0; i < array.length(); i++)
      {
         if(!(array.opt(i) instanceof String text))
         {
            throw (new PolicyParseException(what + " must be an array of strings"));
         }
         rs.add(text);
      }
      return (rs);
   }



   /*******************************************************************************
    ** A name shortened for messages (never the whole value).
    *******************************************************************************/
   private static String shorten(String text)
   {
      return (text.length() > 40 ? text.substring(0, 40) + "..." : text);
   }



   /*******************************************************************************
    ** A short description of a found value for messages (never the whole value).
    *******************************************************************************/
   private static String describe(Object value)
   {
      if(value == null)
      {
         return ("nothing");
      }
      if(value instanceof String text)
      {
         return ("\"" + shorten(text) + "\"");
      }
      return (value.getClass().getSimpleName());
   }
}
