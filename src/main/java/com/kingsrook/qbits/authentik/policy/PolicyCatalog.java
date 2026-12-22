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
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import com.kingsrook.qqq.backend.core.actions.permissions.AvailablePermission;
import com.kingsrook.qqq.backend.core.actions.permissions.PermissionsHelper;
import com.kingsrook.qqq.backend.core.model.metadata.QBackendMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.model.metadata.dashboard.QWidgetMetaDataInterface;
import com.kingsrook.qqq.backend.core.model.metadata.layout.QAppChildMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.layout.QAppMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.permissions.MetaDataWithPermissionRules;
import com.kingsrook.qqq.backend.core.model.metadata.permissions.PermissionLevel;
import com.kingsrook.qqq.backend.core.model.metadata.permissions.QPermissionRules;
import com.kingsrook.qqq.backend.core.model.metadata.permissions.TableFeaturePermission;
import com.kingsrook.qqq.backend.core.model.metadata.permissions.TableFeaturePermissionsMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.processes.QProcessMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.reporting.QReportMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.tables.Capability;
import com.kingsrook.qqq.backend.core.model.metadata.tables.QTableMetaData;
import com.kingsrook.qqq.backend.core.utils.StringUtils;
import org.json.JSONArray;
import org.json.JSONObject;


/*******************************************************************************
 ** What a policy can grant in a QInstance (DESIGN.md section 12.4): every app,
 ** table, process, report and protected widget, with its permission base name
 ** (the policy resource) and the actions QQQ checks for it, grouped by app.
 **
 ** Unlike PermissionsHelper.getAllAvailablePermissions, hidden tables and
 ** processes are included: record actions are hidden from the nav but still
 ** permission-checked. Objects with a custom permission checker or that are
 ** NOT_PROTECTED are left out (a policy cannot grant them).
 *******************************************************************************/
public final class PolicyCatalog
{
   /** Group label of objects that are in no app. */
   public static final String OTHER = "Other";

   /** Kinds of resources. */
   public enum Kind
   {
      APP, TABLE, PROCESS, REPORT, WIDGET
   }



   /*******************************************************************************
    ** One grantable resource.
    **
    ** @param name    the policy resource (permission base name)
    ** @param label   what operators see
    ** @param kind    app, table, process, report or widget
    ** @param actions the actions QQQ checks, in canonical order
    ** @param features explicitly grantable table features, sorted by name
    ** @param note    a plain note (e.g. why an action is missing), or null
    *******************************************************************************/
   public record Resource(String name, String label, Kind kind, List<PolicyAction> actions, List<Feature> features, String note)
   {
      /*******************************************************************************
       ** A resource with only standard actions.
       *******************************************************************************/
      public Resource(String name, String label, Kind kind, List<PolicyAction> actions, String note)
      {
         this(name, label, kind, actions, List.of(), note);
      }
   }



   /*******************************************************************************
    ** A table feature's permission suffix and display label from QQQ.
    *******************************************************************************/
   public record Feature(String name, String label)
   {
   }



   /*******************************************************************************
    ** The resources of one app (or of no app: OTHER).
    *******************************************************************************/
   public record Group(String app, String label, List<Resource> resources)
   {
   }



   private static final int CACHE_SIZE = 4;

   /**
    * The last few instances' catalogs, so sign-in does not rebuild one per call. The map holds
    * strong references (a catalog refers to its instance, so weak keys would never clear), but
    * it is bounded to CACHE_SIZE entries; clearCache() releases them (tests, hot reload).
    */
   private static final Map<QInstance, Cached> CACHE = new LinkedHashMap<>(8, 0.75f, true)
   {
      @Override
      protected boolean removeEldestEntry(Map.Entry<QInstance, Cached> eldest)
      {
         return (size() > CACHE_SIZE);
      }
   };

   private final List<Group>           groups;
   private final Map<String, Resource> byName;
   private final QInstance qInstance;
   private final Set<String>           availableNames;

   /** permissionNames(), computed once: a catalog never changes after it is built. */
   private final SortedSet<String> permissionNames;

   /** availableNames and permissionNames together, sorted: what the catalog gives the permission universe. */
   private final SortedSet<String> universeNames;



   /*******************************************************************************
    ** A cached catalog with the metadata fingerprint it was built from.
    *******************************************************************************/
   private record Cached(String fingerprint, PolicyCatalog catalog)
   {
   }



   /*******************************************************************************
    ** Receives the pieces of an instance's fingerprint, in the order describe()
    ** produces them.
    *******************************************************************************/
   private interface FingerprintSink
   {
      /*******************************************************************************
       ** The next piece.
       *******************************************************************************/
      void add(String piece);
   }



   /*******************************************************************************
    ** Compares the pieces of an instance's fingerprint with a fingerprint text as
    ** they are produced, so checking that a cached catalog is still current builds
    ** no text: the same comparison as building the fingerprint and calling equals.
    *******************************************************************************/
   private static final class FingerprintMatcher implements FingerprintSink
   {
      private final String expected;

      private int     position;
      private boolean same = true;



      /*******************************************************************************
       ** Constructor.
       *******************************************************************************/
      private FingerprintMatcher(String expected)
      {
         this.expected = expected;
      }



      /*******************************************************************************
       ** {@inheritDoc}
       *******************************************************************************/
      @Override
      public void add(String piece)
      {
         if(same)
         {
            same = expected.regionMatches(position, piece, 0, piece.length());
            position += piece.length();
         }
      }



      /*******************************************************************************
       ** Whether every piece matched and nothing of the expected text is left over.
       *******************************************************************************/
      private boolean matched()
      {
         return (same && position == expected.length());
      }
   }



   /*******************************************************************************
    ** Constructor.
    *******************************************************************************/
   private PolicyCatalog(List<Group> groups, QInstance qInstance, Set<String> availableNames)
   {
      this.availableNames = Set.copyOf(availableNames);
      this.qInstance = qInstance;
      this.groups = groups;
      this.byName = new LinkedHashMap<>();
      for(Group group : groups)
      {
         for(Resource resource : group.resources())
         {
            byName.putIfAbsent(resource.name(), resource);
         }
      }

      SortedSet<String> grantable = new TreeSet<>();
      for(Resource resource : byName.values())
      {
         for(PolicyAction action : resource.actions())
         {
            grantable.add(action.permission(resource.name()));
         }
         resource.features().forEach(feature -> grantable.add(resource.name() + "." + feature.name()));
      }
      this.permissionNames = Collections.unmodifiableSortedSet(grantable);

      SortedSet<String> all = new TreeSet<>(grantable);
      all.addAll(this.availableNames);
      this.universeNames = Collections.unmodifiableSortedSet(all);
   }



   /*******************************************************************************
    ** The catalog of an instance: the cached one while the metadata it was built
    ** from is unchanged (checked on every call, see describe), else a new one.
    *******************************************************************************/
   public static PolicyCatalog of(QInstance qInstance)
   {
      Cached cached;
      synchronized(CACHE)
      {
         cached = CACHE.get(qInstance);
      }
      if(cached != null)
      {
         FingerprintMatcher matcher = new FingerprintMatcher(cached.fingerprint());
         describe(qInstance, matcher);
         if(matcher.matched())
         {
            return (cached.catalog());
         }
      }

      String        fingerprint = fingerprint(qInstance);
      PolicyCatalog built       = build(qInstance);
      synchronized(CACHE)
      {
         CACHE.put(qInstance, new Cached(fingerprint, built));
      }
      return (built);
   }



   /*******************************************************************************
    ** Forget every cached catalog (a host that changes table features in place
    ** without adding or removing metadata calls this).
    *******************************************************************************/
   public static void clearCache()
   {
      synchronized(CACHE)
      {
         CACHE.clear();
      }
   }



   /*******************************************************************************
    ** A cheap digest of what the catalog is built from: object names, table
    ** permission rules and supplemental (feature) metadata keys. A change in
    ** any of them rebuilds the catalog on the next use.
    *******************************************************************************/
   static String fingerprint(QInstance qInstance)
   {
      StringBuilder sb = new StringBuilder(16384);
      describe(qInstance, sb::append);
      return (sb.toString());
   }



   /*******************************************************************************
    ** The pieces of the fingerprint, in the instance's own (insertion) order:
    ** every table, process, app, report and widget with its permission rules, the
    ** tables' supplemental metadata keys, the processes' hidden flags and the
    ** registered table features. The same instance content always gives the same
    ** pieces; any change to it gives different ones. This runs on every
    ** PolicyCatalog.of call (every sign-in and session resume), so it creates no
    ** sorted copy and no text of its own.
    *******************************************************************************/
   private static void describe(QInstance qInstance, FingerprintSink sink)
   {
      for(Map.Entry<String, QTableMetaData> entry : qInstance.getTables().entrySet())
      {
         QTableMetaData table = entry.getValue();
         sink.add("t:");
         sink.add(String.valueOf(entry.getKey()));
         sink.add("|");
         describeRules(table.getPermissionRules(), sink);
         sink.add("|");
         if(table.getSupplementalMetaData() != null)
         {
            sink.add("[");
            for(String key : table.getSupplementalMetaData().keySet())
            {
               sink.add(String.valueOf(key));
               sink.add(",");
            }
            sink.add("]");
         }
         sink.add(";");
      }
      for(Map.Entry<String, QProcessMetaData> entry : qInstance.getProcesses().entrySet())
      {
         sink.add("p:");
         sink.add(String.valueOf(entry.getKey()));
         sink.add("|");
         describeRules(entry.getValue().getPermissionRules(), sink);
         sink.add("|");
         sink.add(String.valueOf(entry.getValue().getIsHidden()));
         sink.add(";");
      }
      for(Map.Entry<String, QAppMetaData> entry : qInstance.getApps().entrySet())
      {
         describeObject("a:", entry.getKey(), entry.getValue().getPermissionRules(), sink);
      }
      for(Map.Entry<String, QReportMetaData> entry : qInstance.getReports().entrySet())
      {
         describeObject("r:", entry.getKey(), entry.getValue().getPermissionRules(), sink);
      }
      for(Map.Entry<String, QWidgetMetaDataInterface> entry : qInstance.getWidgets().entrySet())
      {
         describeObject("w:", entry.getKey(), entry.getValue().getPermissionRules(), sink);
      }
      TableFeaturePermissionsMetaData features = TableFeaturePermissionsMetaData.of(qInstance);
      if(features != null)
      {
         for(TableFeaturePermission feature : features.getPermissions())
         {
            sink.add("f:");
            sink.add(String.valueOf(feature.getSuffix()));
            sink.add("|");
            sink.add(String.valueOf(feature.getLabel()));
            sink.add(";");
         }
      }
   }



   /*******************************************************************************
    ** One app, report or widget: its kind, name and permission rules.
    *******************************************************************************/
   private static void describeObject(String kind, String name, QPermissionRules rules, FingerprintSink sink)
   {
      sink.add(kind);
      sink.add(String.valueOf(name));
      sink.add("|");
      describeRules(rules, sink);
      sink.add(";");
   }



   /*******************************************************************************
    ** A permission rules object: its level, base name and custom checker.
    *******************************************************************************/
   private static void describeRules(QPermissionRules rules, FingerprintSink sink)
   {
      if(rules == null)
      {
         sink.add("-");
         return;
      }
      sink.add(String.valueOf(rules.getLevel()));
      sink.add(":");
      sink.add(String.valueOf(rules.getPermissionBaseName()));
      sink.add(":");
      sink.add(String.valueOf(rules.getCustomPermissionChecker()));
   }



   /*******************************************************************************
    ** Build the catalog of an instance without the cache.
    *******************************************************************************/
   public static PolicyCatalog build(QInstance qInstance)
   {
      Collection<AvailablePermission> availablePermissions = PermissionsHelper.getAllAvailablePermissions(qInstance);
      Map<String, String>                     appOfObject = appsOfObjects(qInstance);
      Map<String, Map<String, ResourceDraft>> byApp       = new LinkedHashMap<>();

      List<QAppMetaData> apps = new ArrayList<>(qInstance.getApps().values());
      apps.sort(Comparator.comparing((QAppMetaData a) -> a.getSortOrder() == null ? 500 : a.getSortOrder()).thenComparing(a -> label(a.getLabel(), a.getName())));
      for(QAppMetaData app : apps)
      {
         byApp.put(app.getName(), new LinkedHashMap<>());
      }
      byApp.put(null, new LinkedHashMap<>());

      for(QAppMetaData app : apps)
      {
         add(byApp, app.getName(), qInstance, app, Kind.APP, label(app.getLabel(), app.getName()), EnumSet.of(PolicyAction.HAS_ACCESS), null);
      }

      List<QTableMetaData> tables = new ArrayList<>(qInstance.getTables().values());
      tables.sort(Comparator.comparing(t -> label(t.getLabel(), t.getName())));
      for(QTableMetaData table : tables)
      {
         QPermissionRules rules = PermissionsHelper.getEffectivePermissionRules(table, qInstance);
         Set<PolicyAction> actions = EnumSet.noneOf(PolicyAction.class);
         String            note    = null;
         if(rules.getLevel() == PermissionLevel.HAS_ACCESS_PERMISSION)
         {
            actions.add(PolicyAction.HAS_ACCESS);
         }
         else
         {
            QBackendMetaData backend = qInstance.getBackend(table.getBackendName());
            if(table.isCapabilityEnabled(backend, Capability.TABLE_QUERY) || table.isCapabilityEnabled(backend, Capability.TABLE_GET))
            {
               actions.add(PolicyAction.READ);
            }
            if(rules.getLevel() == PermissionLevel.READ_WRITE_PERMISSIONS)
            {
               note = "This table uses one write permission instead of separate insert, edit and delete actions.";
            }
            else
            {
               if(table.isCapabilityEnabled(backend, Capability.TABLE_INSERT))
               {
                  actions.add(PolicyAction.INSERT);
               }
               if(table.isCapabilityEnabled(backend, Capability.TABLE_UPDATE))
               {
                  actions.add(PolicyAction.EDIT);
               }
               if(table.isCapabilityEnabled(backend, Capability.TABLE_DELETE))
               {
                  actions.add(PolicyAction.DELETE);
               }
            }
         }
         String baseName = StringUtils.hasContent(rules.getPermissionBaseName()) ? rules.getPermissionBaseName() : table.getName();
         Map<String, Feature> features = new TreeMap<>();
         for(AvailablePermission permission : availablePermissions)
         {
            if(permission.getName().startsWith(baseName + "."))
            {
               String suffix = permission.getName().substring(baseName.length() + 1);
               if(!suffix.isEmpty() && PolicyAction.fromJsonName(suffix).isEmpty())
               {
                  features.putIfAbsent(suffix, new Feature(suffix, permission.getPermissionType()));
               }
            }
         }
         add(byApp, appOfObject.get("table:" + table.getName()), qInstance, table, Kind.TABLE, label(table.getLabel(), table.getName()), actions, features, note);
      }

      List<QProcessMetaData> processes = new ArrayList<>(qInstance.getProcesses().values());
      processes.sort(Comparator.comparing(p -> label(p.getLabel(), p.getName())));
      for(QProcessMetaData process : processes)
      {
         String app = appOfObject.get("process:" + process.getName());
         if(app == null && process.getTableName() != null)
         {
            app = appOfObject.get("table:" + process.getTableName());
         }
         String label = label(process.getLabel(), process.getName());
         if(process.getTableName() != null && qInstance.getTable(process.getTableName()) != null)
         {
            label = label + " (" + label(qInstance.getTable(process.getTableName()).getLabel(), process.getTableName()) + " action)";
         }
         add(byApp, app, qInstance, process, Kind.PROCESS, label, EnumSet.of(PolicyAction.HAS_ACCESS), null);
      }

      List<QReportMetaData> reports = new ArrayList<>(qInstance.getReports().values());
      reports.sort(Comparator.comparing(r -> label(r.getLabel(), r.getName())));
      for(QReportMetaData report : reports)
      {
         add(byApp, appOfObject.get("report:" + report.getName()), qInstance, report, Kind.REPORT, label(report.getLabel(), report.getName()), EnumSet.of(PolicyAction.HAS_ACCESS), null);
      }

      List<QWidgetMetaDataInterface> widgets = new ArrayList<>(qInstance.getWidgets().values());
      widgets.sort(Comparator.comparing(w -> label(w.getLabel(), w.getName())));
      for(QWidgetMetaDataInterface widget : widgets)
      {
         add(byApp, appOfObject.get("widget:" + widget.getName()), qInstance, widget, Kind.WIDGET, label(widget.getLabel(), widget.getName()), EnumSet.of(PolicyAction.HAS_ACCESS), null);
      }

      List<Group> groups = new ArrayList<>();
      for(Map.Entry<String, Map<String, ResourceDraft>> entry : byApp.entrySet())
      {
         if(entry.getValue().isEmpty())
         {
            continue;
         }
         String groupLabel = entry.getKey() == null ? OTHER : label(qInstance.getApp(entry.getKey()).getLabel(), entry.getKey());
         List<Resource> resources = new ArrayList<>();
         for(ResourceDraft draft : entry.getValue().values())
         {
            resources.add(new Resource(draft.name, String.join(" / ", draft.labels), draft.kind, new ArrayList<>(draft.actions), List.copyOf(draft.features.values()), draft.note));
         }
         groups.add(new Group(entry.getKey(), groupLabel, resources));
      }
      Set<String> available = new TreeSet<>();
      availablePermissions.forEach(permission -> available.add(permission.getName()));
      return (new PolicyCatalog(groups, qInstance, available));
   }



   /*******************************************************************************
    ** A catalog of a flat set of permission names ({base}.{action}): bases that
    ** are valid resources become resources, standard actions become actions and
    ** every other action a feature. The seam for tests and golden vectors; it
    ** has no instance, so it never expands full access by itself.
    *******************************************************************************/
   public static PolicyCatalog ofPermissionNames(Collection<String> names)
   {
      return (ofPermissionNames(names, List.of()));
   }



   /*******************************************************************************
    ** As ofPermissionNames, but the host-declared names are in no resource: a
    ** dotted service name is never a table feature (granted only through the
    ** Permission key).
    *******************************************************************************/
   public static PolicyCatalog ofPermissionNames(Collection<String> names, Collection<String> hostNames)
   {
      Map<String, ResourceDraft> drafts = new TreeMap<>();
      for(String permission : names)
      {
         if(hostNames.contains(permission))
         {
            continue;
         }
         int dot = permission.lastIndexOf('.');
         if(dot <= 0 || dot == permission.length() - 1)
         {
            continue;
         }
         String base   = permission.substring(0, dot);
         String action = permission.substring(dot + 1);
         if(!PolicyParser.RESOURCE_PATTERN.matcher(base).matches())
         {
            continue;
         }
         ResourceDraft draft = drafts.computeIfAbsent(base, key -> new ResourceDraft(key, Kind.TABLE));
         draft.labels.add(base);
         PolicyAction.fromJsonName(action).ifPresentOrElse(draft.actions::add, () -> draft.features.put(action, new Feature(action, action)));
      }
      List<Resource> resources = new ArrayList<>();
      for(ResourceDraft draft : drafts.values())
      {
         resources.add(new Resource(draft.name, String.join(" / ", draft.labels), draft.kind, new ArrayList<>(draft.actions), List.copyOf(draft.features.values()), null));
      }
      return (new PolicyCatalog(drafts.isEmpty() ? List.of() : List.of(new Group(null, OTHER, resources)), null, new TreeSet<>(names)));
   }



   /*******************************************************************************
    ** The source instance, used for live full-access expansion, not a snapshot.
    *******************************************************************************/
   public QInstance getQInstance()
   {
      return (qInstance);
   }



   /*******************************************************************************
    ** Accumulates one resource while building (several objects can share a
    ** permission base name).
    *******************************************************************************/
   private static class ResourceDraft
   {
      private final String            name;
      private final Kind              kind;
      private final Set<String>       labels  = new LinkedHashSet<>();
      private final Set<PolicyAction> actions = new TreeSet<>();
      private final Map<String, Feature> features = new TreeMap<>();
      private String                  note;



      /*******************************************************************************
       ** Constructor.
       *******************************************************************************/
      ResourceDraft(String name, Kind kind)
      {
         this.name = name;
         this.kind = kind;
      }
   }



   /*******************************************************************************
    ** Add an object under its app, unless a policy cannot grant it.
    *******************************************************************************/
   private static void add(Map<String, Map<String, ResourceDraft>> byApp, String app, QInstance qInstance, MetaDataWithPermissionRules object, Kind kind, String label,
      Set<PolicyAction> actions, String note)
   {
      add(byApp, app, qInstance, object, kind, label, actions, Map.of(), note);
   }



   /*******************************************************************************
    ** Add standard and feature actions, merging shared permission base names.
    *******************************************************************************/
   private static void add(Map<String, Map<String, ResourceDraft>> byApp, String app, QInstance qInstance, MetaDataWithPermissionRules object, Kind kind, String label,
      Set<PolicyAction> actions, Map<String, Feature> features, String note)
   {
      QPermissionRules rules = PermissionsHelper.getEffectivePermissionRules(object, qInstance);
      if(rules == null || rules.getLevel() == null || rules.getLevel() == PermissionLevel.NOT_PROTECTED || rules.getCustomPermissionChecker() != null || (actions.isEmpty() && features.isEmpty()))
      {
         return;
      }
      String name = StringUtils.hasContent(rules.getPermissionBaseName()) ? rules.getPermissionBaseName() : nameOf(object);
      if(!PolicyParser.RESOURCE_PATTERN.matcher(name).matches())
      {
         return;
      }

      ////////////////////////////////////////////////////////////////////
      // a base name shared with an object already listed (in any app) //
      // joins that entry, so a resource appears once                  //
      ////////////////////////////////////////////////////////////////////
      for(Map<String, ResourceDraft> resources : byApp.values())
      {
         ResourceDraft existing = resources.get(name);
         if(existing != null)
         {
            existing.labels.add(label);
            existing.actions.addAll(actions);
            existing.features.putAll(features);
            return;
         }
      }

      ResourceDraft draft = new ResourceDraft(name, kind);
      draft.labels.add(label);
      draft.actions.addAll(actions);
      draft.features.putAll(features);
      draft.note = note;
      byApp.computeIfAbsent(byApp.containsKey(app) ? app : null, k -> new LinkedHashMap<>()).put(name, draft);
   }



   /*******************************************************************************
    ** Which app directly lists each object ("table:x", "process:y", ...): app
    ** children (sections included) and app widgets. The first app wins.
    *******************************************************************************/
   private static Map<String, String> appsOfObjects(QInstance qInstance)
   {
      Map<String, String> rs = new LinkedHashMap<>();
      for(QAppMetaData app : qInstance.getApps().values())
      {
         if(app.getChildren() != null)
         {
            for(QAppChildMetaData child : app.getChildren())
            {
               String type = child instanceof QTableMetaData ? "table" : child instanceof QProcessMetaData ? "process" : child instanceof QReportMetaData ? "report" : null;
               if(type != null)
               {
                  rs.putIfAbsent(type + ":" + child.getName(), app.getName());
               }
            }
         }
         if(app.getWidgets() != null)
         {
            for(String widget : app.getWidgets())
            {
               rs.putIfAbsent("widget:" + widget, app.getName());
            }
         }
      }
      return (rs);
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private static String nameOf(MetaDataWithPermissionRules object)
   {
      if(object instanceof QTableMetaData t)
      {
         return (t.getName());
      }
      if(object instanceof QProcessMetaData p)
      {
         return (p.getName());
      }
      if(object instanceof QAppMetaData a)
      {
         return (a.getName());
      }
      if(object instanceof QReportMetaData r)
      {
         return (r.getName());
      }
      if(object instanceof QWidgetMetaDataInterface w)
      {
         return (w.getName());
      }
      return ("");
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private static String label(String label, String name)
   {
      return (StringUtils.hasContent(label) ? label : name);
   }



   /*******************************************************************************
    ** The groups, in app order, "Other" last.
    *******************************************************************************/
   public List<Group> getGroups()
   {
      return (groups);
   }



   /*******************************************************************************
    ** A resource by policy name, or null.
    *******************************************************************************/
   public Resource get(String name)
   {
      return (byName.get(name));
   }



   /*******************************************************************************
    ** Every QQQ permission a policy can grant here ({resource}.{action}).
    *******************************************************************************/
   public Set<String> permissionNames()
   {
      return (new TreeSet<>(permissionNames));
   }



   /*******************************************************************************
    ** The resources of a permission set this catalog does not know, or that
    ** grant an action the resource does not have (sorted, as permission names).
    *******************************************************************************/
   public Set<String> unknownPermissions(Set<String> permissions)
   {
      Set<String> rs = new TreeSet<>();
      for(String permission : permissions)
      {
         if(!permissionNames.contains(permission))
         {
            rs.add(permission);
         }
      }
      return (rs);
   }



   /*******************************************************************************
    ** Whether this resource has an explicitly registered feature action.
    *******************************************************************************/
   public boolean hasFeature(String resourceName, String actionName)
   {
      Resource resource = get(resourceName);
      return (resource != null && resource.features().stream().anyMatch(feature -> feature.name().equals(actionName)));
   }



   /*******************************************************************************
    ** The names core reports as available permissions (the catalog source), which
    ** the universe starts from.
    *******************************************************************************/
   public Set<String> availableNames()
   {
      return (availableNames);
   }



   /*******************************************************************************
    ** availableNames() and permissionNames() together, sorted and read-only: the
    ** catalog's part of the permission universe (PolicyPermissions.allPermissions),
    ** kept so a universe is a copy of this set and not a walk over every resource.
    *******************************************************************************/
   SortedSet<String> universeNames()
   {
      return (universeNames);
   }



   /*******************************************************************************
    ** Whether at least one resource whose name starts with the prefix registers
    ** this feature action (a prefix resource's feature rule).
    *******************************************************************************/
   public boolean hasFeatureUnderPrefix(String prefix, String actionName)
   {
      return (byName.values().stream().anyMatch(resource -> resource.name().startsWith(prefix)
         && resource.features().stream().anyMatch(feature -> feature.name().equals(actionName))));
   }



   /*******************************************************************************
    ** As JSON for the editor widget.
    *******************************************************************************/
   public JSONArray toJson()
   {
      JSONArray rs = new JSONArray();
      for(Group group : groups)
      {
         JSONArray resources = new JSONArray();
         for(Resource resource : group.resources())
         {
            JSONArray actions = new JSONArray();
            resource.actions().forEach(a -> actions.put(a.getJsonName()));
            JSONObject json = new JSONObject()
               .put("name", resource.name())
               .put("label", resource.label())
               .put("kind", resource.kind().name())
               .put("actions", actions);
            if(resource.kind() == Kind.TABLE || !resource.features().isEmpty())
            {
               JSONArray features = new JSONArray();
               resource.features().forEach(feature -> features.put(new JSONObject().put("name", feature.name()).put("label", feature.label())));
               json.put("features", features);
            }
            if(resource.note() != null)
            {
               json.put("note", resource.note());
            }
            resources.put(json);
         }
         rs.put(new JSONObject().put("app", group.app() == null ? JSONObject.NULL : group.app()).put("label", group.label()).put("resources", resources));
      }
      return (rs);
   }
}
