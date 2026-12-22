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

package com.kingsrook.qbits.authentik.admin;


import java.io.Serializable;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import com.kingsrook.qbits.authentik.AuthentikFeature;
import com.kingsrook.qbits.authentik.AuthentikTestSupport;
import com.kingsrook.qbits.authentik.client.AuthentikTables;
import com.kingsrook.qbits.authentik.client.FixtureActionUtil;
import com.kingsrook.qbits.authentik.permissions.AccessComparison;
import com.kingsrook.qbits.authentik.permissions.AuthentikGroupPermissionMapper;
import com.kingsrook.qbits.authentik.policy.PolicyEditorWidget;
import com.kingsrook.qbits.authentik.policy.PolicyFormat;
import com.kingsrook.qbits.authentik.policy.PolicyGenerator;
import com.kingsrook.qbits.authentik.policy.PolicyParser;
import com.kingsrook.qbits.authentik.policy.PolicyPermissions;
import com.kingsrook.qbits.authentik.policy.PolicyTestSupport;
import com.kingsrook.qbits.authentik.security.IdentityPermission;
import com.kingsrook.qqq.backend.core.actions.dashboard.RenderWidgetAction;
import com.kingsrook.qqq.backend.core.actions.permissions.AvailablePermission;
import com.kingsrook.qqq.backend.core.actions.permissions.PermissionsHelper;
import com.kingsrook.qqq.backend.core.actions.processes.RunProcessAction;
import com.kingsrook.qqq.backend.core.actions.tables.QueryAction;
import com.kingsrook.qqq.backend.core.exceptions.QException;
import com.kingsrook.qqq.backend.core.model.actions.processes.ProcessSummaryLine;
import com.kingsrook.qqq.backend.core.model.actions.processes.RunProcessInput;
import com.kingsrook.qqq.backend.core.model.actions.processes.RunProcessOutput;
import com.kingsrook.qqq.backend.core.model.actions.processes.Status;
import com.kingsrook.qqq.backend.core.model.actions.tables.query.QueryInput;
import com.kingsrook.qqq.backend.core.model.actions.widgets.RenderWidgetInput;
import com.kingsrook.qqq.backend.core.model.actions.widgets.RenderWidgetOutput;
import com.kingsrook.qqq.backend.core.model.data.QRecord;
import com.kingsrook.qqq.backend.core.model.metadata.processes.QComponentType;
import com.kingsrook.qqq.backend.core.model.metadata.processes.QFrontendStepMetaData;
import com.kingsrook.qqq.backend.core.model.session.QSession;
import com.kingsrook.qqq.backend.core.processes.implementations.etl.streamedwithfrontend.StreamedETLWithFrontendProcess;
import org.json.JSONObject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;


/*******************************************************************************
 ** The policy editor (DESIGN.md section 12.4): saving a policy to Authentik,
 ** the guardrails, the authentik_policy history row, the process and widget.
 *******************************************************************************/
class PolicyEditorTest
{
   private static final String FULL_ACCESS = "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*\"],\"Resource\":[\"*\"]}]}";
   private static final String PAGE_READ_EDIT = "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"read\",\"edit\"],\"Resource\":[\"cms_page\"]}]}";

   private AdminTestSupport t;



   /*******************************************************************************
    ** Full access requires every current grant, even when some were already in
    ** the target policy. An operator holding all grants may save it explicitly.
    *******************************************************************************/
   @Test
   void fullAccessSubsetRuleAndEditorFlag() throws Exception
   {
      String group = "kof-website-analysts";
      assertThat(PolicyEditorWidget.load(t.config, t.authentik.pk(group)).getFullAccess()).isFalse();
      assertThat(save(group, FULL_ACCESS).message()).contains("do not hold yourself", "cms_page.delete");
      assertThat(t.changes()).isEmpty();
      Set<String> all = PolicyPermissions.allPermissions(t.qInstance, t.admin().getUtil().getRuntime().getPermissionCatalog());
      Set<String> almostAll = new TreeSet<>(all);
      almostAll.remove("cms_page.delete");
      t.config.withHostPermissionSource((email, groups) -> almostAll);
      assertThat(save(group, FULL_ACCESS).message()).contains("do not hold yourself", "cms_page.delete");
      t.config.withHostPermissionSource((email, groups) -> all);
      AdminPlan plan = t.admin().plan(AdminRequest.of(AdminAction.SAVE_POLICY, t.authentik.pk(group), "because")
         .with(AuthentikAdmin.POLICY_DOCUMENT, FULL_ACCESS).with("expectedFingerprint", fingerprintOf(group)));
      assertThat(plan.isRunnable()).as(plan.getMessage()).isTrue();
      assertThat(plan.getAfter()).isEqualTo(PolicyPermissions.FULL_ACCESS_LABEL);
      assertThat(save(group, FULL_ACCESS).ok()).isTrue();
      assertThat(t.authentik.groupByName(group).getJSONObject("attributes").getString("qqq.io/policy")).isEqualTo(FULL_ACCESS);
      PolicyEditorWidget.Data widget = PolicyEditorWidget.load(t.config, t.authentik.pk(group));
      assertThat(widget.getFullAccess()).isTrue();
      assertThat(new JSONObject(widget).getBoolean("fullAccess")).isTrue();
      assertThat(policyRows().get(0).getValueInteger("permissionCount")).isEqualTo(all.size());
      assertThat(widget.getDocumentProblem()).isNull();
      assertThat(widget.getDocument()).doesNotContain(PolicyPermissions.FULL_ACCESS);
      t.config.withHostPermissionSource((email, groups) -> Set.of());
      assertThat(save(group, FULL_ACCESS).message()).contains("do not hold yourself");
      assertThat(save(group, PAGE_READ_EDIT).ok()).isTrue();
      assertThat(PolicyEditorWidget.load(t.config, t.authentik.pk(group)).getFullAccess()).isFalse();
   }



   /*******************************************************************************
    ** Adding a Deny needs no grants; removing it is a grant (the operator must hold
    ** what it withheld); a Deny that matches nothing is refused at save; removing
    ** a person from the group that carries it is the same grant.
    *******************************************************************************/
   @Test
   void denyIsFreeToAddAndRemovingItIsAGrant() throws Exception
   {
      String group = "kof-website-analysts";
      String deny  = "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":[\"*\"],\"Resource\":[\"cms_page\"]}]}";
      String none  = "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[]}";
      t.config.withHostPermissionSource((email, groups) -> Set.of());

      AuthentikAdmin.AdminResult added = save(group, deny);
      assertThat(added.ok()).as(added.message()).isTrue();
      assertThat(PolicyEditorWidget.load(t.config, t.authentik.pk(group)).getDenied()).containsExactly("cms_page: all actions");
      assertThat(t.authentik.groupByName(group).getJSONObject("attributes").getString("qqq.io/policy")).contains("\"Effect\":\"Deny\"");

      assertThat(save(group, none).message()).as("removing a Deny is a grant").contains("do not hold yourself", "cms_page.delete");
      assertThat(t.authentik.groupByName(group).getJSONObject("attributes").getString("qqq.io/policy")).contains("\"Effect\":\"Deny\"");

      Set<String> all = PolicyPermissions.allPermissions(t.qInstance, t.admin().getUtil().getRuntime().getPermissionCatalog());
      t.config.withHostPermissionSource((email, groups) -> all);
      assertThat(save(group, "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":[\"*\"],\"Resource\":[\"zzz_*\"]}]}")
         .message()).contains("matches nothing");
      assertThat(save(group, "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":[\"*\"],\"Resource\":[\"cms_pgae\"]}]}")
         .message()).contains("matches nothing");
      assertThat(save(group, none).ok()).isTrue();
   }



   /*******************************************************************************
    ** Taking a person out of the group that carries a Deny releases what it
    ** withheld, so it needs the same grants.
    *******************************************************************************/
   @Test
   void removingAMemberFromADenyGroupIsAGrant() throws Exception
   {
      String group = "kof-website-analysts";
      String deny  = "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":[\"*\"],\"Resource\":[\"cms_page\"]}]}";
      t.authentik.user(8, "member8", "member8@example.test", "internal", true, group);
      t.config.withHostPermissionSource((email, groups) -> Set.of());
      assertThat(save(group, deny).ok()).isTrue();
      AuthentikAdmin.AdminResult refused = t.admin().execute(AdminRequest.of(AdminAction.REMOVE_MEMBER, t.authentik.pk(group) + ":8", "because"));
      assertThat(refused.message()).contains("withholds permissions you do not hold yourself", "cms_page.delete");
      assertThat(t.authentik.groupNamesOf(8)).contains(group);

      Set<String> all = PolicyPermissions.allPermissions(t.qInstance, t.admin().getUtil().getRuntime().getPermissionCatalog());
      t.config.withHostPermissionSource((email, groups) -> all);
      assertThat(t.admin().execute(AdminRequest.of(AdminAction.REMOVE_MEMBER, t.authentik.pk(group) + ":8", "because")).ok()).isTrue();
   }



   /*******************************************************************************
    ** A full-access operator can grant full access. Both mapper paths, comparison
    ** and preview bases expand it, including grants outside the editor matrix.
    *******************************************************************************/
   @Test
   void fullAccessGraphClaimsComparisonAndMemberPreview() throws Exception
   {
      t.authentik.groupByName("identity-admins").getJSONObject("attributes").put("qqq.io/policy", FULL_ACCESS);
      assertThat(save("kof-website-analysts", FULL_ACCESS).ok()).isTrue();
      t.authentik.user(10, "full-member", "full@example.test", "internal", true, "kof-website-analysts", "kof-website-publishers");
      Set<String> all = PolicyPermissions.allPermissions(t.qInstance, t.admin().getUtil().getRuntime().getPermissionCatalog());
      AuthentikGroupPermissionMapper mapper = new AuthentikGroupPermissionMapper();
      assertThat(mapper.resolve(t.qInstance, List.of("kof-website-analysts"), "10", "full@example.test", true))
         .containsAll(all).containsAll(PermissionsHelper.getAllAvailablePermissionNames(t.qInstance)).doesNotContain(PolicyPermissions.FULL_ACCESS);
      t.config.withMapperEnabled(true).withMapperOverride(true);
      QSession session = new QSession();
      JSONObject claims = new JSONObject().put("groups", List.of()).put("sub", "10").put("qqq_policy", new JSONObject(FULL_ACCESS));
      mapper.customizeSession(t.qInstance, session, Map.of("jwtPayloadJsonObject", claims));
      assertThat(session.getPermissions()).containsAll(all).doesNotContain(PolicyPermissions.FULL_ACCESS);
      assertThat(AccessComparison.run(t.config, t.admin().getUtil(), t.admin().getUtil().getRuntime().getPermissionCatalog()))
         .anyMatch(row -> row.username().equals("full-member") && row.after().containsAll(all));
      Map<String, Object> member = PolicyEditorWidget.load(t.config, t.authentik.pk("kof-website-publishers")).getMembers().stream()
         .filter(row -> row.get("username").equals("full-member")).findFirst().orElseThrow();
      assertThat((List<String>) member.get("basePermissions")).containsAll(all).doesNotContain(PolicyPermissions.FULL_ACCESS);
      Map<String, Object> excluded = PolicyEditorWidget.load(t.config, t.authentik.pk("kof-website-analysts")).getMembers().stream()
         .filter(row -> row.get("username").equals("full-member")).findFirst().orElseThrow();
      assertThat((List<String>) excluded.get("basePermissions")).doesNotContain("cms_page.delete");
   }



   /*******************************************************************************
    ** Removing a full-access policy must not remove the last qualifying admin.
    *******************************************************************************/
   @Test
   void fullAccessPolicyProtectsLastAdmin() throws Exception
   {
      JSONObject attributes = t.authentik.groupByName("identity-admins").getJSONObject("attributes");
      attributes.put("qqq.io/permissions", List.of()).remove("qqq.io/policy");
      t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").put("qqq.io/policy", FULL_ACCESS);
      t.authentik.user(10, "last-admin", "last@example.test", "internal", true, "kof-website-analysts");
      assertThat(save("kof-website-analysts", "").message()).contains("leave nobody");
      assertThat(t.changes()).isEmpty();
   }



   /*******************************************************************************
    ** The operator's own group carries a policy, so the subset rule lets them
    ** grant cms_page read/edit and content access (but not delete).
    *******************************************************************************/
   @BeforeEach
   void setUp() throws Exception
   {
      t = AdminTestSupport.create(EnumSet.of(AuthentikFeature.READ, AuthentikFeature.USERS, AuthentikFeature.GROUPS, AuthentikFeature.MEMBERSHIP, AuthentikFeature.POLICIES));
      t.authentik.groupByName("identity-admins").getJSONObject("attributes").put("qqq.io/policy",
         PolicyGenerator.toCompact(PolicyGenerator.generate(List.of("cms_page.read", "cms_page.edit", "content.hasAccess", "publishPage.hasAccess"), PolicyFormat.DEFAULT)));
   }



   /*******************************************************************************
    ** The fingerprint of a group as it is now (Save Policy requires it).
    *******************************************************************************/
   private String fingerprintOf(String group)
   {
      return (com.kingsrook.qbits.authentik.admin.AuthentikSafety.groupFingerprint(t.authentik.groupByName(group)));
   }




   /*******************************************************************************
    **
    *******************************************************************************/
   private AuthentikAdmin.AdminResult save(String group, String document) throws QException
   {
      return (t.admin().execute(AdminRequest.of(AdminAction.SAVE_POLICY, t.authentik.pk(group), "because").with(AuthentikAdmin.POLICY_DOCUMENT, document)
         .with("expectedFingerprint", com.kingsrook.qbits.authentik.admin.AuthentikSafety.groupFingerprint(t.authentik.groupByName(group)))));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private List<QRecord> policyRows() throws QException
   {
      QueryInput input = new QueryInput();
      input.setTableName(t.config.applyTablePrefix(AuthentikLocalTables.POLICY));
      return (new QueryAction().execute(input).getRecords());
   }



   /*******************************************************************************
    ** Save, reload, resolve and compare a feature using simulated core metadata.
    ** The subset rule still requires the operator to hold the explicit grant.
    *******************************************************************************/
   @Test
   void featurePolicyFlowsThroughEditorAndMapper() throws Exception
   {
      List<AvailablePermission> available = new ArrayList<>(PermissionsHelper.getAllAvailablePermissions(t.qInstance));
      available.add(new AvailablePermission().withName("cms_page.analyze").withObjectType("Table").withObjectName("Pages").withPermissionType("Analyze"));
      try(MockedStatic<PermissionsHelper> helper = Mockito.mockStatic(PermissionsHelper.class, Mockito.CALLS_REAL_METHODS))
      {
         helper.when(() -> PermissionsHelper.getAllAvailablePermissions(t.qInstance)).thenReturn(available);
         String document = PAGE_READ_EDIT.replace("\"read\",\"edit\"", "\"analyze\"");
         assertThat(save("kof-website-publishers", document).message()).contains("do not hold yourself");
         t.authentik.groupByName("identity-admins").getJSONObject("attributes").put("qqq.io/policy", document);
         t.admin().getUtil().getRuntime().invalidateCache();
         AuthentikAdmin.AdminResult saved = save("kof-website-publishers", document);
         assertThat(saved.ok()).as(saved.message()).isTrue();
         assertThat(policyRows().get(0).getValueInteger("permissionCount")).isEqualTo(1);
         PolicyEditorWidget.Data widget = PolicyEditorWidget.load(t.config, t.authentik.pk("kof-website-publishers"));
         assertThat(widget.getDocument()).contains("\"Action\": [\"analyze\"]");
         assertThat(widget.getDocumentProblem()).isNull();
         assertThat(widget.getChangedInAuthentik()).isFalse();
         assertThat(save("kof-website-publishers", document).noChange()).isTrue();
         assertThat(PolicyTestSupport.names(t.admin().getUtil().groupGraph().byName("kof-website-publishers").policy())).containsExactly("cms_page.analyze");
         assertThat(AccessComparison.run(t.config, t.admin().getUtil(), t.admin().getUtil().getRuntime().getPermissionCatalog()))
            .anyMatch(row -> row.username().equals("operator") && row.after().contains("cms_page.analyze"));

         QSession session = new QSession();
         JSONObject claims = new JSONObject().put("groups", List.of("kof-website-publishers")).put("sub", "1")
            .put("qqq_policy", new JSONObject(document));
         new AuthentikGroupPermissionMapper().customizeSession(t.qInstance, session, Map.of("jwtPayloadJsonObject", claims));
         assertThat(session.getPermissions()).contains("cms_page.analyze");
      }
   }



   /*******************************************************************************
    ** Save writes the canonical compact string into the CURRENT attributes, and
    ** an authentik_policy row with the pretty document.
    *******************************************************************************/
   @Test
   void saveWritesCanonicalDocumentAndHistoryRow() throws Exception
   {
      t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").put("note", "set in the Authentik UI");

      AuthentikAdmin.AdminResult result = save("kof-website-analysts", PAGE_READ_EDIT);
      assertThat(result.ok()).as(result.message()).isTrue();
      assertThat(result.message()).isEqualTo("Policy saved to Authentik.");

      JSONObject attributes = t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes");
      assertThat(attributes.getString("note")).isEqualTo("set in the Authentik UI");
      assertThat(attributes.getString("qqq.io/policy")).isEqualTo(PolicyGenerator.toCompact(PolicyGenerator.canonical(PAGE_READ_EDIT, PolicyFormat.DEFAULT)));
      assertThat(PolicyTestSupport.names(PolicyParser.parse(attributes.get("qqq.io/policy"), PolicyFormat.DEFAULT))).containsExactlyInAnyOrder("cms_page.read", "cms_page.edit");

      List<QRecord> rows = policyRows();
      assertThat(rows).hasSize(1);
      assertThat(rows.get(0).getValueString("groupName")).isEqualTo("kof-website-analysts");
      assertThat(rows.get(0).getValueInteger("permissionCount")).isEqualTo(2);
      assertThat(rows.get(0).getValueString("policyJson")).contains("\"Action\": [\"read\"]");
      assertThat(rows.get(0).getValueString("savedBy")).isEqualTo(com.kingsrook.qbits.authentik.AuthentikTestSupport.OPERATOR);

      //////////////////////////////////////////////////////////////
      // the effective permissions of the group now include them //
      //////////////////////////////////////////////////////////////
      t.admin().getUtil().getRuntime().invalidateCache();
      assertThat(PolicyTestSupport.names(t.admin().getUtil().groupGraph().byName("kof-website-analysts").policy())).containsExactlyInAnyOrder("cms_page.read", "cms_page.edit");

      ///////////////////////////////////////////////////////////////////
      // saving it again is no change; removing it drops the attribute //
      ///////////////////////////////////////////////////////////////////
      assertThat(save("kof-website-analysts", PAGE_READ_EDIT).noChange()).isTrue();
      AuthentikAdmin.AdminResult removed = save("kof-website-analysts", "");
      assertThat(removed.message()).contains("removed");
      assertThat(t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").has("qqq.io/policy")).isFalse();
      assertThat(policyRows()).hasSize(1);
      assertThat(policyRows().get(0).getValueInteger("permissionCount")).isEqualTo(0);
   }



   /*******************************************************************************
    ** The guardrails: invalid documents, unknown resources, the subset rule,
    ** superuser groups and a stale fingerprint are refused, and nothing is sent.
    *******************************************************************************/
   @Test
   void refusals() throws Exception
   {
      assertThat(save("kof-website-analysts", "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[{\"Effect\":\"Maybe\",\"Action\":[\"read\"],\"Resource\":[\"cms_page\"]}]}").message())
         .contains("not valid").contains("Effect");
      assertThat(save("kof-website-analysts", "{\"PolicySpec\":\"other\",\"PolicyVersion\":\"1.1.0\"}").message()).contains("PolicySpec");
      assertThat(save("kof-website-analysts", PAGE_READ_EDIT.replace("cms_page", "no_such_table")).message()).contains("not permissions of this app").contains("no_such_table.read");
      assertThat(save("kof-website-analysts", PAGE_READ_EDIT.replace("\"edit\"", "\"delete\"")).message()).contains("do not hold yourself").contains("cms_page.delete");
      assertThat(save("authentik Admins", PAGE_READ_EDIT).message()).contains("Superuser groups");

      AuthentikAdmin.AdminResult stale = t.admin().execute(AdminRequest.of(AdminAction.SAVE_POLICY, t.authentik.pk("kof-website-analysts"), "because")
         .with(AuthentikAdmin.POLICY_DOCUMENT, PAGE_READ_EDIT).with("expectedFingerprint", "not-the-fingerprint"));
      assertThat(stale.message()).contains("changed");

      assertThat(t.changes()).isEmpty();
      assertThat(policyRows()).isEmpty();
   }



   /*******************************************************************************
    ** Unknown resources already in the stored policy are kept (with a note); a
    ** stored document that is invalid is replaced.
    *******************************************************************************/
   @Test
   void keptUnknownsAndInvalidStoredDocuments() throws Exception
   {
      String withGone = "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"read\"],\"Resource\":[\"gone_table\"]}]}";
      t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").put("qqq.io/policy", withGone);
      AdminPlan plan = t.admin().plan(AdminRequest.of(AdminAction.SAVE_POLICY, t.authentik.pk("kof-website-analysts"), "because")
         .with(AuthentikAdmin.POLICY_DOCUMENT, "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"read\"],\"Resource\":[\"gone_table\",\"cms_page\"]}]}").with("expectedFingerprint", fingerprintOf("kof-website-analysts")));
      assertThat(plan.isRunnable()).as(plan.getMessage()).isTrue();
      assertThat(plan.getNotes()).anyMatch(n -> n.startsWith("Adds: cms_page.read")).anyMatch(n -> n.contains("Kept although") && n.contains("gone_table.read"));

      t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").put("qqq.io/policy", "garbage");
      t.config.withHostPermissionSource((email, groups) -> PolicyPermissions.allPermissions(t.qInstance, Set.of()));
      AdminPlan replace = t.admin().plan(AdminRequest.of(AdminAction.SAVE_POLICY, t.authentik.pk("kof-website-analysts"), "because").with(AuthentikAdmin.POLICY_DOCUMENT, "").with("expectedFingerprint", fingerprintOf("kof-website-analysts")));
      assertThat(replace.isRunnable()).isTrue();
      assertThat(replace.getNotes()).anyMatch(n -> n.contains("was not valid"));
   }



   /*******************************************************************************
    ** Permission gating: without authentik.policies.manage, or without the
    ** POLICIES feature, there is no save (and no metadata).
    *******************************************************************************/
   @Test
   void gating() throws Exception
   {
      t.loginAs(com.kingsrook.qbits.authentik.AuthentikTestSupport.OPERATOR, IdentityPermission.USERS_READ, IdentityPermission.GROUPS_MANAGE, IdentityPermission.PERMISSIONS_MANAGE);
      assertThat(save("kof-website-analysts", PAGE_READ_EDIT).ok()).isFalse();
      assertThat(t.changes()).isEmpty();

      AdminTestSupport off = AdminTestSupport.create();
      assertThat(off.qInstance.getProcess("authentikEditPolicy")).isNull();
      assertThat(off.qInstance.getWidget("authentikPolicyEditor")).isNull();
      assertThat(off.qInstance.getTable("authentik_policy")).isNull();
      AuthentikAdmin.AdminResult refused = off.admin().execute(AdminRequest.of(AdminAction.SAVE_POLICY, off.authentik.pk("kof-website-analysts"), "because").with(AuthentikAdmin.POLICY_DOCUMENT, PAGE_READ_EDIT));
      assertThat(refused.ok()).isFalse();
   }



   /*******************************************************************************
    ** A second person approves policy saves when policyTwoPersonApproval is on.
    *******************************************************************************/
   @Test
   void twoPersonApproval() throws Exception
   {
      t.config.withPolicyTwoPersonApproval(true);
      AuthentikAdmin.AdminResult result = save("kof-website-analysts", PAGE_READ_EDIT);
      assertThat(result.pending()).isTrue();
      assertThat(t.changes()).isEmpty();
   }



   /*******************************************************************************
    ** The record action: prepare fills the group and fingerprint, the step shows
    ** the editor widget, Review is a dry run, Result saves.
    *******************************************************************************/
   @Test
   void editPolicyProcess() throws Exception
   {
      String groupPk = t.authentik.pk("kof-website-analysts");
      QFrontendStepMetaData details = (QFrontendStepMetaData) t.qInstance.getProcess("authentikEditPolicy").getStep("details");
      assertThat(details.getComponents()).anyMatch(c -> c.getType() == QComponentType.WIDGET && "authentikPolicyEditor".equals(c.getValues().get("widgetName")));
      assertThat(t.qInstance.getProcess("authentikEditPolicy").getTableName()).isEqualTo(t.config.applyTablePrefix(AuthentikTables.GROUP));
      assertThat(t.qInstance.getProcess("authentikEditPolicyRecord").getTableName()).isEqualTo("authentik_policy");

      RunProcessInput input = new RunProcessInput();
      input.setProcessName("authentikEditPolicy");
      input.addValue("recordIds", groupPk);
      RunProcessOutput output = new RunProcessAction().execute(input);
      assertThat(output.getValues().get("groupPk")).isEqualTo(groupPk);
      assertThat(output.getValues().get("expectedFingerprint")).isNotNull();

      input.setProcessUUID(output.getProcessUUID());
      Map<String, Serializable> form = Map.of("reason", "editors read pages", AuthentikAdmin.POLICY_DOCUMENT, PAGE_READ_EDIT);
      form.forEach(input::addValue);
      input.setStartAfterStep("details");
      output = new RunProcessAction().execute(input);
      assertThat(output.getException()).isEmpty();
      @SuppressWarnings("unchecked")
      List<ProcessSummaryLine> review = (List<ProcessSummaryLine>) output.getValues().get(StreamedETLWithFrontendProcess.FIELD_VALIDATION_SUMMARY);
      assertThat(review).anyMatch(l -> l.getStatus() == Status.OK && l.getMessage().contains("policy will be saved"));
      assertThat(review).anyMatch(l -> l.getMessage().contains("Adds: cms_page.edit, cms_page.read"));
      assertThat(t.changes()).as("review is a dry run").isEmpty();

      input.setStartAfterStep("review");
      output = new RunProcessAction().execute(input);
      assertThat(output.getException()).isEmpty();
      assertThat(PolicyTestSupport.names(PolicyParser.parse(t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").get("qqq.io/policy"), PolicyFormat.DEFAULT)))
         .containsExactlyInAnyOrder("cms_page.read", "cms_page.edit");

      ////////////////////////////////////////////////////////
      // the same action from the policy record (its group) //
      ////////////////////////////////////////////////////////
      RunProcessInput again = new RunProcessInput();
      again.setProcessName("authentikEditPolicyRecord");
      again.addValue("recordIds", String.valueOf(policyRows().get(0).getValue("id")));
      RunProcessOutput prepared = new RunProcessAction().execute(again);
      assertThat(prepared.getValues().get("groupPk")).isEqualTo(groupPk);
   }



   /*******************************************************************************
    ** The widget: catalog plus the group's live document; a change made in
    ** Authentik after the last QQQ save is flagged; invalid stored documents are
    ** reported.
    *******************************************************************************/
   @Test
   void widgetData() throws Exception
   {
      String groupPk = t.authentik.pk("kof-website-analysts");
      PolicyEditorWidget.Data empty = PolicyEditorWidget.load(t.config, groupPk);
      assertThat(empty.getType()).isEqualTo("AUTHENTIK_POLICY_EDITOR");
      assertThat(empty.getSpec()).isEqualTo("qqq-iam");
      assertThat(empty.getDocument()).isNull();
      assertThat(empty.getGroupLabel()).isEqualTo("kof-website-analysts");
      assertThat(empty.getOutputFieldName()).isEqualTo("policyDocument");
      assertThat(empty.getCatalog()).isEmpty();
      assertThat(empty.getCatalogWidget()).isEqualTo("authentikPolicyEditor");
      RenderWidgetInput catalogInput = new RenderWidgetInput();
      catalogInput.setWidgetMetaData(t.qInstance.getWidget(empty.getCatalogWidget()));
      catalogInput.setQueryParams(new java.util.HashMap<>(Map.of("accessCatalog", "true", "search", "cms_page")));
      var page = (com.kingsrook.qbits.authentik.processes.AccessEditorWidget.Data) new RenderWidgetAction().execute(catalogInput).getWidgetData();
      assertThat(page.getFields().get(0).get("total")).isEqualTo(1);
      assertThat(new JSONObject(page.getFields().get(0)).toString()).contains("cms_page.read").doesNotContain("publishPage.hasAccess");

      save("kof-website-analysts", PAGE_READ_EDIT);
      PolicyEditorWidget.Data saved = PolicyEditorWidget.load(t.config, groupPk);
      assertThat(saved.getDocument()).contains("\"cms_page\"");
      assertThat(saved.getChangedInAuthentik()).isFalse();

      t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").put("qqq.io/policy", PAGE_READ_EDIT.replace("\"edit\"", "\"insert\""));
      t.admin().getUtil().getRuntime().invalidateCache();
      assertThat(PolicyEditorWidget.load(t.config, groupPk).getChangedInAuthentik()).isTrue();

      t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").put("qqq.io/policy", "garbage");
      t.admin().getUtil().getRuntime().invalidateCache();
      PolicyEditorWidget.Data broken = PolicyEditorWidget.load(t.config, groupPk);
      assertThat(broken.getDocumentProblem()).contains("not a JSON object");
      assertThat(broken.getDocument()).isNull();
      assertThat(broken.getFullAccess()).isFalse();

      assertThat(PolicyEditorWidget.load(t.config, null).getGroupLabel()).isNull();
      assertThatThrownBy(() -> PolicyEditorWidget.load(t.config, "../x")).hasMessageContaining("Not a group id");

      RenderWidgetInput input = new RenderWidgetInput();
      input.setWidgetMetaData(t.qInstance.getWidget("authentikPolicyEditor"));
      input.setQueryParams(new java.util.HashMap<>(Map.of("groupPk", groupPk)));
      RenderWidgetOutput output = new RenderWidgetAction().execute(input);
      assertThat(output.getWidgetData().getType()).isEqualTo("AUTHENTIK_POLICY_EDITOR");
   }



   /*******************************************************************************
    ** Direct and descendant members get all other grants, including inherited
    ** policies, wildcard attributes and static permissions of direct groups.
    *******************************************************************************/
   @Test
   void memberPreviewPreservesOtherGrants() throws Exception
   {
      String group = "kof-website-analysts";
      t.authentik.groupByName(group).getJSONObject("attributes").put("qqq.io/policy", PAGE_READ_EDIT);
      t.authentik.group("child", false, List.of(), List.of(), group)
         .group("grandchild", false, List.of(), List.of(), "child")
         .group("other-parent", false, List.of(), List.of())
         .group("other", false, List.of("cms_page.*"), List.of(), "other-parent")
         .user(10, "zoe", "zoe@example.test", "internal", true, group, "child", "other")
         .user(11, "amy", "amy@example.test", "external", true, "child", "other-parent")
         .user(12, "ben", "ben@example.test", "internal", true, "grandchild")
         .user(13, "inactive", "inactive@example.test", "internal", false, group);
      t.authentik.groupByName("other-parent").getJSONObject("attributes").put("qqq.io/policy", PAGE_READ_EDIT.replace("\"read\",\"edit\"", "\"insert\""));
      t.config.withStaticGroupPermissions(Map.of("child", List.of("static.floor"), group, List.of("direct.floor")));

      PolicyEditorWidget.Data data = PolicyEditorWidget.load(t.config, t.authentik.pk(group));
      assertThat(data.getMembers()).extracting(m -> m.get("username")).containsExactly("amy", "ben", "zoe");
      assertThat(data.getMembersTruncated()).isFalse();
      assertThat(data.getMembers().get(0)).containsExactlyInAnyOrderEntriesOf(Map.of(
         "username", "amy", "label", "amy Name (amy)", "viaGroups", List.of("child"),
         "basePermissions", List.of("cms_page.insert", "kof22.analytics.hasAccess", "static.floor")));
      assertThat(data.getMembers().get(1)).containsEntry("viaGroups", List.of("grandchild"))
         .containsEntry("basePermissions", List.of("kof22.analytics.hasAccess"));
      assertThat(data.getMembers().get(2)).containsEntry("viaGroups", List.of("child", group))
         .containsEntry("basePermissions", List.of("cms_page.delete", "cms_page.edit", "cms_page.insert", "cms_page.read", "direct.floor", "kof22.analytics.hasAccess", "static.floor"));
   }



   /*******************************************************************************
    ** The cap is applied after eligibility and username ordering, and duplicate
    ** memberships do not consume multiple slots. Exactly 200 is not truncated.
    *******************************************************************************/
   @Test
   void memberPreviewCapsEligiblePeople() throws Exception
   {
      String group = "kof-website-analysts";
      t.authentik.group("child", false, List.of(), List.of(), group);
      for(int i = 199; i >= 0; i--)
      {
         String username = "person%03d".formatted(i);
         t.authentik.user(100 + i, username, username + "@example.test", "internal", true, group, "child");
      }
      t.authentik.user(400, "aaa-inactive", "inactive@example.test", "internal", false, group);
      PolicyEditorWidget.Data exact = PolicyEditorWidget.load(t.config, t.authentik.pk(group));
      assertThat(exact.getMembers()).hasSize(200);
      assertThat(exact.getMembersTruncated()).isFalse();

      t.authentik.user(401, "aaa-active", "active@example.test", "internal", true, "child");
      t.admin().getUtil().getRuntime().invalidateCache();
      FixtureActionUtil.REQUESTS.clear();
      PolicyEditorWidget.Data capped = PolicyEditorWidget.load(t.config, t.authentik.pk(group));
      assertThat(capped.getMembers()).hasSize(200);
      assertThat(capped.getMembersTruncated()).isTrue();
      assertThat(capped.getMembers()).extracting(m -> (String) m.get("username")).isSorted().doesNotContain("person199", "aaa-inactive");
      assertThat(capped.getMembers().get(0)).containsEntry("username", "aaa-active");
      List<String> queries = FixtureActionUtil.REQUESTS.stream().filter(r -> r.getURI().getPath().equals("/api/v3/core/users/"))
         .map(r -> r.getURI().getQuery()).toList();
      assertThat(queries).hasSize(3).allSatisfy(query -> assertThat(query)
         .contains("ordering=username", "is_active=true", "groups_by_pk=" + t.authentik.pk(group), "groups_by_pk=" + t.authentik.pk("child")));
   }



   /*******************************************************************************
    ** Scope restrictions apply even to inherited members; no extra user-read
    ** permission is needed beyond the editor permission.
    *******************************************************************************/
   @Test
   void memberPreviewRespectsScopeAndEditorPermission() throws Exception
   {
      String group = "kof-website-analysts";
      t.authentik.group("child", false, List.of(), List.of(), group)
         .group("scope", false, List.of(), List.of())
         .user(10, "allowed", "allowed@example.test", "internal", true, "child", "scope")
         .user(11, "wrong-path", "path@example.test", "internal", true, group, "scope")
         .user(12, "wrong-group", "group@example.test", "internal", true, group);
      t.authentik.users.get(11).put("path", "outside");
      t.config.withUserScopePathStartsWith("users").withUserScopeGroupNames(List.of("scope"));
      t.loginAs(AuthentikTestSupport.OPERATOR, IdentityPermission.POLICIES_MANAGE);
      assertThat(PolicyEditorWidget.load(t.config, t.authentik.pk(group)).getMembers())
         .extracting(m -> m.get("username")).containsExactly("allowed");

      t.loginAs(AuthentikTestSupport.OPERATOR, IdentityPermission.USERS_READ);
      FixtureActionUtil.REQUESTS.clear();
      assertThatThrownBy(() -> PolicyEditorWidget.load(t.config, t.authentik.pk(group))).hasMessageContaining("authentik.policies.manage");
      assertThat(FixtureActionUtil.REQUESTS).isEmpty();
      assertThatThrownBy(() -> t.admin().getUtil().policyPreviewUsers(List.of(t.authentik.pk(group)), 201)).hasMessageContaining("authentik.policies.manage");
      assertThat(FixtureActionUtil.REQUESTS).isEmpty();
   }



   /*******************************************************************************
    ** Bootstrap subjects retain identity grants by immutable pk or uuid; a
    ** superuser flag alone never grants QQQ permissions or leaks private fields.
    *******************************************************************************/
   @Test
   void memberPreviewIncludesBootstrapWithoutSuperuserEscalation() throws Exception
   {
      String group = "kof-website-analysts";
      t.authentik.user(10, "bootstrap-pk", "pk@example.test", "internal", true, group)
         .user(11, "bootstrap-uuid", "uuid@example.test", "internal", true, group)
         .user(12, "superuser", "superuser@example.test", "internal", true, group, "authentik Admins");
      t.authentik.users.get(11).put("uuid", "immutable-subject");
      t.config.withBootstrapOperatorSubjects("10,immutable-subject");
      List<Map<String, Object>> members = PolicyEditorWidget.load(t.config, t.authentik.pk(group)).getMembers();
      for(Map<String, Object> member : members.subList(0, 2))
      {
         assertThat((List<?>) member.get("basePermissions")).hasSize(IdentityPermission.values().length + 1);
         for(IdentityPermission permission : IdentityPermission.values())
         {
            assertThat(((List<?>) member.get("basePermissions")).contains(permission.getSessionPermission())).isTrue();
         }
      }
      assertThat(members.get(2)).containsEntry("basePermissions", List.of("kof22.analytics.hasAccess"));
      assertThat(members.get(2)).containsOnlyKeys("username", "label", "viaGroups", "basePermissions");
   }



   /*******************************************************************************
    ** The added fields serialize like the existing widget fields, including an
    ** empty member list when no group is selected and the configured mapper flag.
    *******************************************************************************/
   @Test
   void memberPreviewPayloadAndMapperFlag() throws Exception
   {
      t.config.withMapperEnabled(false);
      FixtureActionUtil.REQUESTS.clear();
      PolicyEditorWidget.Data empty = PolicyEditorWidget.load(t.config, null);
      assertThat(empty.getMembers()).isEmpty();
      assertThat(empty.getMembersTruncated()).isFalse();
      assertThat(empty.getMapperEnabled()).isFalse();
      assertThat(FixtureActionUtil.REQUESTS).isEmpty();
      t.config.withMapperEnabled(true);
      PolicyEditorWidget.Data data = PolicyEditorWidget.load(t.config, t.authentik.pk("kof-website-publishers"));
      JSONObject json = new JSONObject(data);
      assertThat(json.getBoolean("mapperEnabled")).isTrue();
      assertThat(json.getBoolean("membersTruncated")).isFalse();
      assertThat(json.getJSONArray("members").getJSONObject(0).keySet()).containsExactlyInAnyOrder("username", "label", "viaGroups", "basePermissions");
   }


   ////////////////////////////////////////////////////////////////////////////
   // review round 2: edges of the Deny rules                                //
   ////////////////////////////////////////////////////////////////////////////
   private static final String DENY_PAGE_ALL    = "{\"Effect\":\"Deny\",\"Action\":[\"*\"],\"Resource\":[\"cms_page\"]}";
   private static final String DENY_PAGE_DELETE = "{\"Effect\":\"Deny\",\"Action\":[\"delete\"],\"Resource\":[\"cms_page\"]}";
   private static final String DENY_USERS       = "{\"Effect\":\"Deny\",\"Permission\":[\"authentik.users.manage.hasAccess\"]}";
   private static final String BAD_STATEMENT    = "{\"Effect\":\"Maybe\"}";
   private static final String NO_STATEMENTS    = "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[]}";



   /*******************************************************************************
    ** A policy document from statements.
    *******************************************************************************/
   private static String policyOf(String... statements)
   {
      return ("{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\",\"Statement\":[" + String.join(",", statements) + "]}");
   }



   /*******************************************************************************
    ** Put a policy straight onto a group (as if edited in the Authentik UI).
    *******************************************************************************/
   private void setPolicy(String group, String document) throws QException
   {
      t.authentik.groupByName(group).getJSONObject("attributes").put("qqq.io/policy", document);
      t.admin().getUtil().getRuntime().invalidateCache();
   }



   /*******************************************************************************
    ** The operator is denied cms_page.delete by their own group but holds it
    ** through the host source: the Deny on analysts cannot be released by them.
    *******************************************************************************/
   @Test
   void operatorDeniedByPolicyCannotReleaseDenyThroughHostSource() throws Exception
   {
      setPolicy("kof-website-analysts", policyOf(DENY_PAGE_ALL));
      setPolicy("kof-website-publishers", policyOf(DENY_PAGE_DELETE));
      Set<String> all = PolicyPermissions.allPermissions(t.qInstance, t.admin().getUtil().getRuntime().getPermissionCatalog());
      t.config.withHostPermissionSource((email, groups) -> all);
      assertThat(save("kof-website-analysts", NO_STATEMENTS).message()).contains("do not hold yourself", "cms_page.delete");
   }



   /*******************************************************************************
    ** Same through a static group fallback.
    *******************************************************************************/
   @Test
   void operatorDeniedByPolicyCannotReleaseDenyThroughStaticFallback() throws Exception
   {
      setPolicy("kof-website-analysts", policyOf(DENY_PAGE_ALL));
      setPolicy("kof-website-publishers", policyOf(DENY_PAGE_DELETE));
      t.config.withStaticGroupPermissions(Map.of("identity-admins", List.of("cms_page.delete")));
      assertThat(save("kof-website-analysts", NO_STATEMENTS).message()).contains("do not hold yourself", "cms_page.delete");
   }



   /*******************************************************************************
    ** A bootstrap (break-glass) operator is exempt from a Deny on authentik.* names:
    ** they still hold them, so they can repair or release such a Deny.
    *******************************************************************************/
   @Test
   void bootstrapOperatorIsExemptFromDenyOnIdentityNames() throws Exception
   {
      setPolicy("kof-website-analysts", policyOf(DENY_USERS));
      setPolicy("kof-website-publishers", policyOf(DENY_USERS));
      t.config.withBootstrapOperatorSubjects("1");
      assertThat(save("kof-website-analysts", NO_STATEMENTS).ok()).as("break-glass: bootstrap names are never denied, so the operator can release this Deny").isTrue();
   }



   /*******************************************************************************
    ** A custom policy attribute is reserved like qqq.io/*: neither editable nor
    ** deletable through Edit Group or Edit User other attributes.
    *******************************************************************************/
   @Test
   void customPolicyAttributeIsReserved() throws Exception
   {
      t.config.withPolicyAttribute("myapp/policy");
      String document = policyOf(DENY_PAGE_ALL);
      String group    = "kof-website-analysts";
      t.authentik.groupByName(group).getJSONObject("attributes").put("myapp/policy", document);
      t.authentik.users.get(3).getJSONObject("attributes").put("myapp/policy", document);
      t.admin().getUtil().getRuntime().invalidateCache();

      String pk = t.authentik.pk(group);
      assertThat(t.admin().execute(AdminRequest.of(AdminAction.EDIT_GROUP, pk, "x").with("otherAttributes", "{\"myapp/policy\": \"x\"}")).message()).contains("reserved");
      AuthentikAdmin.AdminResult omitted = t.admin().execute(AdminRequest.of(AdminAction.EDIT_GROUP, pk, "x").with("otherAttributes", "{\"owner\": \"x\"}"));
      assertThat(omitted.ok()).as(omitted.message()).isTrue();
      assertThat(t.authentik.groupByName(group).getJSONObject("attributes").getString("myapp/policy")).isEqualTo(document);

      assertThat(t.admin().execute(AdminRequest.of(AdminAction.EDIT_USER, "3", "x").with("otherAttributes", "{\"myapp/policy\": \"x\"}")).message()).contains("reserved");
      AuthentikAdmin.AdminResult userOmitted = t.admin().execute(AdminRequest.of(AdminAction.EDIT_USER, "3", "x").with("otherAttributes", "{\"team\": \"x\"}"));
      assertThat(userOmitted.ok()).as(userOmitted.message()).isTrue();
      assertThat(t.authentik.users.get(3).getJSONObject("attributes").getString("myapp/policy")).isEqualTo(document);
   }



   /*******************************************************************************
    ** An invalid stored policy voids its members; taking a member out of it, or a
    ** child out from under it, un-voids them, which is a grant of everything.
    *******************************************************************************/
   @Test
   void removingAMemberFromAVoidGroupIsAGrant() throws Exception
   {
      String group = "kof-website-analysts";
      setPolicy(group, policyOf(DENY_PAGE_ALL, BAD_STATEMENT));
      t.authentik.user(8, "member8", "member8@example.test", "internal", true, group);
      t.admin().getUtil().getRuntime().invalidateCache();
      AuthentikAdmin.AdminResult refused = t.admin().execute(AdminRequest.of(AdminAction.REMOVE_MEMBER, t.authentik.pk(group) + ":8", "because"));
      assertThat(refused.message()).contains("withholds permissions you do not hold yourself");
      assertThat(t.authentik.groupNamesOf(8)).contains(group);
   }



   /*******************************************************************************
    ** Removing a parent link to a void group is the same grant.
    *******************************************************************************/
   @Test
   void removingAParentLinkToAVoidGroupIsAGrant() throws Exception
   {
      setPolicy("kof-website-analysts", policyOf(DENY_PAGE_ALL, BAD_STATEMENT));
      t.authentik.group("kof-child", false, List.of(), List.of(), "kof-website-analysts");
      t.admin().getUtil().getRuntime().invalidateCache();
      AuthentikAdmin.AdminResult refused = t.admin().execute(AdminRequest.of(AdminAction.EDIT_GROUP, t.authentik.pk("kof-child"), "x").with("parents", "none"));
      assertThat(refused.message()).contains("withholds permissions you do not hold yourself");
   }



   /*******************************************************************************
    ** Saving a valid document over an invalid stored one un-voids the group's
    ** members, so the operator must hold what that releases.
    *******************************************************************************/
   @Test
   void savingOverAnInvalidStoredPolicyIsAGrant() throws Exception
   {
      setPolicy("kof-website-analysts", policyOf(DENY_PAGE_ALL, BAD_STATEMENT));
      String message = save("kof-website-analysts", PAGE_READ_EDIT).message();
      assertThat(message).contains("do not hold yourself");
      assertThat(message).as("only the release of the void group can produce this name").contains("cms_page.delete");
      assertThat(message).as("the operator holds what the document adds").doesNotContain("cms_page.read");
   }



   /*******************************************************************************
    ** Generate Policy never silently drops the Deny of a document that is not valid.
    *******************************************************************************/
   @Test
   void generatePolicyRefusesAVoidStoredPolicy() throws Exception
   {
      setPolicy("kof-website-analysts", policyOf(DENY_PAGE_ALL, BAD_STATEMENT));
      t.config.withHostPermissionSource((email, groups) -> Set.of("cms_page.read"));
      AuthentikAdmin.AdminResult result = t.admin().execute(t.admin().withGeneratedPolicy(AdminRequest.of(AdminAction.SAVE_POLICY, t.authentik.pk("kof-website-analysts"), "seed")));
      assertThat(result.message()).contains("stored policy is not valid");
   }



   /*******************************************************************************
    ** Save Policy always carries the fingerprint of what the operator reviewed.
    *******************************************************************************/
   @Test
   void savePolicyRequiresTheExpectedFingerprint() throws Exception
   {
      AuthentikAdmin.AdminResult result = t.admin().execute(AdminRequest.of(AdminAction.SAVE_POLICY, t.authentik.pk("kof-website-analysts"), "because")
         .with(AuthentikAdmin.POLICY_DOCUMENT, policyOf(DENY_PAGE_ALL)));
      assertThat(result.message()).contains("expectedFingerprint");
   }



   /*******************************************************************************
    ** A user's group that is missing from the cached graph voids the policy grants
    ** (its Deny cannot be seen), instead of being skipped.
    *******************************************************************************/
   @Test
   void groupMissingFromTheGraphVoidsPolicyGrants() throws Exception
   {
      t.authentik.user(10, "ghost-member", "ghost@example.test", "internal", true, "identity-admins");
      t.admin().getUtil().getRuntime().invalidateCache();
      AuthentikGroupPermissionMapper mapper = new AuthentikGroupPermissionMapper();
      assertThat(mapper.resolve(t.qInstance, List.of("identity-admins"), "10", "ghost@example.test", true)).contains("cms_page.read");
      assertThat(mapper.resolve(t.qInstance, List.of("identity-admins", "ghost-group"), "10", "ghost@example.test", true)).doesNotContain("cms_page.read");
   }




   /*******************************************************************************
    ** A sign-in session for the given groups with the policy claim.
    *******************************************************************************/
   private QSession signIn(String claimPolicy, Set<String> existing, String sub, String... groups) throws Exception
   {
      t.config.withMapperEnabled(true).withMapperOverride(true);
      JSONObject claims = new JSONObject().put("groups", List.of(groups)).put("sub", sub).put("qqq_policy", claimPolicy == null ? JSONObject.NULL : new JSONObject(claimPolicy));
      if(claimPolicy == null)
      {
         claims.remove("qqq_policy");
      }
      QSession session = new QSession();
      if(existing != null)
      {
         session.setPermissions(existing);
      }
      new AuthentikGroupPermissionMapper().customizeSession(t.qInstance, session, Map.of("jwtPayloadJsonObject", claims));
      return (session);
   }



   /*******************************************************************************
    ** A Deny in the group graph beats an Allow in the claim.
    *******************************************************************************/
   @Test
   void graphDenyBeatsClaimAllow() throws Exception
   {
      setPolicy("kof-website-analysts", policyOf(DENY_PAGE_ALL));
      String claim = policyOf("{\"Effect\":\"Allow\",\"Action\":[\"read\"],\"Resource\":[\"cms_page\"]}");
      assertThat(signIn(claim, null, "100", "kof-website-analysts").getPermissions()).doesNotContain("cms_page.read");
   }



   /*******************************************************************************
    ** A Deny in the claim beats a qqq.io/permissions grant read from the graph, and
    ** the session's own earlier permissions.
    *******************************************************************************/
   @Test
   void claimDenyBeatsAttributeGrantAndExistingPermissions() throws Exception
   {
      t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").put("qqq.io/permissions", new org.json.JSONArray(List.of("cms_page.read", "cms_page.edit")));
      t.admin().getUtil().getRuntime().invalidateCache();
      QSession open = signIn(null, null, "100", "kof-website-analysts");
      assertThat(open.getPermissions()).contains("cms_page.read", "cms_page.edit");
      QSession denied = signIn(policyOf("{\"Effect\":\"Deny\",\"Action\":[\"read\"],\"Resource\":[\"cms_page\"]}"), Set.of("cms_page.read", "other.keep"), "100", "kof-website-analysts");
      assertThat(denied.getPermissions()).doesNotContain("cms_page.read").contains("cms_page.edit", "other.keep");
   }



   /*******************************************************************************
    ** An invalid claim voids the graph's grants and the session's earlier ones.
    *******************************************************************************/
   @Test
   void voidClaimVoidsGraphGrantsAndExistingPermissions() throws Exception
   {
      t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").put("qqq.io/permissions", new org.json.JSONArray(List.of("cms_page.read")));
      t.admin().getUtil().getRuntime().invalidateCache();
      QSession voided = signIn(policyOf(BAD_STATEMENT), Set.of("other.keep"), "100", "kof-website-analysts");
      assertThat(voided.getPermissions()).doesNotContain("cms_page.read", "other.keep");
   }



   /*******************************************************************************
    ** A Deny subtracts static group fallbacks too; only the bootstrap identity
    ** permissions (break-glass) are exempt (documented in POLICY-FORMAT.md).
    *******************************************************************************/
   @Test
   void staticFallbackIsSubtractedBootstrapIsNot() throws Exception
   {
      t.authentik.user(10, "boot", "boot@example.test", "internal", true, "identity-admins");
      t.config.withStaticGroupPermissions(Map.of("kof-website-analysts", List.of("cms_page.read")));
      t.config.withBootstrapOperatorSubjects("10");
      String deny = policyOf("{\"Effect\":\"Deny\",\"Action\":[\"read\"],\"Resource\":[\"cms_page\"]}", DENY_USERS);
      QSession session = signIn(deny, null, "10", "kof-website-analysts", "identity-admins");
      assertThat(session.getPermissions()).as("a static group fallback is a grant like any other").doesNotContain("cms_page.read");
      assertThat(session.getPermissions()).as("only bootstrap (break-glass) is exempt").contains("authentik.users.manage.hasAccess");
   }



   /*******************************************************************************
    ** While the cut-over guard blocks, sign-in gets today's access from the host,
    ** minus every valid Deny (a Deny cannot defeat the guard's purpose).
    *******************************************************************************/
   @Test
   void guardBlockedBranchStillAppliesAValidDeny() throws Exception
   {
      t.config.withCutoverGuardGroups(List.of("kof-website-analysts"));
      t.config.withHostPermissionSource((email, groups) -> Set.of("cms_page.read"));
      t.config.withMapperEnabled(true).withMapperOverride(false);
      t.authentik.user(11, "guarded", "guarded@example.test", "internal", true, "kof-website-analysts");
      t.admin().getUtil().getRuntime().invalidateCache();
      t.admin().getUtil().getRuntime().setMapperState(null);
      JSONObject claims = new JSONObject().put("groups", List.of("kof-website-analysts")).put("sub", "11").put("email", "guarded@example.test")
         .put("qqq_policy", new JSONObject(policyOf("{\"Effect\":\"Deny\",\"Action\":[\"read\"],\"Resource\":[\"cms_page\"]}")));
      QSession session = new QSession();
      new AuthentikGroupPermissionMapper().customizeSession(t.qInstance, session, Map.of("jwtPayloadJsonObject", claims));
      assertThat(session.getPermissions()).as("a Deny only removes access: it is applied even while the guard blocks").doesNotContain("cms_page.read");

      ///////////////////////////////////////////////////////////////////////
      // one invalid policy elsewhere blocks the guard but must not switch   //
      // off the valid Deny of a different user                              //
      ///////////////////////////////////////////////////////////////////////
      setPolicy("kof-website-publishers", policyOf(BAD_STATEMENT));
      t.admin().getUtil().getRuntime().setMapperState(null);
      QSession again = new QSession();
      new AuthentikGroupPermissionMapper().customizeSession(t.qInstance, again, Map.of("jwtPayloadJsonObject", claims));
      assertThat(again.getPermissions()).doesNotContain("cms_page.read");
   }



   /*******************************************************************************
    ** The typed API tells void from absent and applies a Deny to the host's own
    ** permissions.
    *******************************************************************************/
   @Test
   void resolveResultCarriesVoidAndDenials() throws Exception
   {
      setPolicy("kof-website-analysts", policyOf(DENY_PAGE_ALL));
      AuthentikGroupPermissionMapper mapper = new AuthentikGroupPermissionMapper();
      com.kingsrook.qbits.authentik.policy.PolicyResult denied = mapper.resolveResult(t.qInstance, List.of("kof-website-analysts"), "100", "x@example.test", true);
      assertThat(denied.isVoid()).isFalse();
      assertThat(denied.apply(Set.of("cms_page.read", "service.send"))).contains("service.send").doesNotContain("cms_page.read");
      com.kingsrook.qbits.authentik.policy.PolicyResult unknown = mapper.resolveResult(t.qInstance, List.of("kof-website-analysts", "ghost"), "100", "x@example.test", true);
      assertThat(unknown.isVoid()).isTrue();
      assertThat(unknown.apply(Set.of("service.send"))).isEmpty();
   }





   /*******************************************************************************
    ** A Deny in a grandparent is released when the link to its child is removed.
    *******************************************************************************/
   @Test
   void removingTheLinkBelowAGrandparentDenyIsAGrant() throws Exception
   {
      setPolicy("kof-website-analysts", policyOf(DENY_PAGE_ALL));
      t.authentik.group("kof-middle", false, List.of(), List.of(), "kof-website-analysts");
      t.authentik.group("kof-leaf", false, List.of(), List.of(), "kof-middle");
      t.admin().getUtil().getRuntime().invalidateCache();
      AuthentikAdmin.AdminResult refused = t.admin().execute(AdminRequest.of(AdminAction.EDIT_GROUP, t.authentik.pk("kof-leaf"), "x").with("parents", "none"));
      assertThat(refused.message()).contains("withholds permissions you do not hold yourself", "cms_page.delete");
   }



   /*******************************************************************************
    ** The group fingerprint covers a custom policy attribute outside qqq.io/.
    *******************************************************************************/
   @Test
   void fingerprintCoversTheConfiguredPolicyAttribute() throws Exception
   {
      t.config.withPolicyAttribute("myapp/policy");
      String group = "kof-website-analysts";
      t.authentik.groupByName(group).getJSONObject("attributes").put("myapp/policy", policyOf(DENY_PAGE_ALL));
      t.admin().getUtil().getRuntime().invalidateCache();
      String before = com.kingsrook.qbits.authentik.admin.AuthentikSafety.groupFingerprint(t.authentik.groupByName(group), "myapp/policy");
      t.authentik.groupByName(group).getJSONObject("attributes").put("myapp/policy", policyOf(DENY_PAGE_DELETE));
      t.admin().getUtil().getRuntime().invalidateCache();
      assertThat(com.kingsrook.qbits.authentik.admin.AuthentikSafety.groupFingerprint(t.authentik.groupByName(group), "myapp/policy")).isNotEqualTo(before);
      AuthentikAdmin.AdminResult stale = t.admin().execute(AdminRequest.of(AdminAction.SAVE_POLICY, t.authentik.pk(group), "because")
         .with(AuthentikAdmin.POLICY_DOCUMENT, policyOf(DENY_PAGE_ALL)).with("expectedFingerprint", before));
      assertThat(stale.message()).contains("was changed");
   }



   /*******************************************************************************
    ** resolveResult reports the full rules: a user with only an Allow is neither
    ** absent nor void.
    *******************************************************************************/
   @Test
   void resolveResultReportsAbsentAndVoidFromTheFullRules() throws Exception
   {
      AuthentikGroupPermissionMapper mapper = new AuthentikGroupPermissionMapper();
      setPolicy("kof-website-analysts", PAGE_READ_EDIT);
      com.kingsrook.qbits.authentik.policy.PolicyResult allowOnly = mapper.resolveResult(t.qInstance, List.of("kof-website-analysts"), "100", "x@example.test", true);
      assertThat(allowOnly.isAbsent()).isFalse();
      assertThat(allowOnly.isVoid()).isFalse();
      assertThat(allowOnly.rules().hasDeny()).isFalse();
      assertThat(allowOnly.rules().isEmpty()).isFalse();
      setPolicy("kof-website-analysts", NO_STATEMENTS);
      t.authentik.groupByName("kof-website-analysts").getJSONObject("attributes").remove("qqq.io/policy");
      t.admin().getUtil().getRuntime().invalidateCache();
      assertThat(mapper.resolveResult(t.qInstance, List.of("kof-website-analysts"), "100", "x@example.test", true).isAbsent()).isTrue();
   }





   /*******************************************************************************
    ** The cut-over guard blocks, one of the user's groups has a document with no
    ** Statement (void), another has a Deny, and the host source returns the denied
    ** permission: nothing but break-glass is granted, the denied permission above all.
    *******************************************************************************/
   @Test
   void blockedAndVoidGrantsNothingBeyondBreakGlass() throws Exception
   {
      t.config.withCutoverGuardGroups(List.of("kof-website-analysts"));
      Set<String> hostPermissions = Set.of("cms_page.read", "cms_page.edit");
      t.config.withHostPermissionSource((email, groups) -> hostPermissions);
      t.config.withStaticGroupPermissions(Map.of("kof-website-analysts", List.of("cms_page.read", "static.keep")));
      t.config.withMapperEnabled(true).withMapperOverride(false);
      setPolicy("kof-website-analysts", policyOf("{\"Effect\":\"Deny\",\"Action\":[\"read\"],\"Resource\":[\"cms_page\"]}"));
      setPolicy("kof-website-publishers", "{\"PolicySpec\":\"qqq-iam\",\"PolicyVersion\":\"1.1.0\"}");
      t.authentik.user(12, "blocker", "blocker@example.test", "internal", true, "kof-website-analysts");
      t.admin().getUtil().getRuntime().invalidateCache();
      t.admin().getUtil().getRuntime().setMapperState(null);
      assertThat(AccessComparison.state(t.admin().getUtil().getRuntime(), t.admin().getUtil()).status()).as("the guard is really blocking").isEqualTo(AccessComparison.Status.BLOCKED);
      JSONObject claims = new JSONObject().put("groups", List.of("kof-website-analysts", "kof-website-publishers")).put("sub", "100").put("email", "x@example.test");
      QSession session = new QSession();
      session.setPermissions(Set.of("other.keep"));
      new AuthentikGroupPermissionMapper().customizeSession(t.qInstance, session, Map.of("jwtPayloadJsonObject", claims));
      assertThat(session.getPermissions()).as("blocked + void: floor, host and earlier permissions are all cleared").isEmpty();
   }





   /*******************************************************************************
    ** A bootstrap (break-glass) operator keeps every identity permission when their
    ** own group is void or denies authentik.*, so they can still repair policies.
    *******************************************************************************/
   @Test
   void bootstrapOperatorKeepsBreakGlassWhenTheirGroupIsVoidOrDenied() throws Exception
   {
      t.config.withBootstrapOperatorSubjects("1");
      List<String> identity = java.util.Arrays.stream(IdentityPermission.values()).map(IdentityPermission::getSessionPermission).toList();
      setPolicy("kof-website-publishers", policyOf(BAD_STATEMENT));
      assertThat(t.admin().operator().permissions()).as("void group").containsAll(identity);
      setPolicy("kof-website-publishers", policyOf("{\"Effect\":\"Deny\",\"Permission\":[\"authentik.policies.manage.hasAccess\",\"authentik.users.manage.hasAccess\"]}"));
      assertThat(t.admin().operator().permissions()).as("denied identity names").containsAll(identity);
      assertThat(t.admin().operator().denials().hasDeny()).isTrue();
   }



   /*******************************************************************************
    ** Break-glass survives a void policy at sign-in with a real bootstrap user.
    *******************************************************************************/
   @Test
   void bootstrapUserKeepsOnlyBreakGlassUnderVoid() throws Exception
   {
      t.authentik.user(10, "boot10", "boot10@example.test", "internal", true, "kof-website-analysts");
      t.config.withBootstrapOperatorSubjects("10");
      setPolicy("kof-website-analysts", policyOf(BAD_STATEMENT));
      List<String> identity = java.util.Arrays.stream(IdentityPermission.values()).map(IdentityPermission::getSessionPermission).toList();
      QSession session = signIn(null, Set.of("other.keep"), "10", "kof-website-analysts");
      assertThat(session.getPermissions()).containsExactlyInAnyOrderElementsOf(identity);
   }



   /*******************************************************************************
    ** An invalid CLAIM alone voids the user (the graph is valid) and clears the
    ** floors too.
    *******************************************************************************/
   @Test
   void voidClaimAloneClearsFloorsAndEarlierPermissions() throws Exception
   {
      t.config.withStaticGroupPermissions(Map.of("kof-website-analysts", List.of("static.keep")));
      QSession fine = signIn(null, Set.of("other.keep"), "100", "kof-website-analysts");
      assertThat(fine.getPermissions()).contains("static.keep", "other.keep");
      QSession voided = signIn(policyOf(BAD_STATEMENT), Set.of("other.keep"), "100", "kof-website-analysts");
      assertThat(voided.getPermissions()).isEmpty();
   }



   /*******************************************************************************
    ** The cut-over guard cannot run (the client throws): its last known real state
    ** stands; with none it blocks, and blocking withholds the policies' grants.
    *******************************************************************************/
   @Test
   void guardErrorAtSignInUsesLastKnownStateOrBlocks() throws Exception
   {
      AuthentikGroupPermissionMapper broken = new AuthentikGroupPermissionMapper()
      {
         @Override
         protected com.kingsrook.qbits.authentik.client.AuthentikActionUtil client(com.kingsrook.qqq.backend.core.model.metadata.QInstance qInstance)
         {
            throw (new IllegalStateException("boom"));
         }
      };
      t.config.withMapperEnabled(true).withMapperOverride(true);
      t.config.withHostPermissionSource((email, groups) -> Set.of("host.today"));
      String claimPolicy = policyOf("{\"Effect\":\"Allow\",\"Action\":[\"read\"],\"Resource\":[\"cms_page\"]}");
      JSONObject claims = new JSONObject().put("groups", List.of()).put("sub", "100").put("email", "x@example.test").put("qqq_policy", new JSONObject(claimPolicy));
      var runtime = com.kingsrook.qbits.authentik.AuthentikRuntime.forBackend(t.config.getApiBackendName());
      runtime.markMapperInvoked();

      runtime.setMapperState(new AccessComparison.State(AccessComparison.Status.ACTIVE, "recent", java.time.Instant.now()));
      QSession active = new QSession();
      broken.customizeSession(t.qInstance, active, Map.of("jwtPayloadJsonObject", claims));
      assertThat(active.getPermissions()).as("last known ACTIVE: the claim's grants apply").contains("cms_page.read").doesNotContain("host.today");

      runtime.setMapperState(null);
      QSession blocked = new QSession();
      broken.customizeSession(t.qInstance, blocked, Map.of("jwtPayloadJsonObject", claims));
      assertThat(blocked.getPermissions()).as("no known state: blocked, today's access").contains("host.today").doesNotContain("cms_page.read");
   }

}
