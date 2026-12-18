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
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import com.kingsrook.qbits.authentik.AuthentikFeature;
import com.kingsrook.qbits.authentik.AuthentikQBitConfig;
import com.kingsrook.qbits.authentik.AuthentikRuntime;
import com.kingsrook.qbits.authentik.client.AuthentikActionUtil;
import com.kingsrook.qbits.authentik.client.AuthentikJson;
import com.kingsrook.qbits.authentik.client.AuthentikRedactor;
import com.kingsrook.qbits.authentik.client.AuthentikTables;
import com.kingsrook.qbits.authentik.permissions.EffectivePermissionResolver;
import com.kingsrook.qbits.authentik.permissions.GroupGraph;
import com.kingsrook.qbits.authentik.policy.PolicyFormat;
import com.kingsrook.qbits.authentik.policy.PolicyGenerator;
import com.kingsrook.qbits.authentik.policy.PolicyParseException;
import com.kingsrook.qbits.authentik.policy.PolicyParser;
import com.kingsrook.qbits.authentik.policy.PolicyPermissions;
import com.kingsrook.qbits.authentik.policy.PolicyRules;
import com.kingsrook.qbits.authentik.policy.PolicyStore;
import com.kingsrook.qbits.authentik.policy.PolicyTerm;
import com.kingsrook.qbits.authentik.policy.PolicyUniverse;
import com.kingsrook.qbits.authentik.security.AuthentikGuard;
import com.kingsrook.qbits.authentik.security.IdentityPermission;
import com.kingsrook.qbits.authentik.security.WriteAuthorization;
import com.kingsrook.qbits.authentik.sync.AuthentikInvitationAssignments;
import com.kingsrook.qbits.authentik.sync.AuthentikWebhookInbox;
import com.kingsrook.qqq.backend.core.actions.tables.InsertAction;
import com.kingsrook.qqq.backend.core.actions.tables.QueryAction;
import com.kingsrook.qqq.backend.core.actions.tables.UpdateAction;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.exceptions.QException;
import com.kingsrook.qqq.backend.core.exceptions.QPermissionDeniedException;
import com.kingsrook.qqq.backend.core.exceptions.QUserFacingException;
import com.kingsrook.qqq.backend.core.logging.QLogger;
import com.kingsrook.qqq.backend.core.model.actions.tables.insert.InsertInput;
import com.kingsrook.qqq.backend.core.model.actions.tables.query.QCriteriaOperator;
import com.kingsrook.qqq.backend.core.model.actions.tables.query.QFilterCriteria;
import com.kingsrook.qqq.backend.core.model.actions.tables.query.QQueryFilter;
import com.kingsrook.qqq.backend.core.model.actions.tables.query.QueryInput;
import com.kingsrook.qqq.backend.core.model.actions.tables.update.UpdateInput;
import com.kingsrook.qqq.backend.core.model.data.QRecord;
import com.kingsrook.qqq.backend.core.model.session.QSession;
import com.kingsrook.qqq.backend.core.model.session.QSystemUserSession;
import com.kingsrook.qqq.backend.core.model.session.QUser;
import com.kingsrook.qqq.backend.core.serviceidentity.ServiceIdentities;
import com.kingsrook.qqq.backend.core.utils.StringUtils;
import org.json.JSONArray;
import org.json.JSONObject;
import static com.kingsrook.qqq.backend.core.logging.LogUtils.logPair;


/*******************************************************************************
 ** Plans and performs every change the qbit makes to Authentik (DESIGN.md
 ** sections 5 and 6.3).
 **
 ** plan() applies the guardrails of section 5.4 against LIVE Authentik data and
 ** the operator's LIVE effective permissions: feature and permission, protected
 ** accounts and groups, no self-edits, the subset (no escalation) rule,
 ** last-admin protection, stale checks, and two-person approval. execute()
 ** plans again (so the rules are checked at preview and again at execute),
 ** writes the audit row BEFORE calling Authentik, sends the change, posts a
 ** custom event naming the human operator, and finishes the audit row. QQQ
 ** never sets, shows or sends a credential: new users and resets go through
 ** Authentik's own emails.
 *******************************************************************************/
public class AuthentikAdmin
{
   private static final QLogger LOG = QLogger.getLogger(AuthentikAdmin.class);

   public static final int  MAX_BULK        = 100;
   public static final int  TYPED_ABOVE     = 25;
   public static final int  APPROVAL_HOURS  = 24;

   /** Process value / request parameter that carries a submitted policy document. */
   public static final String POLICY_DOCUMENT = "policyDocument";

   /** Request parameter: named permissions (one per line) to merge into qqq.io/permissions with a policy save. */
   public static final String EXTRA_PERMISSIONS = "extraPermissions";

   /** Request parameter with the non-reserved attributes (JSON object text) of Edit User and Edit Group. */
   public static final String OTHER_ATTRIBUTES = "otherAttributes";

   private static final Pattern UUID_PATTERN = Pattern.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
   private static final Pattern USERNAME     = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._@+-]{0,149}");
   private static final Pattern EMAIL        = Pattern.compile("[^@\\s]+@[^@\\s]+\\.[^@\\s]+");

   private final AuthentikActionUtil  util;
   private final AuthentikRuntime     runtime;
   private final AuthentikQBitConfig  config;
   private final AuthentikGuard       guard;
   private final AdminActionAuditor   auditor;
   private final AuthentikTokens tokens;

   private Operator       operator;
   private GroupGraph     graph;
   private GroupGraph     membersGraph;
   private List<AuthentikSafety.UserFacts> userFacts;
   private AuthentikInvitationAssignments.Intent deferredInvitation;



   /*******************************************************************************
    ** The operator performing the request: who they are in Authentik and what
    ** they may grant (live, from their current groups).
    **
    ** @param email       the QQQ user (an email in Authentik-signed-in apps)
    ** @param pk          the operator's Authentik user pk, or null when not found
    ** @param permissions effective QQQ permissions (session form)
    ** @param appAccess   app keys the operator can sign in to
    ** @param bootstrap   listed in bootstrapOperatorSubjects
    ** @param denials     the operator's own policy Deny rules (void when one of their
    **                    policies is invalid): a name they are denied is never credited
    **                    to them, whatever floor (static, host source, bootstrap) offers it
    *******************************************************************************/
   public record Operator(String email, Integer pk, Set<String> permissions, Set<String> appAccess, boolean bootstrap, PolicyRules denials)
   {
   }



   /*******************************************************************************
    ** The result of executing one plan.
    **
    ** @param ok       whether the change was made (or queued)
    ** @param pending  true when queued for a second person
    ** @param noChange true when the target was already in the wanted state
    ** @param message  what happened, for the operator
    ** @param eventPk  the Authentik audit event, when posted
    *******************************************************************************/
   public static final class AdminResult
   {
      private final boolean ok;
      private final boolean pending;
      private final boolean noChange;
      private final String message;
      private final String eventPk;
      private transient OneTimeKey secret;
      private transient SecretCleanup cleanup;

      /*******************************************************************************
       ** Construct a result without a secret.
       *******************************************************************************/
      public AdminResult(boolean ok, boolean pending, boolean noChange, String message, String eventPk)
      {
         this.ok = ok;
         this.pending = pending;
         this.noChange = noChange;
         this.message = message;
         this.eventPk = eventPk;
      }



      /*******************************************************************************
       ** Getter for ok.
       *******************************************************************************/
      public boolean ok()
      {
         return (ok);
      }



      /*******************************************************************************
       ** Getter for pending.
       *******************************************************************************/
      public boolean pending()
      {
         return (pending);
      }



      /*******************************************************************************
       ** Getter for noChange.
       *******************************************************************************/
      public boolean noChange()
      {
         return (noChange);
      }



      /*******************************************************************************
       ** Getter for message.
       *******************************************************************************/
      public String message()
      {
         return (message);
      }



      /*******************************************************************************
       ** Getter for eventPk.
       *******************************************************************************/
      public String eventPk()
      {
         return (eventPk);
      }



      /*******************************************************************************
       ** Attach a response-only secret and its emergency cleanup.
       *******************************************************************************/
      public AdminResult withSecret(OneTimeKey key, SecretCleanup cleanup)
      {
         this.secret = key;
         this.cleanup = cleanup;
         return (this);
      }



      /*******************************************************************************
       ** Take the secret exactly once; no serializer getter is exposed.
       *******************************************************************************/
      public OneTimeKey takeSecret()
      {
         OneTimeKey key = secret;
         secret = null;
         return (key);
      }



      /*******************************************************************************
       ** Revoke a newly issued credential when response delivery fails.
       *******************************************************************************/
      public void discardSecret() throws QException
      {
         if(cleanup != null)
         {
            cleanup.run();
            cleanup = null;
         }
      }



      /*******************************************************************************
       ** Drop the action-scoped cleanup (which may hold an exchanged bearer).
       *******************************************************************************/
      public void delivered()
      {
         cleanup = null;
      }



      /*******************************************************************************
       ** No secret or usage text in diagnostics.
       *******************************************************************************/
      @Override
      public String toString()
      {
         return ("AdminResult{ok=" + ok + ", pending=" + pending + ", message=" + message + "}");
      }
   }



   /*******************************************************************************
    ** Action-local cleanup, never serialized or retained in process state.
    *******************************************************************************/
   @FunctionalInterface
   public interface SecretCleanup
   {
      /*******************************************************************************
       ** Discard the credential after a delivery failure.
       *******************************************************************************/
      void run() throws QException;
   }



   /*******************************************************************************
    ** Constructor.
    *******************************************************************************/
   public AuthentikAdmin(AuthentikActionUtil util)
   {
      this.util = util;
      this.runtime = util.getRuntime();
      this.config = runtime.getConfig();
      this.guard = runtime.getGuard();
      this.auditor = new AdminActionAuditor(config);
      this.tokens = new AuthentikTokens(this);
   }



   /*******************************************************************************
    ** An admin for the current instance's qbit backend.
    *******************************************************************************/
   public static AuthentikAdmin forBackend(String backendName) throws QException
   {
      return (new AuthentikAdmin(AuthentikActionUtil.forBackend(backendName)));
   }



   /*******************************************************************************
    ** Getter for util (readers that need raw Authentik reads).
    *******************************************************************************/
   public AuthentikActionUtil getUtil()
   {
      return (util);
   }



   /*******************************************************************************
    ** The operator, resolved once per instance from live Authentik data. When
    ** the operator is not an Authentik user (static or development sessions),
    ** the session's own permissions stand in. Service principal sessions
    ** (maintenance) are never resolved as Authentik users by email. bootstrapOperatorSubjects additionally
    ** hold every authentik.* permission.
    *******************************************************************************/
   public Operator operator() throws QException
   {
      if(operator != null)
      {
         return (operator);
      }

      String      email       = guard.operatorEmail();
      boolean     maintenance = ServiceIdentities.isMintedServiceSession(QContext.getQSession());
      Integer     pk          = null;
      Set<String> permissions = new TreeSet<>();
      Set<String> appAccess   = new TreeSet<>();
      Set<String> floorCredit = new TreeSet<>();
      Set<String> bootstrapNames = new TreeSet<>();
      PolicyRules denials     = PolicyRules.EMPTY;

      JSONObject user;
      if(deferredInvitation != null)
      {
         user = deferredUser(deferredInvitation.operatorPk(), deferredInvitation.operatorUuid());
         String currentEmail = user.optString("email");
         if(currentEmail.isBlank() || (!(QContext.getQSession() instanceof QSystemUserSession) && !currentEmail.equals(email)))
         {
            throw (new QPermissionDeniedException("The invitation operator identity changed."));
         }
         email = currentEmail;
      }
      else
      {
         user = maintenance || email == null ? null : findUserByEmail(email);
      }
      boolean bootstrap = !maintenance && email != null && com.kingsrook.qbits.authentik.security.BootstrapOperators.matchesUniqueUser(config.getResolvedBootstrapSubjects(), util, email);
      if(user != null)
      {
         pk = user.optInt("pk");
         List<String> groupPks = new ArrayList<>();
         JSONArray    groups   = user.optJSONArray("groups_obj");
         for(int i = 0; groups != null && i < groups.length(); i++)
         {
            groupPks.add(groups.getJSONObject(i).optString("pk"));
         }
         EffectivePermissionResolver.Resolution resolution = resolver().resolveGroups(groupPks);
         permissions.addAll(resolution.sessionPermissions());
         appAccess.addAll(resolution.appAccess());
         denials = resolution.denials();

         ///////////////////////////////////////////////////////////////////////
         // what the operator holds today through the host (and the static    //
         // fallback) counts for the subset rule too (DESIGN.md 12.8), but    //
         // only where their own policies do not deny it                      //
         ///////////////////////////////////////////////////////////////////////
         List<String> groupNames = new ArrayList<>();
         for(int i = 0; groups != null && i < groups.length(); i++)
         {
            groupNames.add(groups.getJSONObject(i).optString("name"));
         }
         floorCredit.addAll(com.kingsrook.qbits.authentik.permissions.AccessComparison.staticPermissions(config, groupNames));
         if(config.getHostPermissionSource() != null)
         {
            floorCredit.addAll(config.getHostPermissionSource().userPermissions(email, groupNames));
         }
      }
      else if(QContext.getQSession() != null && QContext.getQSession().getPermissions() != null)
      {
         permissions.addAll(QContext.getQSession().getPermissions());
      }

      if(bootstrap)
      {
         for(IdentityPermission permission : IdentityPermission.values())
         {
            bootstrapNames.add(permission.getSessionPermission());
         }
      }
      for(String name : floorCredit)
      {
         if(!denials.denies(name))
         {
            permissions.add(name);
         }
      }
      ///////////////////////////////////////////////////////////////////////
      // bootstrap identity permissions are break-glass: added AFTER the Deny //
      // filter so a void or denying group cannot lock the operator out of    //
      // repairing the policy                                                 //
      ///////////////////////////////////////////////////////////////////////
      permissions.addAll(bootstrapNames);
      operator = new Operator(email, pk, permissions, appAccess, bootstrap, denials);
      return (operator);
   }

   /***************************************************************************
    ** Execute only saved, paired invitation grants. The internal session can
    ** coordinate local state but never writes Authentik. Each isolated admin
    ** uses the original immutable human identity and freshly resolved rights.
    ** An interrupted attempt remains IN_FLIGHT for review, never automatic retry.
    ***************************************************************************/
   public boolean applyInvitationAssignments(String reference, AuthentikWebhookInbox inbox, AuthentikWebhookInbox.Claim claim) throws Exception
   {
      if(!(QContext.getQSession() instanceof QSystemUserSession))
      {
         throw (new QPermissionDeniedException("Deferred assignments require the internal worker."));
      }
      if(!config.hasFeature(AuthentikFeature.MIRROR) || !config.hasFeature(AuthentikFeature.WEBHOOK))
      {
         return (true);
      }
      var store = new AuthentikInvitationAssignments(config);
      var intent = store.find(reference);
      if(intent == null || !"READY".equals(intent.status()) || intent.groups().containsValue("IN_FLIGHT"))
      {
         return (true);
      }
      if(Boolean.TRUE.equals(config.getReadOnly()) || !config.hasFeature(AuthentikFeature.MEMBERSHIP))
      {
         // Preserve the inbox trigger while writes are disabled. Deferral does
         // not spend a failure attempt and resumes with current authorization.
         return (false);
      }
      for(String group : new TreeSet<>(intent.groups().keySet()))
      {
         if(!"PENDING".equals(intent.groups().get(group)))
         {
            continue;
         }
         var attempt = store.begin(reference, group, inbox, claim);
         if(attempt == null)
         {
            return (false);
         }
         boolean applied = false;
         try
         {
            var delegated = new AuthentikAdmin(util);
            delegated.deferredInvitation = intent;
            applied = delegated.executeInvitationGroup(group);
         }
         finally
         {
            // Restored internal context records the outcome even after expiry.
            // If storage fails, IN_FLIGHT remains and cannot be replayed.
            if(!store.finish(attempt, applied))
            {
               throw (new QException("The invitation assignment outcome requires review."));
            }
         }
         if(!applied)
         {
            return (true);
         }
      }
      return (true);
   }

   /***************************************************************************
    ** Scope delegation to one saved group and target. No caller-supplied user,
    ** permissions or action can enter this context; restore it on every exit.
    ***************************************************************************/
   private boolean executeInvitationGroup(String group) throws QException
   {
      runtime.invalidateCache();
      Operator original = operator();
      requireInvitationAuthority(original);
      deferredUser(deferredInvitation.userPk(), deferredInvitation.userUuid());
      new AuthentikInvitationFlow(util).verify(deferredInvitation.flow());
      QSession internal = QContext.getQSession();
      QSession delegated = new QSession();
      delegated.setUser(new QUser().withIdReference(original.email()).withFullName(original.email()));
      delegated.setPermissions(new java.util.HashSet<>(original.permissions()));
      try
      {
         QContext.setQSession(delegated);
         AdminResult result = execute(AdminRequest.of(AdminAction.ADD_MEMBER, group + ":" + deferredInvitation.userPk(), deferredInvitation.reason()));
         return (result.ok() && !result.pending());
      }
      finally
      {
         QContext.setQSession(internal);
      }
   }

   /***************************************************************************
    ** Recheck both original onboarding rights, even if session claims lag.
    ***************************************************************************/
   private void requireInvitationAuthority(Operator original) throws QPermissionDeniedException
   {
      if(!original.permissions().contains(IdentityPermission.USERS_MANAGE.getSessionPermission())
         || !original.permissions().contains(IdentityPermission.MEMBERSHIPS_MANAGE.getSessionPermission()))
      {
         throw (new QPermissionDeniedException("The original operator can no longer assign invitation memberships."));
      }
   }

   /***************************************************************************
    ** Numeric IDs and emails can be reused; match the persisted immutable UUID
    ** against an uncached active, scoped identity before delegated action.
    ***************************************************************************/
   private JSONObject deferredUser(Integer pk, String uuid) throws QException
   {
      JSONObject user = pk == null ? null : util.syncUser(pk.toString());
      if(user == null || uuid == null || !uuid.equalsIgnoreCase(user.optString("uuid")) || !Boolean.TRUE.equals(user.opt("is_active")))
      {
         throw (new QPermissionDeniedException("The saved invitation identity is unavailable or changed."));
      }
      return (user);
   }



   /*******************************************************************************
    ** Plan a request: apply every rule against live data and say what would
    ** happen. Never changes anything.
    *******************************************************************************/
   public AdminPlan plan(AdminRequest request) throws QException
   {
      AdminPlan   plan   = new AdminPlan(request);
      AdminAction action = request.action();

      try
      {
         guard.authorize(action);
      }
      catch(QPermissionDeniedException e)
      {
         return (plan.refuse(e.getMessage()));
      }

      if(!StringUtils.hasContent(request.reason()))
      {
         return (plan.refuse("A reason is required for every change."));
      }

      if(deferredInvitation != null)
      {
         if(action != AdminAction.ADD_MEMBER)
         {
            return (plan.refuse("Deferred invitations may only add the saved memberships."));
         }
         requireInvitationAuthority(operator());
      }

      for(String field : List.of("parentIds", "groupIds"))
      {
         if(request.params().containsKey(field))
         {
            List<String> names = new ArrayList<>();
            for(String id : AuthentikSafety.parseList(request.str(field)))
            {
               GroupGraph.Node group = graph().byPk(id);
               if(group == null)
               {
                  return (plan.refuse("A selected group or role no longer exists. Open the editor again."));
               }
               names.add(group.name());
            }
            request.with(field.equals("parentIds") ? "parents" : "groups",
               names.isEmpty() && action == AdminAction.EDIT_GROUP ? "none" : String.join("\n", names));
         }
      }

      return switch(action)
      {
         case CREATE_TOKEN, ROTATE_TOKEN, REVOKE_TOKEN, EXTEND_TOKEN, CREATE_SERVICE_ACCOUNT -> tokens.plan(plan);
         case CREATE_USER -> planCreateUser(plan, request);
         case INVITE_USER -> planInvite(plan, request);
         case CANCEL_INVITATION -> planCancelInvitation(plan, request);
         case EDIT_USER -> planEditUser(plan, request);
         case DEACTIVATE_USER, REACTIVATE_USER -> planActive(plan, request);
         case ADD_MEMBER, REMOVE_MEMBER -> planMembership(plan, request);
         case CREATE_GROUP -> planCreateGroup(plan, request);
         case EDIT_GROUP -> planEditGroup(plan, request);
         case EDIT_USER_PERMISSIONS -> planUserPermissions(plan, request);
         case EDIT_PERMISSIONS -> planEditPermissions(plan, request);
         case SAVE_POLICY -> planSavePolicy(plan, request);
         case DELETE_USER -> planDeleteUser(plan, request);
         case DELETE_GROUP -> planDeleteGroup(plan, request);
         case SEND_RECOVERY_EMAIL -> planRecovery(plan, request);
         case RESET_MFA -> planResetMfa(plan, request);
         case REVOKE_APP_PASSWORDS -> planAppPasswords(plan, request);
         case REVOKE_SESSIONS -> planSessions(plan, request);
      };
   }



   /*******************************************************************************
    ** Plan again against live data, then perform. Refusals and failures are
    ** audited; a change that needs a second person is queued instead.
    *******************************************************************************/
   public AdminResult execute(AdminRequest request) throws QException
   {
      // Approval is authority from a stored second-person decision, never input.
      request.params().remove("approved");
      runtime.invalidateCache();
      operator = null;
      graph = null;
      membersGraph = null;
      userFacts = null;
      return (executeTrusted(plan(request), null));
   }



   /*******************************************************************************
    ** Revalidate an externally supplied plan. Only approve(id) can supply an
    ** approver; callers cannot turn a preview or arbitrary string into authority.
    *******************************************************************************/
   public AdminResult execute(AdminPlan plan, String approver) throws QException
   {
      if(approver != null)
      {
         throw (new QUserFacingException("Use the stored approval request to approve this change."));
      }
      return (execute(plan.getRequest()));
   }


   /*******************************************************************************
    ** Perform a freshly validated plan from this class's execution paths only.
    *******************************************************************************/
   private AdminResult executeTrusted(AdminPlan plan, String approver) throws QException
   {
      if(plan.getRequest().action().getFeature() == com.kingsrook.qbits.authentik.AuthentikFeature.TOKENS)
      {
         if(approver == null)
         {
            plan.getRequest().params().remove("approved");
         }
         operator = null;
         graph = null;
         plan = plan(plan.getRequest());
      }
      String      correlationId = UUID.randomUUID().toString();
      String      operatorName  = guard.operatorEmail();
      AdminAction action        = plan.getRequest().action();

      switch(plan.getState())
      {
         case REFUSED:
            tryAudit(plan, correlationId, operatorName, AuthentikLocalTables.ActionStatus.REFUSED, approver);
            return (new AdminResult(false, false, false, plan.getMessage(), null));
         case NO_CHANGE:
            return (new AdminResult(true, false, true, plan.getMessage(), null));
         case NEEDS_APPROVAL:
            return (queueApproval(plan, correlationId, operatorName));
         default:
            break;
      }

      WriteAuthorization authorization = guard.authorize(action);
      Serializable       auditId       = auditor.begin(plan, correlationId, operatorName, AuthentikLocalTables.ActionStatus.RUNNING, approver);

      String message;
      AdminResult tokenResult = null;
      try
      {
         if(action.getFeature() == com.kingsrook.qbits.authentik.AuthentikFeature.TOKENS)
         {
            tokenResult = tokens.perform(plan, authorization);
            message = tokenResult.message();
         }
         else
         {
            message = perform(plan, authorization, correlationId);
         }
      }
      catch(Exception e)
      {
         String text = AuthentikRedactor.redactText(e.getMessage(), config.getResolvedApiToken());
         LOG.warn("Authentik change failed", logPair("action", action.name()), logPair("target", plan.getTargetLabel()), logPair("error", text));
         try
         {
            auditor.finish(auditId, AuthentikLocalTables.ActionStatus.FAILED, text, null, approver);
         }
         catch(Exception auditException)
         {
            LOG.warn("Could not mark the audit row failed", logPair("id", auditId));
         }
         return (new AdminResult(false, false, false, text, null));
      }

      String eventPk = postEvent(authorization, plan, correlationId, operatorName, approver);
      try
      {
         auditor.finish(auditId, AuthentikLocalTables.ActionStatus.SUCCEEDED, null, eventPk, approver);
      }
      catch(Exception e)
      {
         LOG.warn("Could not mark the audit row succeeded", logPair("id", auditId));
      }
      AdminResult result = new AdminResult(true, false, false, message, eventPk);
      if(tokenResult != null)
      {
         result.withSecret(tokenResult.takeSecret(), tokenResult.cleanup);
         tokenResult.delivered();
      }
      return (result);
   }



   /*******************************************************************************
    ** Store a change that needs a second person: an approval request plus a
    ** PENDING_APPROVAL audit row. Nothing is sent to Authentik.
    *******************************************************************************/
   private AdminResult queueApproval(AdminPlan plan, String correlationId, String operatorName) throws QException
   {
      auditor.begin(plan, correlationId, operatorName, AuthentikLocalTables.ActionStatus.PENDING_APPROVAL, null);

      QRecord record = new QRecord()
         .withValue("actionName", plan.getRequest().action().name())
         .withValue("targetKey", plan.getRequest().targetKey())
         .withValue("targetLabel", plan.getTargetLabel())
         .withValue("summary", plan.describe())
         .withValue("reason", plan.getRequest().reason())
         .withValue("payloadJson", plan.getRequest().toJson())
         .withValue("requester", operatorName)
         .withValue("status", AuthentikLocalTables.ApprovalStatus.PENDING.name())
         .withValue("expiresDate", Instant.now().plus(APPROVAL_HOURS, ChronoUnit.HOURS))
         .withValue("createDate", Instant.now())
         .withValue("modifyDate", Instant.now());
      InsertInput insertInput = new InsertInput();
      insertInput.setTableName(config.applyTablePrefix(AuthentikLocalTables.APPROVAL_REQUEST));
      insertInput.setRecords(List.of(record));
      new InsertAction().execute(insertInput);
      return (new AdminResult(true, true, false, "Waiting for approval by a second person (" + plan.getMessage() + ").", null));
   }



   /*******************************************************************************
    ** Apply a stored approval request as the approver: a different person who
    ** holds authentik.approve. The change is planned again against live data
    ** under the approver's own permissions.
    *******************************************************************************/
   public AdminResult approve(Serializable approvalId) throws QException
   {
      QRecord request = loadApproval(approvalId);
      String  approver = guard.operatorEmail();
      AdminResult refusal = checkApprover(request, approver);
      if(refusal != null)
      {
         return (refusal);
      }

      AdminRequest stored = AdminRequest.fromJson(request.getValueString("payloadJson")).with("approved", true);
      runtime.invalidateCache();
      operator = null;
      graph = null;
      membersGraph = null;
      userFacts = null;
      AdminPlan plan = plan(stored);
      AdminResult result;
      if(plan.getState() == AdminPlan.State.NEEDS_APPROVAL)
      {
         result = new AdminResult(false, false, false, "The change still needs approval after re-checking.", null);
      }
      else
      {
         result = executeTrusted(plan, approver);
      }
      decide(approvalId, result.ok() ? AuthentikLocalTables.ApprovalStatus.APPROVED : AuthentikLocalTables.ApprovalStatus.FAILED, approver, result.ok() ? null : result.message());
      return (result);
   }



   /*******************************************************************************
    ** Reject a stored approval request (a different person with authentik.approve).
    *******************************************************************************/
   public AdminResult reject(Serializable approvalId) throws QException
   {
      QRecord     request  = loadApproval(approvalId);
      String      approver = guard.operatorEmail();
      AdminResult refusal  = checkApprover(request, approver);
      if(refusal != null)
      {
         return (refusal);
      }
      decide(approvalId, AuthentikLocalTables.ApprovalStatus.REJECTED, approver, null);
      return (new AdminResult(true, false, false, "Rejected. Nothing was changed in Authentik.", null));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private QRecord loadApproval(Serializable id) throws QException
   {
      QueryInput queryInput = new QueryInput();
      queryInput.setTableName(config.applyTablePrefix(AuthentikLocalTables.APPROVAL_REQUEST));
      queryInput.setFilter(new QQueryFilter(new QFilterCriteria("id", QCriteriaOperator.EQUALS, id)));
      List<QRecord> records = new QueryAction().execute(queryInput).getRecords();
      if(records.isEmpty())
      {
         throw (new QUserFacingException("That approval request no longer exists."));
      }
      return (records.get(0));
   }



   /*******************************************************************************
    ** Whether the current session may decide a request: not the requester, holds
    ** authentik.approve, still pending and not expired. Returns the refusal, or
    ** null when allowed.
    *******************************************************************************/
   private AdminResult checkApprover(QRecord request, String approver)
   {
      if(!AuthentikLocalTables.ApprovalStatus.PENDING.name().equals(request.getValueString("status")))
      {
         return (new AdminResult(false, false, false, "This request was already decided.", null));
      }
      if(approver == null || !AuthentikGuard.has(QContext.getQSession(), IdentityPermission.APPROVE))
      {
         return (new AdminResult(false, false, false, "You need the authentik.approve permission to decide requests.", null));
      }
      if(approver.equalsIgnoreCase(request.getValueString("requester")))
      {
         return (new AdminResult(false, false, false, "A second person must approve this: you cannot approve your own request.", null));
      }
      Instant expires = request.getValueInstant("expiresDate");
      if(expires != null && expires.isBefore(Instant.now()))
      {
         try
         {
            decide(request.getValue("id"), AuthentikLocalTables.ApprovalStatus.EXPIRED, approver, "expired");
         }
         catch(Exception e)
         {
            LOG.warn("Could not mark an approval request expired");
         }
         return (new AdminResult(false, false, false, "This request expired (" + APPROVAL_HOURS + " hours). Ask for it again.", null));
      }
      return (null);
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private void decide(Serializable id, AuthentikLocalTables.ApprovalStatus status, String approver, String error) throws QException
   {
      UpdateInput updateInput = new UpdateInput();
      updateInput.setTableName(config.applyTablePrefix(AuthentikLocalTables.APPROVAL_REQUEST));
      updateInput.setRecords(List.of(new QRecord().withValue("id", id).withValue("status", status.name()).withValue("approver", approver)
         .withValue("decidedDate", Instant.now()).withValue("modifyDate", Instant.now()).withValue("errorMessage", error)));
      new UpdateAction().execute(updateInput);
   }



   /*******************************************************************************
    ** Best-effort audit row for a refusal (the refusal itself is returned
    ** regardless).
    *******************************************************************************/
   private void tryAudit(AdminPlan plan, String correlationId, String operatorName, AuthentikLocalTables.ActionStatus status, String approver)
   {
      try
      {
         auditor.begin(plan, correlationId, operatorName, status, approver);
      }
      catch(Exception e)
      {
         LOG.warn("Could not audit a refused change", logPair("action", plan.getRequest().action().name()));
      }
   }



   /*******************************************************************************
    ** Post the custom event to Authentik so its own event log names the human
    ** operator (the service account is the actor of the model events).
    ** Best effort: a failure is logged, never undoes the change.
    *******************************************************************************/
   private String postEvent(WriteAuthorization authorization, AdminPlan plan, String correlationId, String operatorName, String approver)
   {
      JSONObject context = new JSONObject()
         .put("correlationId", correlationId)
         .put("operator", operatorName == null ? "" : operatorName)
         .put("operatorEmail", operatorName == null ? "" : operatorName)
         .put("reason", plan.getRequest().reason())
         .put("action", plan.getRequest().action().name())
         .put("target", plan.getTargetLabel() == null ? plan.getRequest().targetKey() : plan.getTargetLabel())
         .put("appKey", config.getAppKey());
      if(approver != null)
      {
         context.put("approver", approver);
      }

      for(String action : List.of("custom_qqq_admin_action", "custom_"))
      {
         try
         {
            JSONObject response = util.write(authorization, "POST", "/events/events/", new JSONObject().put("action", action).put("app", "qqq").put("context", context));
            return (response.optString("pk", null));
         }
         catch(Exception e)
         {
            LOG.info("Could not post the Authentik audit event", logPair("action", action), logPair("error", AuthentikRedactor.redactText(e.getMessage(), config.getResolvedApiToken())));
         }
      }
      return (null);
   }



   //////////////////////////////////////////////////////////////////////////////////////////
   // planning
   //////////////////////////////////////////////////////////////////////////////////////////



   /*******************************************************************************
    ** Create a user. Groups are checked like memberships; no password is set.
    *******************************************************************************/
   private AdminPlan planCreateUser(AdminPlan plan, AdminRequest request) throws QException
   {
      String username = request.str("username");
      String email    = request.str("email");
      String name     = request.str("name");

      if(!USERNAME.matcher(username).matches())
      {
         return (plan.refuse("Enter a username (letters, digits and . _ @ + -)."));
      }
      if(!EMAIL.matcher(email).matches())
      {
         return (plan.refuse("Enter a valid email address: the person sets their own password from a link sent there."));
      }
      if(!StringUtils.hasContent(name))
      {
         return (plan.refuse("Enter the person's name."));
      }
      if(findUserByUsername(username) != null)
      {
         return (plan.refuse("A user named " + username + " already exists."));
      }
      if(findUserByEmail(email) != null)
      {
         return (plan.refuse("A user with the email " + email + " already exists."));
      }

      plan.withTargetLabel(username);
      List<String> groupNames = requestedGroupNames(request, "groups");
      List<String> labels     = new ArrayList<>();
      for(String groupName : groupNames)
      {
         GroupGraph.Node node = graph().byName(groupName);
         if(node == null)
         {
            return (plan.refuse("No group named " + groupName + "."));
         }
         String problem = checkGroupGrantable(node);
         if(problem != null)
         {
            return (plan.refuse(problem));
         }
         labels.add(groupName);
      }

      boolean recovery = !request.params().containsKey("sendRecovery") || request.bool("sendRecovery");
      if(recovery && !StringUtils.hasContent(config.getRecoveryEmailStage()))
      {
         return (plan.refuse("The password email is not configured (recoveryEmailStage)."));
      }
      plan.withChange("(new)", username + " <" + email + ">" + (labels.isEmpty() ? "" : ", in " + String.join(", ", labels)));
      plan.getNotes().add(recovery ? email + " receives an email from Authentik to set their own password. QQQ never sees it." : "No password email is sent; use Send password reset email later.");
      return (plan);
   }



   /*******************************************************************************
    ** Invite a user: an Authentik invitation (single use, 7 days) and its email.
    *******************************************************************************/
   private AdminPlan planInvite(AdminPlan plan, AdminRequest request) throws QException
   {
      if(!StringUtils.hasContent(config.getInvitationFlow()))
      {
         return (plan.refuse("Invitations are not configured (invitationFlow)."));
      }
      String email = request.str("email");
      if(!EMAIL.matcher(email).matches())
      {
         return (plan.refuse("Enter a valid email address."));
      }
      if(findUserByEmail(email) != null)
      {
         return (plan.refuse("A user with the email " + email + " already exists."));
      }
      plan.withTargetLabel(email).withChange(null, "invitation to " + email + " (single use, expires in 7 days)");
      if(!requestedGroupNames(request, "groups").isEmpty())
      {
         try
         {
            var prepared = prepareInvitationAssignments(request);
            plan.withChange(null, "invitation to " + email + "; after enrollment: " + String.join(", ", requestedGroupNames(request, "groups")));
            plan.getNotes().add("Save " + prepared.groups().size() + " group/role assignments. They require verified enrollment and your current grant authority when applied.");
         }
         catch(QException invalid)
         {
            return (plan.refuse(invalid.getMessage()));
         }
      }
      else
      {
         if(flowUuid(config.getInvitationFlow()) == null)
         {
            return (plan.refuse("The configured invitation flow is unavailable. No invitation will be created."));
         }
         plan.getNotes().add("No group or role assignments selected. Memberships can be added after signup.");
      }
      return (plan);
   }

   /***************************************************************************
    ** Private, freshly computed facts. Never accept operator or flow identity
    ** from process parameters, including a previously rendered review screen.
    ***************************************************************************/
   private record InvitationAssignmentPlan(Integer operatorPk, String operatorUuid, String flowSlug, String flowUuid, List<String> groups)
   {
   }

   /***************************************************************************
    ** Recheck membership authority, immutable operator identity and protected
    ** flow before persisting any deferred intent or sending an invitation.
    ***************************************************************************/
   private InvitationAssignmentPlan prepareInvitationAssignments(AdminRequest request) throws QException
   {
      if(!config.hasFeature(com.kingsrook.qbits.authentik.AuthentikFeature.MIRROR)
         || !config.hasFeature(com.kingsrook.qbits.authentik.AuthentikFeature.WEBHOOK))
      {
         throw (new QUserFacingException("Invitation assignments require MIRROR and WEBHOOK to be configured."));
      }
      guard.authorize(AdminAction.ADD_MEMBER);
      var ids = new ArrayList<String>();
      for(String name : requestedGroupNames(request, "groups"))
      {
         GroupGraph.Node group = graph().byName(name);
         if(group == null)
         {
            throw (new QUserFacingException("A selected group or role no longer exists."));
         }
         String problem = checkGroupGrantable(group);
         if(problem != null)
         {
            throw (new QUserFacingException(problem));
         }
         ids.add(group.pk());
      }
      if(ids.isEmpty() || ids.size() > 100 || request.reason().length() > 2048)
      {
         throw (new QUserFacingException("Select 1 to 100 groups/roles and use a reason of at most 2048 characters."));
      }
      Operator original = operator();
      if(!original.permissions().contains(IdentityPermission.MEMBERSHIPS_MANAGE.getSessionPermission())
         || !original.permissions().contains(IdentityPermission.USERS_MANAGE.getSessionPermission()))
      {
         throw (new QUserFacingException("You no longer have the user and membership management permissions required for these assignments."));
      }
      JSONObject user = original.pk() == null ? null : util.getObject(AuthentikTables.get(AuthentikTables.USER), original.pk().toString());
      if(user == null || !Boolean.TRUE.equals(user.opt("is_active")) || !guard.isUserInScope(user)
         || !original.pk().toString().equals(user.optString("pk")) || !UUID_PATTERN.matcher(user.optString("uuid")).matches())
      {
         throw (new QUserFacingException("Invitation assignments require an active, scoped Authentik operator with an immutable identity."));
      }
      String slug = util.invitationFlowSlug(config.getInvitationFlow());
      String flowId = new AuthentikInvitationFlow(util).verify(slug);
      return (new InvitationAssignmentPlan(original.pk(), user.getString("uuid").toLowerCase(java.util.Locale.ROOT), slug, flowId, List.copyOf(ids)));
   }

   /***************************************************************************
    ** Narrow local-SQL operation; the interactive session is always restored
    ** before any provider write, which still requires the normal authorization.
    ***************************************************************************/
   private <T> T invitationStore(InvitationStoreWork<T> work) throws QException
   {
      var original = QContext.getQSession();
      try
      {
         QContext.setQSession(new com.kingsrook.qqq.backend.core.model.session.QSystemUserSession(QContext.getQInstance()));
         return (work.run(new com.kingsrook.qbits.authentik.sync.AuthentikInvitationAssignments(config)));
      }
      catch(Exception failure)
      {
         throw (new QException("Invitation assignment state could not be accessed. No further invitation action was attempted."));
      }
      finally
      {
         QContext.setQSession(original);
      }
   }

   /***************************************************************************
    ** Internal SQL callback; never accepts network operations or public input.
    ***************************************************************************/
   @FunctionalInterface
   private interface InvitationStoreWork<T>
   {
      /***********************************************************************
       ** Operate on the configured host store.
       ***********************************************************************/
      T run(com.kingsrook.qbits.authentik.sync.AuthentikInvitationAssignments store) throws Exception;
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private AdminPlan planCancelInvitation(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject invitation = util.getApiJsonOrNull("/stages/invitation/invitations/" + safeKey(request.targetKey()) + "/");
      if(config.hasFeature(com.kingsrook.qbits.authentik.AuthentikFeature.MIRROR))
      {
         var intent = invitationStore(store -> store.findByInvitation(request.targetKey()));
         if(intent != null && List.of("WAITING", "READY").contains(intent.status()))
         {
            if(intent.groups().containsValue("IN_FLIGHT"))
            {
               return (plan.refuse("An assignment is already in progress. Review its outcome before cancelling."));
            }
            return (plan.withTargetLabel(invitation == null ? "Pending invitation assignments" : invitation.optString("name"))
               .withChange("invitation assignments pending", "cancel invitation and pending assignments"));
         }
      }
      if(invitation == null)
      {
         return (plan.noChange("The invitation no longer exists."));
      }
      return (plan.withTargetLabel(invitation.optString("name", request.targetKey())).withChange("invitation open", "cancelled"));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private AdminPlan planEditUser(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject user = targetUser(plan, request.targetKey(), false);
      if(user == null)
      {
         return (plan);
      }
      String username = request.params().containsKey("username") && StringUtils.hasContent(request.str("username")) ? request.str("username") : user.optString("username");
      if(!username.equals(user.optString("username")))
      {
         if(!USERNAME.matcher(username).matches())
         {
            return (plan.refuse("A username is letters, digits and . _ @ + - (up to 150)."));
         }
         if(findUserByUsername(username) != null)
         {
            return (plan.refuse("Another user already has the username " + username + "."));
         }
      }
      String attributesProblem = otherAttributesProblem(request, user.optJSONObject("attributes"));
      if(attributesProblem != null)
      {
         return (plan.refuse(attributesProblem));
      }
      String name  = request.params().containsKey("name") ? request.str("name") : user.optString("name");
      String email = request.params().containsKey("email") ? request.str("email") : user.optString("email");
      String path  = request.params().containsKey("path") ? request.str("path") : user.optString("path");
      if(!StringUtils.hasContent(name))
      {
         return (plan.refuse("The name cannot be empty."));
      }
      if(StringUtils.hasContent(email) && !EMAIL.matcher(email).matches())
      {
         return (plan.refuse("Enter a valid email address."));
      }
      if(StringUtils.hasContent(email) && !email.equalsIgnoreCase(user.optString("email")))
      {
         JSONObject other = findUserByEmail(email);
         if(other != null && other.optInt("pk") != user.optInt("pk"))
         {
            return (plan.refuse("Another user already has the email " + email + "."));
         }
      }
      if(!StringUtils.hasContent(path))
      {
         return (plan.refuse("The path cannot be empty."));
      }
      String fingerprint = request.str("expectedFingerprint");
      if(StringUtils.hasContent(fingerprint) && !fingerprint.equals(AuthentikSafety.userFingerprint(user)))
      {
         return (plan.refuse("This user was changed (for example in the Authentik admin UI) since you opened it. Review it again."));
      }

      String before = user.optString("username") + ": " + user.optString("name") + " <" + user.optString("email") + ">, " + user.optString("path");
      String after  = username + ": " + name + " <" + email + ">, " + path;
      String keys   = changedAttributeKeys(request, user.optJSONObject("attributes"));
      if(keys != null)
      {
         before = before + "; attributes";
         after = after + "; attributes (" + keys + ")";
      }
      if(before.equals(after))
      {
         return (plan.noChange("Nothing to change."));
      }
      return (plan.withChange(before, after));
   }



   /*******************************************************************************
    ** Deactivate or reactivate.
    *******************************************************************************/
   private AdminPlan planActive(AdminPlan plan, AdminRequest request) throws QException
   {
      boolean    deactivate = request.action() == AdminAction.DEACTIVATE_USER;
      JSONObject user       = targetUser(plan, request.targetKey(), true);
      if(user == null)
      {
         return (plan);
      }
      boolean active = user.optBoolean("is_active", true);
      if(deactivate && !active)
      {
         return (plan.noChange("Already inactive."));
      }
      if(!deactivate && active)
      {
         return (plan.noChange("Already active."));
      }

      if(deactivate)
      {
         String typed = typedProblem(request, user.optString("username"));
         if(typed != null)
         {
            return (plan.refuse(typed));
         }
         Set<Integer> before = adminsNow();
         if(before.contains(user.optInt("pk")))
         {
            List<AuthentikSafety.UserFacts> changed = new ArrayList<>();
            for(AuthentikSafety.UserFacts facts : userFacts())
            {
               changed.add(facts.pk() == user.optInt("pk") ? new AuthentikSafety.UserFacts(facts.pk(), false, facts.human(), facts.protectedAccount()) : facts);
            }
            if(AuthentikSafety.removesLastAdmin(before, AuthentikSafety.qualifyingAdmins(membersGraph(), new EffectivePermissionResolver(membersGraph(), runtime.getPermissionCatalog()), changed)))
            {
               return (plan.refuse("This is the last active person who can manage memberships and permissions. Add another administrator first."));
            }
         }
         plan.getNotes().add("Their sessions end now" + (request.bool("revokeAppPasswords") ? " and their app passwords are revoked." : "."));
      }
      return (plan.withChange(active ? "active" : "inactive", deactivate ? "inactive" : "active"));
   }



   /*******************************************************************************
    ** Add or remove one membership; the key is "groupPk:userPk".
    *******************************************************************************/
   private AdminPlan planMembership(AdminPlan plan, AdminRequest request) throws QException
   {
      boolean add   = request.action() == AdminAction.ADD_MEMBER;
      String[] parts = request.targetKey().split(":", 2);
      if(parts.length != 2)
      {
         return (plan.refuse("Bad membership key."));
      }
      if(deferredInvitation != null)
      {
         if(!parts[1].equals(String.valueOf(deferredInvitation.userPk())) || !deferredInvitation.groups().containsKey(parts[0]))
         {
            return (plan.refuse("This membership is not in the saved invitation."));
         }
         deferredUser(deferredInvitation.userPk(), deferredInvitation.userUuid());
      }
      JSONObject user = targetUser(plan, parts[1], false);
      if(user == null)
      {
         return (plan);
      }
      GroupGraph.Node node = graph().byPk(parts[0]);
      if(node == null)
      {
         return (plan.refuse("That group no longer exists."));
      }
      if(graph().isUserAccessGroup(node.pk()))
      {
         return (plan.refuse("User-specific access groups cannot be shared. Use Edit User Permissions."));
      }
      plan.withTargetLabel(user.optString("username") + " / " + node.name());

      boolean member = false;
      JSONArray groups = user.optJSONArray("groups_obj");
      for(int i = 0; groups != null && i < groups.length(); i++)
      {
         if(parts[0].equals(groups.getJSONObject(i).optString("pk")))
         {
            member = true;
         }
      }

      if(add)
      {
         if(member)
         {
            return (plan.noChange("Already a member."));
         }
         String problem = checkGroupGrantable(node);
         if(problem != null)
         {
            return (plan.refuse(problem));
         }
         return (plan.withChange("not a member", "member of " + node.name()));
      }

      if(!member)
      {
         return (plan.noChange("Not a member."));
      }
      if(graph().isSuperuserInherited(node.pk()))
      {
         return (plan.refuse("Superuser groups cannot be managed here (use the Authentik admin UI)."));
      }
      EffectivePermissionResolver resolver = new EffectivePermissionResolver(membersGraph(), runtime.getPermissionCatalog());
      Set<String> conferred = resolver.resolveGroups(List.of(node.pk())).sessionPermissions();
      if(conferred.contains(IdentityPermission.MEMBERSHIPS_MANAGE.getSessionPermission()) || conferred.contains(IdentityPermission.PERMISSIONS_MANAGE.getSessionPermission()))
      {
         Set<Integer> before = adminsNow();
         GroupGraph.Node current = membersGraph().byPk(node.pk());
         Set<Integer> after = AuthentikSafety.qualifyingAdmins(AuthentikSafety.withNodes(membersGraph(), AuthentikSafety.withoutMember(current, user.optInt("pk"))),
            new EffectivePermissionResolver(AuthentikSafety.withNodes(membersGraph(), AuthentikSafety.withoutMember(current, user.optInt("pk"))), runtime.getPermissionCatalog()), userFacts());
         if(AuthentikSafety.removesLastAdmin(before, after))
         {
            return (plan.refuse("This is the last person who can manage memberships and permissions. Add another administrator first."));
         }
      }
      String released = checkDenyRelease(node);
      if(released != null)
      {
         return (plan.refuse(released));
      }
      return (plan.withChange("member of " + node.name(), "not a member"));
   }



   /*******************************************************************************
    ** Removing someone from a group, or a group from a parent, releases every
    ** permission a Deny in that group (or above it) was withholding, so it is a
    ** grant: the operator must hold all of them (the subset rule for Deny).
    ** Conservative: it does not credit a Deny the person keeps through another
    ** group. Returns the refusal text, or null.
    *******************************************************************************/
   String checkDenyRelease(GroupGraph.Node node) throws QException
   {
      PolicyUniverse universe = PolicyUniverse.of(resolver().universe().names());
      Set<String>    withheld = new TreeSet<>();
      for(GroupGraph.Node held : graph().selfAndAncestors(node.pk()))
      {
         withheld.addAll(held.policy().withheld(universe));
      }
      Set<String> missing = AuthentikSafety.missing(withheld, operator().permissions());
      if(missing.isEmpty())
      {
         return (null);
      }
      return ("A Deny in " + node.name() + " (or above it) withholds permissions you do not hold yourself, so removing it from the person or group would grant them: " + abbreviate(missing));
   }



   /*******************************************************************************
    ** Create a group: name, parents (names), permissions and app access.
    *******************************************************************************/
   private AdminPlan planCreateGroup(AdminPlan plan, AdminRequest request) throws QException
   {
      String name = request.str("name");
      if(!StringUtils.hasContent(name) || name.length() > 200)
      {
         return (plan.refuse("Enter a group name."));
      }
      plan.withTargetLabel(name);
      if(graph().byName(name) != null)
      {
         return (plan.refuse("A group named " + name + " already exists."));
      }

      List<String> parentPks = new ArrayList<>();
      for(String parentName : requestedGroupNames(request, "parents"))
      {
         GroupGraph.Node parent = graph().byName(parentName);
         if(parent == null)
         {
            return (plan.refuse("No parent group named " + parentName + "."));
         }
         String problem = checkParentAllowed(parent);
         if(problem != null)
         {
            return (plan.refuse(problem));
         }
         parentPks.add(parent.pk());
      }

      List<String> permissions = AuthentikSafety.parseList(request.str("permissions"));
      List<String> appAccess   = AuthentikSafety.parseList(request.str("appAccess"));
      String       problem     = checkAttributeAdditions(plan, request, permissions, appAccess, List.of(), List.of());
      if(problem != null)
      {
         return (plan.refuse(problem));
      }

      plan.withChange(null, name + (parentPks.isEmpty() ? "" : ", under " + request.str("parents")) + (permissions.isEmpty() ? "" : ", permissions " + String.join(", ", permissions)));
      if(config.getTwoPersonApproval() && !request.bool("approved") && addsIdentityPermission(permissions, List.of()))
      {
         plan.withState(AdminPlan.State.NEEDS_APPROVAL).withMessage("granting authentik.* needs a second person");
      }
      return (plan);
   }



   /*******************************************************************************
    ** Edit a group's name and parents.
    *******************************************************************************/
   private AdminPlan planEditGroup(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject group = targetGroup(plan, request.targetKey());
      if(group == null)
      {
         return (plan);
      }
      GroupGraph.Node node = graph().byPk(request.targetKey());

      String newName = request.str("name");
      if(!StringUtils.hasContent(newName))
      {
         newName = group.optString("name");
      }
      else if(!newName.equals(group.optString("name")) && graph().byName(newName) != null)
      {
         return (plan.refuse("A group named " + newName + " already exists."));
      }

      List<String> currentParents = new ArrayList<>(node.parentPks());
      List<String> newParents     = currentParents;
      String       parentsText    = request.str("parents");
      if(StringUtils.hasContent(parentsText))
      {
         newParents = new ArrayList<>();
         if(!parentsText.equalsIgnoreCase("none") || request.params().containsKey("parentIds"))
         {
            Set<String> descendants = AuthentikSafety.descendantPks(graph(), node.pk());
            for(String parentName : requestedGroupNames(request, "parents"))
            {
               GroupGraph.Node parent = graph().byName(parentName);
               if(parent == null)
               {
                  return (plan.refuse("No parent group named " + parentName + "."));
               }
               if(parent.pk().equals(node.pk()) || descendants.contains(parent.pk()))
               {
                  return (plan.refuse(parentName + " is below this group; that would make a loop."));
               }
               if(!currentParents.contains(parent.pk()))
               {
                  String problem = checkParentAllowed(parent);
                  if(problem != null)
                  {
                     return (plan.refuse(problem));
                  }
               }
               newParents.add(parent.pk());
            }
         }
      }

      String fingerprint = request.str("expectedFingerprint");
      if(StringUtils.hasContent(fingerprint) && !fingerprint.equals(AuthentikSafety.groupFingerprint(group, config.getPolicyFormat().attribute())))
      {
         return (plan.refuse("This group was changed (for example in the Authentik admin UI) since you opened it. Review it again."));
      }
      String attributesProblem = otherAttributesProblem(request, group.optJSONObject("attributes"));
      if(attributesProblem != null)
      {
         return (plan.refuse(attributesProblem));
      }
      String keys = changedAttributeKeys(request, group.optJSONObject("attributes"));
      if(newName.equals(group.optString("name")) && new LinkedHashSet<>(newParents).equals(new LinkedHashSet<>(currentParents)) && keys == null)
      {
         return (plan.noChange("Nothing to change."));
      }

      if(!new LinkedHashSet<>(newParents).equals(new LinkedHashSet<>(currentParents)))
      {
         for(String oldParentPk : currentParents)
         {
            GroupGraph.Node oldParent = newParents.contains(oldParentPk) ? null : graph().byPk(oldParentPk);
            String          released  = oldParent == null ? null : checkDenyRelease(oldParent);
            if(released != null)
            {
               return (plan.refuse(released));
            }
         }
         GroupGraph.Node current = membersGraph().byPk(node.pk());
         GroupGraph simulated = AuthentikSafety.withNodes(membersGraph(), AuthentikSafety.withParents(current, newParents));
         Set<Integer> before = adminsNow();
         if(AuthentikSafety.removesLastAdmin(before, AuthentikSafety.qualifyingAdmins(simulated, new EffectivePermissionResolver(simulated, runtime.getPermissionCatalog()), userFacts())))
         {
            return (plan.refuse("Changing the parents would leave nobody able to manage memberships and permissions."));
         }
      }

      plan.getRequest().params().put("resolvedParentPks", String.join(",", newParents));
      return (plan.withChange(group.optString("name") + ", parents " + names(currentParents) + (keys == null ? "" : "; attributes"),
         newName + ", parents " + names(newParents) + (keys == null ? "" : "; attributes (" + keys + ")")));
   }



   /*******************************************************************************
    ** Resolve picker IDs without splitting names containing commas or newlines.
    ** Legacy name-based callers retain their existing list syntax.
    *******************************************************************************/
   public List<String> requestedGroupNames(AdminRequest request, String field) throws QException
   {
      String idField = field.equals("parents") ? "parentIds" : "groupIds";
      if(!request.params().containsKey(idField))
      {
         return (AuthentikSafety.parseList(request.str(field)));
      }
      List<String> names = new ArrayList<>();
      for(String pk : AuthentikSafety.parseList(request.str(idField)))
      {
         GroupGraph.Node group = graph().byPk(pk);
         if(group == null)
         {
            throw (new QUserFacingException("A selected group or role no longer exists."));
         }
         names.add(group.name());
      }
      return (names);
   }

   /*******************************************************************************
    ** Find the isolated group backing direct user grants; reject external sharing.
    *******************************************************************************/
   public JSONObject userAccessGroup(String userPk) throws QException
   {
      List<String> ids = graph().userAccessGroups(config.getAppKey(), userPk);
      if(ids.size() > 1)
      {
         throw (new QUserFacingException("Multiple direct-access groups exist for this user. Resolve the duplicate in Authentik first."));
      }
      if(ids.isEmpty())
      {
         return (null);
      }
      JSONObject group = util.getApiJsonOrNull("/core/groups/" + safeKey(ids.get(0)) + "/?include_users=true&include_parents=true&include_children=true");
      GroupGraph.Node node = membersGraph().byPk(ids.get(0));
      if(group == null || node == null || !node.memberPks().equals(List.of(Integer.valueOf(userPk))) || !node.parentPks().isEmpty()
         || !AuthentikSafety.descendantPks(membersGraph(), node.pk()).isEmpty() || node.ownSuperuser()
         || !node.policy().isEmpty() || node.policy().isVoid() || !node.appAccess().isEmpty() || !node.malformed().isEmpty()
         || (group.optJSONArray("roles") != null && !group.getJSONArray("roles").isEmpty()))
      {
         throw (new QUserFacingException("This user's direct-access group was shared or changed outside this editor. Resolve it in Authentik first."));
      }
      return (group);
   }

   /*******************************************************************************
    ** Edit isolated user grants with the subset, stale and last-admin rules.
    *******************************************************************************/
   private AdminPlan planUserPermissions(AdminPlan plan, AdminRequest request) throws QException
   {
      if(targetUser(plan, request.targetKey(), false) == null)
      {
         return (plan);
      }
      JSONObject group;
      try
      {
         group = userAccessGroup(request.targetKey());
      }
      catch(QUserFacingException e)
      {
         return (plan.refuse(e.getMessage()));
      }
      String fingerprint = group == null ? "absent" : AuthentikSafety.groupFingerprint(group, config.getPolicyFormat().attribute());
      if(!fingerprint.equals(request.str("expectedFingerprint")))
      {
         return (plan.refuse("Direct permissions changed since you opened the editor. Open it again before saving."));
      }
      List<String> oldPermissions = group == null ? List.of() : graph().byPk(group.getString("pk")).permissions();
      List<String> newPermissions = AuthentikSafety.parseList(request.str("permissions"));
      if(new LinkedHashSet<>(oldPermissions).equals(new LinkedHashSet<>(newPermissions)))
      {
         return (plan.noChange("Nothing to change."));
      }
      String problem = checkAttributeAdditions(plan, request, newPermissions, List.of(), oldPermissions, List.of());
      if(problem != null)
      {
         return (plan.refuse(problem));
      }
      if(group != null)
      {
         GroupGraph.Node current = membersGraph().byPk(group.getString("pk"));
         GroupGraph simulated = AuthentikSafety.withNodes(membersGraph(), AuthentikSafety.withPermissions(current, newPermissions, List.of()));
         if(AuthentikSafety.removesLastAdmin(adminsNow(), AuthentikSafety.qualifyingAdmins(simulated,
            new EffectivePermissionResolver(simulated, runtime.getPermissionCatalog()), userFacts())))
         {
            return (plan.refuse("Removing these permissions would leave nobody able to manage memberships and permissions."));
         }
      }
      plan.withChange("direct permissions: " + joinOrNone(oldPermissions), "direct permissions: " + joinOrNone(newPermissions));
      plan.getNotes().add("Only this user's direct grants change. Inherited access remains; refresh the user's session to apply changes.");
      if(config.getTwoPersonApproval() && !request.bool("approved") && addsIdentityPermission(newPermissions, oldPermissions))
      {
         plan.withState(AdminPlan.State.NEEDS_APPROVAL).withMessage("granting authentik.* needs a second person");
      }
      return (plan);
   }

   /*******************************************************************************
    ** Edit group grants, preserving independent policy and inherited access.
    *******************************************************************************/
   private AdminPlan planEditPermissions(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject group = targetGroup(plan, request.targetKey());
      if(group == null)
      {
         return (plan);
      }
      GroupGraph.Node node = graph().byPk(request.targetKey());

      List<String> newPermissions = AuthentikSafety.parseList(request.str("permissions"));
      List<String> newAppAccess   = AuthentikSafety.parseList(request.str("appAccess"));
      List<String> oldPermissions = nonNull(AuthentikJson.stringList(group.optJSONObject("attributes"), AuthentikJson.ATTR_PERMISSIONS));
      List<String> oldAppAccess   = nonNull(AuthentikJson.stringList(group.optJSONObject("attributes"), AuthentikJson.ATTR_APP_ACCESS));

      String fingerprint = request.str("expectedFingerprint");
      if(StringUtils.hasContent(fingerprint) && !fingerprint.equals(AuthentikSafety.groupFingerprint(group, config.getPolicyFormat().attribute())))
      {
         return (plan.refuse("This group was changed (for example in the Authentik admin UI) since you opened it. Review it again."));
      }
      if(new LinkedHashSet<>(newPermissions).equals(new LinkedHashSet<>(oldPermissions)) && new LinkedHashSet<>(newAppAccess).equals(new LinkedHashSet<>(oldAppAccess)))
      {
         return (plan.noChange("Nothing to change."));
      }

      String problem = checkAttributeAdditions(plan, request, newPermissions, newAppAccess, oldPermissions, oldAppAccess);
      if(problem != null)
      {
         return (plan.refuse(problem));
      }

      GroupGraph.Node current   = membersGraph().byPk(node.pk());
      GroupGraph      simulated = AuthentikSafety.withNodes(membersGraph(), AuthentikSafety.withPermissions(current, newPermissions, newAppAccess));
      Set<Integer>    before    = adminsNow();
      if(AuthentikSafety.removesLastAdmin(before, AuthentikSafety.qualifyingAdmins(simulated, new EffectivePermissionResolver(simulated, runtime.getPermissionCatalog()), userFacts())))
      {
         return (plan.refuse("Removing these permissions would leave nobody able to manage memberships and permissions."));
      }

      int members = current == null ? 0 : current.memberPks().size();
      plan.withChange("permissions: " + joinOrNone(oldPermissions) + "; app access: " + joinOrNone(oldAppAccess),
         "permissions: " + joinOrNone(newPermissions) + "; app access: " + joinOrNone(newAppAccess));
      plan.getNotes().add(members + " member(s) get the change at their next session refresh.");

      if(config.getTwoPersonApproval() && !request.bool("approved") && addsIdentityPermission(newPermissions, oldPermissions))
      {
         plan.withState(AdminPlan.State.NEEDS_APPROVAL).withMessage("granting authentik.* needs a second person");
      }
      return (plan);
   }



   /*******************************************************************************
    ** Save a group's policy document (DESIGN.md section 12.4): parse it (fail
    ** closed), regenerate it in canonical form (round-trip checked), refuse new
    ** resources this app does not know, and apply the subset rule to the
    ** permissions it adds.
    *******************************************************************************/
   private AdminPlan planSavePolicy(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject group = targetGroup(plan, request.targetKey());
      if(group == null)
      {
         return (plan);
      }
      if(StringUtils.hasContent(request.str("generateProblem")))
      {
         return (plan.refuse(request.str("generateProblem")));
      }
      PolicyFormat format = config.getPolicyFormat();

      List<String> oldNamed   = nonNull(AuthentikJson.stringList(group.optJSONObject("attributes"), AuthentikJson.ATTR_PERMISSIONS));
      Set<String>  extrasNew  = new TreeSet<>(AuthentikSafety.parseList(request.str(EXTRA_PERMISSIONS)));
      extrasNew.removeAll(oldNamed);

      /////////////////////////////////////////////////////////////////////////
      // everything below compares EFFECTIVE permissions (Allow minus Deny)   //
      // of the old and new document against one live universe: adding a Deny //
      // never needs a grant, removing or narrowing a Deny is a grant         //
      /////////////////////////////////////////////////////////////////////////
      PolicyUniverse universe = PolicyUniverse.of(resolver().universe().names());
      PolicyRules    newRules;
      Set<String>    newNamed;
      JSONObject     canonical;
      try
      {
         String submitted = request.str(POLICY_DOCUMENT);
         if(StringUtils.hasContent(submitted))
         {
            PolicyParser.Parsed parsed = PolicyParser.parseForSave(submitted, format, runtime.getPolicyCatalog(), universe);
            newRules = parsed.rules();
            newNamed = parsed.named();
         }
         else
         {
            newRules = PolicyRules.EMPTY;
            newNamed = Set.of();
         }
         canonical = PolicyGenerator.generate(newRules, format, runtime.getPolicyCatalog());
      }
      catch(PolicyParseException e)
      {
         return (plan.refuse("The policy is not valid: " + e.getMessage()));
      }

      Object      stored        = group.optJSONObject("attributes") == null ? null : group.getJSONObject("attributes").opt(format.attribute());
      PolicyRules oldRules      = PolicyRules.EMPTY;
      String      storedProblem = null;
      if(stored != null && !JSONObject.NULL.equals(stored) && !"".equals(stored))
      {
         try
         {
            oldRules = PolicyParser.parseStrict(stored, format, runtime.getPolicyCatalog()).rules();
         }
         catch(PolicyParseException e)
         {
            storedProblem = e.getMessage();
            oldRules = PolicyRules.voided(e.getMessage());
         }
      }

      String fingerprint = request.str("expectedFingerprint");
      if(!StringUtils.hasContent(fingerprint))
      {
         return (plan.refuse("expectedFingerprint is required: Save Policy must carry the fingerprint of the group as the operator reviewed it."));
      }
      if(!fingerprint.equals(AuthentikSafety.groupFingerprint(group, config.getPolicyFormat().attribute())))
      {
         return (plan.refuse("This group was changed (for example in the Authentik admin UI) since you opened it. Review it again."));
      }

      Set<String> effectiveNew = newRules.resolve(universe);
      Set<String> effectiveOld = oldRules.resolve(universe);
      Set<String> added        = new TreeSet<>(effectiveNew);
      added.removeAll(effectiveOld);
      Set<String> removed = new TreeSet<>(effectiveOld);
      removed.removeAll(effectiveNew);
      Set<String> released = new TreeSet<>(oldRules.withheld(universe));
      released.removeAll(newRules.withheld(universe));

      Set<String> exactAdded = exactAllowed(newRules);
      exactAdded.removeAll(exactAllowed(oldRules));
      exactAdded.removeAll(newNamed);
      Set<String> unknownNew = runtime.getPolicyCatalog().unknownPermissions(exactAdded);
      if(!unknownNew.isEmpty())
      {
         return (plan.refuse("These are not permissions of this app: " + String.join(", ", unknownNew) + ". Pick them in the editor."));
      }

      boolean fullAccess = newRules.hasFullAccess();
      boolean noChange   = newRules.equals(oldRules) && storedProblem == null && extrasNew.isEmpty();
      if(noChange && !fullAccess)
      {
         return (plan.noChange("Nothing to change."));
      }
      Set<String> needed = new TreeSet<>(fullAccess ? effectiveNew : added);
      needed.addAll(released);
      for(String extra : extrasNew)
      {
         needed.addAll(resolver().expand(extra));
      }
      Set<String> missing = AuthentikSafety.missing(needed, operator().permissions());
      if(!missing.isEmpty())
      {
         return (plan.refuse("You cannot grant permissions you do not hold yourself: " + String.join(", ", missing)));
      }

      if(noChange)
      {
         return (plan.noChange("Nothing to change."));
      }

      if(newRules.hasDeny() || !removed.isEmpty() || oldRules.hasFullAccess())
      {
         GroupGraph.Node current = membersGraph().byPk(request.targetKey());
         GroupGraph simulated = AuthentikSafety.withNodes(membersGraph(), AuthentikSafety.withPolicy(current, newRules));
         if(AuthentikSafety.removesLastAdmin(adminsNow(), AuthentikSafety.qualifyingAdmins(simulated,
            new EffectivePermissionResolver(simulated, runtime.getPermissionCatalog()), userFacts())))
         {
            return (plan.refuse("Saving this policy would leave nobody able to manage memberships and permissions."));
         }
      }

      plan.withChange(policySummary(oldRules), policySummary(newRules));
      if(request.bool("generated"))
      {
         plan.getNotes().add("Generated from current access: " + PolicyGenerator.toCompact(canonical));
         if(StringUtils.hasContent(request.str("skippedPermissions")))
         {
            plan.getNotes().add("Skipped (this app does not define them): " + request.str("skippedPermissions").replace("\n", ", "));
         }
      }
      if(!extrasNew.isEmpty())
      {
         plan.getNotes().add("Also added to qqq.io/permissions (not expressible as a policy): " + abbreviate(extrasNew));
      }
      if(!added.isEmpty())
      {
         plan.getNotes().add("Adds: " + (fullAccess && !oldRules.hasFullAccess() ? PolicyPermissions.FULL_ACCESS_LABEL : abbreviate(added)));
      }
      if(!removed.isEmpty())
      {
         plan.getNotes().add("Removes: " + (oldRules.hasFullAccess() && !fullAccess ? PolicyPermissions.FULL_ACCESS_LABEL : abbreviate(removed)));
      }
      List<String> newDenials = new ArrayList<>(newRules.denyLabels());
      newDenials.removeAll(oldRules.denyLabels());
      if(!newDenials.isEmpty())
      {
         plan.getNotes().add("Denies (wins over every grant, in every group): " + abbreviate(newDenials));
      }
      if(!released.isEmpty())
      {
         plan.getNotes().add("Stops withholding (members of this group and below can get these from other groups): " + abbreviate(released));
      }
      if(storedProblem != null)
      {
         plan.getNotes().add("The policy stored in Authentik was not valid (" + storedProblem + "); saving replaces it.");
      }
      Set<String> keptUnknown = runtime.getPolicyCatalog().unknownPermissions(exactAllowed(newRules).stream().filter(n -> !newNamed.contains(n)).collect(Collectors.toCollection(TreeSet::new)));
      if(!keptUnknown.isEmpty())
      {
         plan.getNotes().add("Kept although this app does not define them: " + abbreviate(keptUnknown));
      }
      JSONArray users = group.optJSONArray("users");
      plan.getNotes().add((users == null ? 0 : users.length()) + " member(s), and the members of groups below it, get the change at their next sign-in or token refresh.");
      plan.getNotes().add(canonical.getJSONArray("Statement").length() + " statement(s), " + effectiveNew.size() + " current permission(s); the document round-trips.");

      if(Boolean.TRUE.equals(config.getPolicyTwoPersonApproval()) && !request.bool("approved"))
      {
         plan.withState(AdminPlan.State.NEEDS_APPROVAL).withMessage("policy changes need a second person");
      }
      return (plan);
   }



   /*******************************************************************************
    ** The exact permission names of the Allow side (prefix and full access
    ** terms are symbolic and not listed).
    *******************************************************************************/
   private static Set<String> exactAllowed(PolicyRules rules)
   {
      Set<String> rs = new TreeSet<>();
      for(PolicyTerm term : rules.allowTerms())
      {
         if(term instanceof PolicyTerm.Exact exact)
         {
            rs.add(exact.name());
         }
      }
      return (rs);
   }



   /*******************************************************************************
    ** Fill a Save Policy request from what members of the group get TODAY from
    ** the host (DESIGN.md section 12.8): the policy-expressible permissions
    ** (joined with the group's current policy, so nothing is removed) become
    ** the document; named permissions this app defines but a policy cannot
    ** express go to qqq.io/permissions; the rest are listed as skipped.
    *******************************************************************************/
   public AdminRequest withGeneratedPolicy(AdminRequest request) throws QException
   {
      request.with("generated", true);
      if(config.getHostPermissionSource() == null)
      {
         return (request.with("generateProblem", "This app has no host permission source, so there is no current access to generate from."));
      }
      JSONObject group = util.getApiJsonOrNull("/core/groups/" + safeKey(request.targetKey()) + "/?include_users=true&include_parents=true&include_children=false");
      if(group == null)
      {
         return (request.with("generateProblem", "That group no longer exists."));
      }
      if(!StringUtils.hasContent(request.str("expectedFingerprint")))
      {
         request.with("expectedFingerprint", AuthentikSafety.groupFingerprint(group, config.getPolicyFormat().attribute()));
      }
      PolicyFormat format    = config.getPolicyFormat();
      Object       stored    = group.optJSONObject("attributes") == null ? null : group.getJSONObject("attributes").opt(format.attribute());
      PolicyRules  existing  = PolicyParser.parse(stored, format, runtime.getPolicyCatalog());
      if(existing.isVoid())
      {
         return (request.with("generateProblem", "The group's stored policy is not valid (" + existing.voidReason() + "), so Generate cannot tell which Deny statements it holds. Fix or remove it in the policy editor first."));
      }
      Set<PolicyTerm> policy = new LinkedHashSet<>(existing.allowTerms());

      Set<String> expressible = runtime.getPolicyCatalog().permissionNames();
      Set<String> extras      = new TreeSet<>();
      Set<String> skipped     = new TreeSet<>();
      for(String permission : config.getHostPermissionSource().groupPermissions(group.optString("name")))
      {
         if(expressible.contains(permission))
         {
            policy.add(new PolicyTerm.Exact(permission));
         }
         else if(!resolver().expand(permission).isEmpty())
         {
            extras.add(permission);
         }
         else
         {
            skipped.add(permission);
         }
      }
      try
      {
         request.with(POLICY_DOCUMENT, PolicyGenerator.toCompact(PolicyGenerator.generate(PolicyRules.of(policy, existing.denyTerms()), format, runtime.getPolicyCatalog())));
      }
      catch(PolicyParseException e)
      {
         return (request.with("generateProblem", "The current access cannot be written as a policy: " + e.getMessage()));
      }
      return (request.with(EXTRA_PERMISSIONS, String.join("\n", extras)).with("skippedPermissions", String.join("\n", skipped)));
   }



   /*******************************************************************************
    ** Delete a person (DESIGN.md section 12.5): explicit, typed, never yourself,
    ** a protected account or the last identity administrator.
    *******************************************************************************/
   private AdminPlan planDeleteUser(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject user = targetUser(plan, request.targetKey(), false);
      if(user == null)
      {
         return (plan);
      }
      String typed = typedProblem(request, user.optString("username"));
      if(typed != null)
      {
         return (plan.refuse(typed));
      }
      Set<Integer> before = adminsNow();
      if(before.contains(user.optInt("pk")))
      {
         List<AuthentikSafety.UserFacts> changed = new ArrayList<>();
         for(AuthentikSafety.UserFacts facts : userFacts())
         {
            if(facts.pk() != user.optInt("pk"))
            {
               changed.add(facts);
            }
         }
         if(AuthentikSafety.removesLastAdmin(before, AuthentikSafety.qualifyingAdmins(membersGraph(), new EffectivePermissionResolver(membersGraph(), runtime.getPermissionCatalog()), changed)))
         {
            return (plan.refuse("This is the last active person who can manage memberships and permissions. Add another administrator first."));
         }
      }
      plan.getNotes().add("Deleting cannot be undone. Deactivate User keeps the account and its history.");
      return (plan.withChange(user.optString("username") + " <" + user.optString("email") + ">", "deleted"));
   }



   /*******************************************************************************
    ** Delete a group (DESIGN.md section 12.5): explicit, typed, and only when it
    ** has no members and no child groups (remove them first, so nobody loses
    ** access by surprise).
    *******************************************************************************/
   private AdminPlan planDeleteGroup(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject group = targetGroup(plan, request.targetKey());
      if(group == null)
      {
         return (plan);
      }
      String name = group.optString("name");
      if(!request.str("confirmText").equals(name) && !request.bool("approved"))
      {
         return (plan.refuse("Type the group name (" + name + ") to confirm."));
      }
      JSONArray users = group.optJSONArray("users");
      if(users != null && !users.isEmpty())
      {
         return (plan.refuse("The group has " + users.length() + " member(s). Remove them first."));
      }
      List<String> children = new ArrayList<>();
      for(GroupGraph.Node node : graph().nodes())
      {
         if(node.parentPks().contains(request.targetKey()))
         {
            children.add(node.name());
         }
      }
      if(!children.isEmpty())
      {
         return (plan.refuse("The group has child groups (" + String.join(", ", children) + "). Change their parents first."));
      }
      plan.getNotes().add("Deleting cannot be undone. Its permissions, app access and policy go with it.");
      return (plan.withChange(name, "deleted"));
   }



   /*******************************************************************************
    ** Why the submitted other-attributes JSON cannot be applied, or null. It must
    ** be a JSON object without reserved keys (qqq.io/ and goauthentik.io/ are
    ** set elsewhere), and editing attributes needs authentik.audit.read
    ** (attributes are sensitive, DESIGN.md section 5.3).
    *******************************************************************************/
   private String otherAttributesProblem(AdminRequest request, JSONObject current) throws QException
   {
      if(!StringUtils.hasContent(request.str(OTHER_ATTRIBUTES)))
      {
         return (null);
      }
      try
      {
         JSONObject submitted = parseOtherAttributes(request.str(OTHER_ATTRIBUTES));
         for(String key : submitted.keySet())
         {
            if(isReservedAttribute(key, config.getPolicyFormat().attribute()))
            {
               return ("The attribute " + key + " is reserved; it is set by Edit Permissions, Edit Policy or Authentik itself.");
            }
         }
      }
      catch(QUserFacingException e)
      {
         return (e.getMessage());
      }
      if(changedAttributeKeys(request, current) != null && !operator().permissions().contains(IdentityPermission.AUDIT_READ.getSessionPermission()) && !operator().bootstrap())
      {
         return ("Editing attributes needs " + IdentityPermission.AUDIT_READ.getShortName() + ".");
      }
      return (null);
   }



   /*******************************************************************************
    ** The keys whose values the submitted attributes change (added, changed or
    ** removed), or null for no change. Blank means "leave them as they are"
    ** ({} removes them all). A null current compares against nothing.
    *******************************************************************************/
   private String changedAttributeKeys(AdminRequest request, JSONObject current) throws QUserFacingException
   {
      if(!StringUtils.hasContent(request.str(OTHER_ATTRIBUTES)))
      {
         return (null);
      }
      JSONObject submitted = parseOtherAttributes(request.str(OTHER_ATTRIBUTES));
      JSONObject others    = otherAttributes(current, config.getPolicyFormat().attribute());
      Set<String> changed  = new TreeSet<>();
      for(String key : submitted.keySet())
      {
         if(!others.has(key) || !String.valueOf(others.get(key)).equals(String.valueOf(submitted.get(key))))
         {
            changed.add(key);
         }
      }
      for(String key : others.keySet())
      {
         if(!submitted.has(key))
         {
            changed.add(key);
         }
      }
      return (changed.isEmpty() ? null : String.join(", ", changed));
   }



   /*******************************************************************************
    ** The current attributes with the non-reserved part replaced by the
    ** submitted object (reserved keys are kept as they are).
    *******************************************************************************/
   static JSONObject mergeOtherAttributes(JSONObject current, String submittedText, String policyAttribute) throws QUserFacingException
   {
      JSONObject rs = new JSONObject();
      if(current != null)
      {
         for(String key : current.keySet())
         {
            if(isReservedAttribute(key, policyAttribute))
            {
               rs.put(key, current.get(key));
            }
         }
      }
      JSONObject submitted = parseOtherAttributes(submittedText);
      for(String key : submitted.keySet())
      {
         if(!isReservedAttribute(key, policyAttribute))
         {
            rs.put(key, submitted.get(key));
         }
      }
      return (rs);
   }



   /*******************************************************************************
    ** The non-reserved attributes, as shown on Edit User and Edit Group.
    *******************************************************************************/
   public static JSONObject otherAttributes(JSONObject attributes, String policyAttribute)
   {
      JSONObject rs = new JSONObject();
      if(attributes != null)
      {
         for(String key : attributes.keySet())
         {
            if(!isReservedAttribute(key, policyAttribute))
            {
               rs.put(key, attributes.get(key));
            }
         }
      }
      return (rs);
   }



   /*******************************************************************************
    ** Keys QQQ manages elsewhere (qqq.io/ and the configured policy attribute,
    ** which has its own parse check, subset rule and history) or Authentik owns
    ** (goauthentik.io/).
    *******************************************************************************/
   static boolean isReservedAttribute(String key, String policyAttribute)
   {
      return (key.startsWith(AuthentikJson.QQQ_ATTRIBUTE_PREFIX) || key.startsWith("goauthentik.io/") || key.equals(policyAttribute));
   }



   /*******************************************************************************
    ** A submitted attributes text as a JSON object (blank means none).
    *******************************************************************************/
   private static JSONObject parseOtherAttributes(String text) throws QUserFacingException
   {
      if(!StringUtils.hasContent(text))
      {
         return (new JSONObject());
      }
      try
      {
         return (new JSONObject(text));
      }
      catch(Exception e)
      {
         throw (new QUserFacingException("Other attributes must be a JSON object, e.g. {\"department\": \"sales\"}."));
      }
   }



   /*******************************************************************************
    ** "n permission(s): a, b, ..." for the audit before/after.
    *******************************************************************************/
   private static String policySummary(PolicyRules rules)
   {
      if(rules.isEmpty())
      {
         return ("no policy");
      }
      String deny = rules.hasDeny() ? "; Deny: " + abbreviate(rules.denyLabels()) : "";
      if(rules.hasFullAccess())
      {
         return (PolicyPermissions.FULL_ACCESS_LABEL + deny);
      }
      List<String> allow = rules.allowLabels();
      return ((allow.isEmpty() ? "no grants" : allow.size() + " permission(s): " + abbreviate(allow)) + deny);
   }



   /*******************************************************************************
    ** The first 12 names, then "and n more".
    *******************************************************************************/
   private static String abbreviate(Collection<String> names)
   {
      List<String> list = new ArrayList<>(names);
      if(list.size() <= 12)
      {
         return (String.join(", ", list));
      }
      return (String.join(", ", list.subList(0, 12)) + " and " + (list.size() - 12) + " more");
   }



   /*******************************************************************************
    ** Send the password-reset email (Authentik's own email; no link is shown).
    *******************************************************************************/
   private AdminPlan planRecovery(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject user = targetUser(plan, request.targetKey(), false);
      if(user == null)
      {
         return (plan);
      }
      if(!user.optBoolean("is_active", true))
      {
         return (plan.refuse("The user is inactive. Reactivate them first."));
      }
      if(!StringUtils.hasContent(user.optString("email")))
      {
         return (plan.refuse("The user has no email address."));
      }
      if(!StringUtils.hasContent(config.getRecoveryEmailStage()))
      {
         return (plan.refuse("The password email is not configured (recoveryEmailStage)."));
      }
      return (plan.withChange(null, "password reset email to " + user.optString("email")));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private AdminPlan planResetMfa(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject user = targetUser(plan, request.targetKey(), false);
      if(user == null)
      {
         return (plan);
      }
      String typed = typedProblem(request, user.optString("username"));
      if(typed != null)
      {
         return (plan.refuse(typed));
      }
      int devices = mfaDevices(user.optInt("pk")).size();
      if(devices == 0)
      {
         return (plan.noChange("No MFA devices."));
      }
      return (plan.withChange(devices + " MFA device(s)", "none (they set up MFA again)"));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private AdminPlan planAppPasswords(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject user = targetUser(plan, request.targetKey(), true);
      if(user == null)
      {
         return (plan);
      }
      String typed = typedProblem(request, user.optString("username"));
      if(typed != null)
      {
         return (plan.refuse(typed));
      }
      int tokens = appPasswords(user.optString("username")).size();
      if(tokens == 0)
      {
         return (plan.noChange("No app passwords."));
      }
      return (plan.withChange(tokens + " app password(s)", "none"));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private AdminPlan planSessions(AdminPlan plan, AdminRequest request) throws QException
   {
      JSONObject user = targetUser(plan, request.targetKey(), false);
      if(user == null)
      {
         return (plan);
      }
      int sessions = sessions(user.optString("username")).size();
      if(sessions == 0)
      {
         return (plan.noChange("No active sessions."));
      }
      return (plan.withChange(sessions + " session(s)", "none (signed out)"));
   }



   //////////////////////////////////////////////////////////////////////////////////////////
   // shared rule checks
   //////////////////////////////////////////////////////////////////////////////////////////



   /*******************************************************************************
    ** Load a target user and apply the user rules: it exists, is in scope, is
    ** not protected, is not the operator, and (unless allowed) is not a service
    ** account. Refuses the plan and returns null when a rule fails.
    **
    ** @param serviceAccountsOk whether service accounts may be targeted
    *******************************************************************************/
   private JSONObject targetUser(AdminPlan plan, String pk, boolean serviceAccountsOk) throws QException
   {
      JSONObject user = util.getObject(AuthentikTables.get(AuthentikTables.USER), pk);
      if(user == null)
      {
         plan.refuse("That user no longer exists.");
         return (null);
      }
      plan.withTargetLabel(user.optString("username"));
      if(!guard.isUserInScope(user))
      {
         plan.refuse("That user is outside the users this app manages.");
         return (null);
      }
      AuthentikGuard.ProtectionResult protection = guard.protection(user);
      if(protection.isProtected())
      {
         plan.refuse("Protected account (" + protection.reason() + "). Use the Authentik admin UI.");
         return (null);
      }
      Operator op = operator();
      if((op.pk() != null && op.pk() == user.optInt("pk")) || (op.email() != null && op.email().equalsIgnoreCase(user.optString("email"))))
      {
         plan.refuse("You cannot change your own account.");
         return (null);
      }
      if("service_account".equals(user.optString("type")) && !serviceAccountsOk)
      {
         plan.refuse("Service accounts can only be deactivated or have their app passwords revoked.");
         return (null);
      }
      return (user);
   }



   /*******************************************************************************
    ** Load a target group (with members) and refuse superuser groups and groups
    ** that inherit superuser status.
    *******************************************************************************/
   private JSONObject targetGroup(AdminPlan plan, String pk) throws QException
   {
      JSONObject group = util.getApiJsonOrNull("/core/groups/" + safeKey(pk) + "/?include_users=true&include_parents=true&include_children=true");
      if(group == null)
      {
         plan.refuse("That group no longer exists.");
         return (null);
      }
      if(graph().isUserAccessGroup(pk))
      {
         plan.refuse("Use Edit User Permissions on the owning user to change this dedicated access group.");
         return (null);
      }
      plan.withTargetLabel(group.optString("name"));
      if(graph().byPk(pk) == null)
      {
         plan.refuse("That group is not in this app's scope.");
         return (null);
      }
      if(graph().isSuperuserInherited(pk))
      {
         plan.refuse("Superuser groups (and their descendants) cannot be managed here. Use the Authentik admin UI.");
         return (null);
      }
      return (group);
   }



   /*******************************************************************************
    ** Whether the operator may put people in a group: it is not a superuser
    ** group, and the operator holds everything it confers (the subset rule),
    ** including app access. Returns the refusal text, or null.
    *******************************************************************************/
   String checkGroupGrantable(GroupGraph.Node node) throws QException
   {
      if(graph().isUserAccessGroup(node.pk()))
      {
         return ("User-specific access groups cannot be assigned to other users.");
      }
      if(graph().isSuperuserInherited(node.pk()))
      {
         return ("Superuser groups cannot be managed here (use the Authentik admin UI): " + node.name());
      }
      EffectivePermissionResolver.Resolution conferred = resolver().resolveGroups(List.of(node.pk()));
      Set<String> missing = AuthentikSafety.missing(conferred.sessionPermissions(), operator().permissions());
      if(!missing.isEmpty())
      {
         return ("You cannot add people to " + node.name() + " because it grants permissions you do not hold yourself: " + String.join(", ", missing));
      }
      Set<String> apps = AuthentikSafety.missing(conferred.appAccess(), operator().appAccess());
      if(!apps.isEmpty() && !operator().bootstrap())
      {
         return ("You cannot add people to " + node.name() + " because it gives sign-in access to apps you cannot access yourself: " + String.join(", ", apps));
      }
      return (null);
   }



   /*******************************************************************************
    ** Whether a group may become a parent: not a superuser group or descendant,
    ** and its permissions are ones the operator holds. Returns the refusal, or
    ** null.
    *******************************************************************************/
   private String checkParentAllowed(GroupGraph.Node parent) throws QException
   {
      if(graph().isUserAccessGroup(parent.pk()))
      {
         return ("A user-specific access group cannot be inherited by other groups.");
      }
      if(graph().isSuperuserInherited(parent.pk()))
      {
         return ("A group cannot be placed under a superuser group (or one of its descendants): " + parent.name());
      }
      Set<String> missing = AuthentikSafety.missing(resolver().resolveGroups(List.of(parent.pk())).sessionPermissions(), operator().permissions());
      if(!missing.isEmpty())
      {
         return ("The parent group " + parent.name() + " grants permissions you do not hold yourself: " + String.join(", ", missing));
      }
      return (null);
   }



   /*******************************************************************************
    ** Check new qqq.io/permissions and qqq.io/app-access values: every entry
    ** must be a known permission (or authentik.*), and every ADDED entry must be
    ** held by the operator (the subset rule); added app keys must be apps the
    ** operator can access. Returns the refusal, or null.
    *******************************************************************************/
   private String checkAttributeAdditions(AdminPlan plan, AdminRequest request, List<String> permissions, List<String> appAccess,
      List<String> oldPermissions, List<String> oldAppAccess) throws QException
   {
      EffectivePermissionResolver resolver = resolver();
      Set<String>                 needed   = new TreeSet<>();
      for(String raw : permissions)
      {
         Set<String> expanded = resolver.expand(raw);
         if(expanded.isEmpty())
         {
            if(!oldPermissions.contains(raw))
            {
               return ("Unknown permission: " + raw + ". Pick a permission this app defines, or authentik.*.");
            }
            continue;
         }
         if(!oldPermissions.contains(raw))
         {
            needed.addAll(expanded);
         }
      }
      Set<String> missing = AuthentikSafety.missing(needed, operator().permissions());
      if(!missing.isEmpty())
      {
         return ("You cannot grant permissions you do not hold yourself: " + String.join(", ", missing));
      }

      for(String app : appAccess)
      {
         if(!oldAppAccess.contains(app) && !operator().appAccess().contains(app) && !operator().bootstrap())
         {
            return ("You cannot give sign-in access to " + app + " because you cannot sign in to it yourself.");
         }
      }
      return (null);
   }



   /*******************************************************************************
    ** Whether the new permission list adds an entry that expands to any
    ** authentik.* permission.
    *******************************************************************************/
   private boolean addsIdentityPermission(List<String> newPermissions, List<String> oldPermissions) throws QException
   {
      EffectivePermissionResolver resolver = resolver();
      for(String raw : newPermissions)
      {
         if(oldPermissions.contains(raw))
         {
            continue;
         }
         for(String expanded : resolver.expand(raw))
         {
            if(expanded.startsWith("authentik."))
            {
               return (true);
            }
         }
      }
      return (false);
   }



   /*******************************************************************************
    ** The typed-confirmation rule: the operator types the target's name.
    ** Returns the refusal, or null.
    *******************************************************************************/
   private String typedProblem(AdminRequest request, String expected)
   {
      if(request.str("confirmText").equalsIgnoreCase(expected) || request.bool("approved"))
      {
         return (null);
      }
      return ("Type the username (" + expected + ") to confirm.");
   }



   //////////////////////////////////////////////////////////////////////////////////////////
   // performing
   //////////////////////////////////////////////////////////////////////////////////////////



   /*******************************************************************************
    ** Send the change to Authentik. Returns the message for the Result step.
    *******************************************************************************/
   private String perform(AdminPlan plan, WriteAuthorization auth, String correlationId) throws QException
   {
      AdminRequest request = plan.getRequest();
      switch(request.action())
      {
         case CREATE_USER:
            return (performCreateUser(plan, auth));
         case INVITE_USER:
         {
            InvitationAssignmentPlan assignments = requestedGroupNames(request, "groups").isEmpty() ? null : prepareInvitationAssignments(request);
            var intent = assignments == null ? null : invitationStore(store ->
            {
               String reference = store.create(assignments.operatorPk(), assignments.operatorUuid(), assignments.flowSlug(), request.reason(), assignments.groups());
               return (java.util.Objects.requireNonNull(store.find(reference)));
            });
            JSONObject body = new JSONObject()
               .put("name", "qqq-" + correlationId.substring(0, 8))
               .put("single_use", true)
               .put("expires", (intent == null ? Instant.now().plus(7, ChronoUnit.DAYS) : intent.expiresAt()).toString())
               .put("fixed_data", new JSONObject().put("email", request.str("email")));
            if(intent != null)
            {
               body.getJSONObject("fixed_data").put(AuthentikInvitationEvidence.REFERENCE, intent.reference());
            }
            if(StringUtils.hasContent(request.str("name")))
            {
               body.getJSONObject("fixed_data").put("name", request.str("name"));
            }
            String flow = assignments == null ? flowUuid(config.getInvitationFlow()) : assignments.flowUuid();
            if(flow == null)
            {
               throw (new QUserFacingException("The configured invitation flow is unavailable. No invitation was created."));
            }
            body.put("flow", flow);
            JSONObject invitation = util.write(auth, "POST", "/stages/invitation/invitations/", body);
            if(intent != null)
            {
               try
               {
                  if(!invitationStore(store -> store.attach(intent.reference(), invitation.getString("pk"))))
                  {
                     throw (new QException("Invitation attachment refused."));
                  }
               }
               catch(QException failure)
               {
                  throw (new QException("Invitation created, but assignment state could not be attached. The email was not sent; review the invitation before retrying."));
               }
            }
            util.write(auth, "POST", "/stages/invitation/invitations/" + invitation.optString("pk") + "/send_email/",
               new JSONObject().put("email_addresses", new JSONArray().put(request.str("email"))));
            return ("Invitation sent to " + request.str("email") + "." + (intent == null ? "" : " Selected groups/roles are saved for assignment after enrollment."));
         }
         case CANCEL_INVITATION:
            if(config.hasFeature(com.kingsrook.qbits.authentik.AuthentikFeature.MIRROR))
            {
               var intent = invitationStore(store -> store.findByInvitation(request.targetKey()));
               if(intent != null && List.of("WAITING", "READY").contains(intent.status())
                  && !invitationStore(store -> store.cancel(intent.reference())))
               {
                  throw (new QException("Pending invitation assignments could not be cancelled. Review their current status."));
               }
            }
            if(util.getApiJsonOrNull("/stages/invitation/invitations/" + safeKey(request.targetKey()) + "/") != null)
            {
               util.write(auth, "DELETE", "/stages/invitation/invitations/" + safeKey(request.targetKey()) + "/", null);
            }
            return ("Invitation cancelled.");
         case EDIT_USER:
         {
            JSONObject body = new JSONObject();
            for(String key : List.of("username", "name", "email", "path"))
            {
               if(request.params().containsKey(key) && (!key.equals("username") || StringUtils.hasContent(request.str(key))))
               {
                  body.put(key, request.str(key));
               }
            }
            if(changedAttributeKeys(request, null) != null)
            {
               JSONObject fresh = util.getObject(AuthentikTables.get(AuthentikTables.USER), request.targetKey());
               body.put("attributes", mergeOtherAttributes(fresh == null ? null : fresh.optJSONObject("attributes"), request.str(OTHER_ATTRIBUTES), config.getPolicyFormat().attribute()));
            }
            util.write(auth, "PATCH", "/core/users/" + safeKey(request.targetKey()) + "/", body);
            return ("User updated.");
         }
         case DEACTIVATE_USER:
         {
            util.write(auth, "PATCH", "/core/users/" + safeKey(request.targetKey()) + "/", new JSONObject().put("is_active", false));
            String suffix = "";
            if(request.bool("revokeAppPasswords"))
            {
               int revoked = revokeAppPasswords(auth, plan.getTargetLabel());
               suffix = " " + revoked + " app password(s) revoked.";
            }
            return ("User deactivated; their sessions were ended." + suffix);
         }
         case REACTIVATE_USER:
            util.write(auth, "PATCH", "/core/users/" + safeKey(request.targetKey()) + "/", new JSONObject().put("is_active", true));
            return ("User reactivated.");
         case ADD_MEMBER:
         {
            if(deferredInvitation != null)
            {
               runtime.invalidateCache();
               operator = null;
               graph = null;
               requireInvitationAuthority(operator());
               AdminPlan current = planMembership(new AdminPlan(request), request);
               if(current.getState() == AdminPlan.State.NO_CHANGE)
               {
                  return (current.getMessage());
               }
               if(!current.isRunnable())
               {
                  throw (new QPermissionDeniedException(current.getMessage()));
               }
            }
            String[] parts = request.targetKey().split(":", 2);
            util.write(auth, "POST", "/core/groups/" + safeKey(parts[0]) + "/add_user/", new JSONObject().put("pk", Integer.parseInt(parts[1])));
            return ("Added to the group.");
         }
         case REMOVE_MEMBER:
         {
            String[] parts = request.targetKey().split(":", 2);
            util.write(auth, "POST", "/core/groups/" + safeKey(parts[0]) + "/remove_user/", new JSONObject().put("pk", Integer.parseInt(parts[1])));
            return ("Removed from the group.");
         }
         case CREATE_GROUP:
         {
            JSONArray parents = new JSONArray();
            for(String parentName : requestedGroupNames(request, "parents"))
            {
               parents.put(graph().byName(parentName).pk());
            }
            JSONObject attributes = new JSONObject();
            if(request.bool("applicationRole"))
            {
               attributes.put(com.kingsrook.qbits.authentik.permissions.ApplicationRole.ATTRIBUTE, true);
            }
            putList(attributes, AuthentikJson.ATTR_PERMISSIONS, AuthentikSafety.parseList(request.str("permissions")));
            putList(attributes, AuthentikJson.ATTR_APP_ACCESS, AuthentikSafety.parseList(request.str("appAccess")));
            util.write(auth, "POST", "/core/groups/", new JSONObject().put("name", request.str("name")).put("is_superuser", false).put("parents", parents).put("attributes", attributes));
            return ("Group created.");
         }
         case EDIT_GROUP:
         {
            JSONObject body = new JSONObject();
            if(StringUtils.hasContent(request.str("name")))
            {
               body.put("name", request.str("name"));
            }
            if(changedAttributeKeys(request, null) != null)
            {
               runtime.invalidateCache();
               JSONObject fresh = util.getApiJsonOrNull("/core/groups/" + safeKey(request.targetKey()) + "/?include_users=false&include_parents=false&include_children=false");
               body.put("attributes", mergeOtherAttributes(fresh == null ? null : fresh.optJSONObject("attributes"), request.str(OTHER_ATTRIBUTES), config.getPolicyFormat().attribute()));
            }
            if(request.params().containsKey("resolvedParentPks"))
            {
               JSONArray parents = new JSONArray();
               for(String pk : AuthentikSafety.parseList(request.str("resolvedParentPks")))
               {
                  parents.put(pk);
               }
               body.put("parents", parents);
            }
            util.write(auth, "PATCH", "/core/groups/" + safeKey(request.targetKey()) + "/", body);
            return ("Group updated.");
         }
         case EDIT_USER_PERMISSIONS:
         {
            JSONObject group = userAccessGroup(request.targetKey());
            JSONObject attributes = group == null ? new JSONObject() : new JSONObject(group.getJSONObject("attributes").toString());
            attributes.put(GroupGraph.USER_ACCESS_ATTRIBUTE, config.getAppKey() + ":" + request.targetKey());
            putList(attributes, AuthentikJson.ATTR_PERMISSIONS, AuthentikSafety.parseList(request.str("permissions")));
            if(group == null)
            {
               util.write(auth, "POST", "/core/groups/", new JSONObject()
                  .put("name", "qqq-" + config.getAppKey() + "-user-" + request.targetKey() + "-access")
                  .put("is_superuser", false).put("parents", new JSONArray()).put("users", new JSONArray().put(Integer.valueOf(request.targetKey())))
                  .put("attributes", attributes));
            }
            else
            {
               util.write(auth, "PATCH", "/core/groups/" + safeKey(group.getString("pk")) + "/", new JSONObject().put("attributes", attributes));
            }
            return ("User permissions updated.");
         }
         case EDIT_PERMISSIONS:
         {
            ///////////////////////////////////////////////////////////////////////////
            // read the group again right before writing, and merge only the two    //
            // qqq.io keys into its CURRENT attributes, so other attributes (and    //
            // edits made in the Authentik UI) survive                              //
            ///////////////////////////////////////////////////////////////////////////
            runtime.invalidateCache();
            JSONObject fresh = util.getApiJsonOrNull("/core/groups/" + safeKey(request.targetKey()) + "/?include_users=false&include_parents=false&include_children=false");
            if(fresh == null)
            {
               throw (new QUserFacingException("That group no longer exists."));
            }
            JSONObject attributes = fresh.optJSONObject("attributes") == null ? new JSONObject() : new JSONObject(fresh.getJSONObject("attributes").toString());
            putList(attributes, AuthentikJson.ATTR_PERMISSIONS, AuthentikSafety.parseList(request.str("permissions")));
            putList(attributes, AuthentikJson.ATTR_APP_ACCESS, AuthentikSafety.parseList(request.str("appAccess")));
            util.write(auth, "PATCH", "/core/groups/" + safeKey(request.targetKey()) + "/", new JSONObject().put("attributes", attributes));
            return ("Permissions and app access updated.");
         }
         case SAVE_POLICY:
            return (performSavePolicy(plan, auth));
         case DELETE_USER:
            util.write(auth, "DELETE", "/core/users/" + safeKey(request.targetKey()) + "/", null);
            return ("User deleted in Authentik.");
         case DELETE_GROUP:
         {
            util.write(auth, "DELETE", "/core/groups/" + safeKey(request.targetKey()) + "/", null);
            try
            {
               PolicyStore.delete(config, request.targetKey());
            }
            catch(Exception e)
            {
               LOG.warn("The group was deleted but its policy record could not be removed", logPair("group", request.targetKey()), logPair("error", e.getMessage()));
            }
            return ("Group deleted in Authentik.");
         }
         case SEND_RECOVERY_EMAIL:
            sendRecovery(auth, request.targetKey());
            return ("Password reset email sent by Authentik.");
         case RESET_MFA:
         {
            int removed = 0;
            for(JSONObject device : mfaDevices(Integer.parseInt(request.targetKey())))
            {
               String path = devicePath(device);
               if(path != null)
               {
                  util.write(auth, "DELETE", path, null);
                  removed++;
               }
            }
            return (removed + " MFA device(s) removed; they set up MFA again at next sign-in.");
         }
         case REVOKE_APP_PASSWORDS:
            return (revokeAppPasswords(auth, plan.getTargetLabel()) + " app password(s) revoked.");
         case REVOKE_SESSIONS:
            util.write(auth, "DELETE", "/core/authenticated_sessions/bulk_delete/?user_pks=" + safeKey(request.targetKey()), null);
            return ("Sessions revoked.");
         default:
            throw (new QException("Unsupported action " + request.action()));
      }
   }



   /*******************************************************************************
    ** Write the canonical policy into the group's CURRENT attributes (re-read
    ** right before, so other attributes and UI edits survive), then record the
    ** save in authentik_policy. Authentik is the source of truth: if only the
    ** QQQ record fails, the result says so but the save stands.
    *******************************************************************************/
   private String performSavePolicy(AdminPlan plan, WriteAuthorization auth) throws QException
   {
      AdminRequest request = plan.getRequest();
      PolicyFormat format  = config.getPolicyFormat();
      PolicyRules  rules;
      JSONObject   canonical;
      try
      {
         String submitted = request.str(POLICY_DOCUMENT);
         rules = StringUtils.hasContent(submitted) ? PolicyParser.parseStrict(submitted, format, runtime.getPolicyCatalog()).rules() : PolicyRules.EMPTY;
         canonical = PolicyGenerator.generate(rules, format, runtime.getPolicyCatalog());
      }
      catch(PolicyParseException e)
      {
         throw (new QUserFacingException("The policy is not valid: " + e.getMessage()));
      }

      runtime.invalidateCache();
      JSONObject fresh = util.getApiJsonOrNull("/core/groups/" + safeKey(request.targetKey()) + "/?include_users=false&include_parents=false&include_children=false");
      if(fresh == null)
      {
         throw (new QUserFacingException("That group no longer exists."));
      }
      JSONObject attributes = fresh.optJSONObject("attributes") == null ? new JSONObject() : new JSONObject(fresh.getJSONObject("attributes").toString());
      String     compact    = PolicyGenerator.toCompact(canonical);
      List<String> extras   = AuthentikSafety.parseList(request.str(EXTRA_PERMISSIONS));
      if(!extras.isEmpty())
      {
         Set<String> named = new java.util.LinkedHashSet<>(nonNull(AuthentikJson.stringList(attributes, AuthentikJson.ATTR_PERMISSIONS)));
         named.addAll(extras);
         putList(attributes, AuthentikJson.ATTR_PERMISSIONS, new ArrayList<>(named));
      }
      if(rules.isEmpty())
      {
         attributes.remove(format.attribute());
      }
      else
      {
         attributes.put(format.attribute(), compact);
      }
      util.write(auth, "PATCH", "/core/groups/" + safeKey(request.targetKey()) + "/", new JSONObject().put("attributes", attributes));

      try
      {
         int permissionCount = rules.resolve(resolver().universe()).size();
         PolicyStore.save(config, request.targetKey(), fresh.optString("name"), canonical, permissionCount, guard.operatorEmail(),
            rules.isEmpty() ? null : PolicyStore.fingerprint(compact, format, runtime.getPolicyCatalog()));
      }
      catch(Exception e)
      {
         LOG.warn("The policy was saved to Authentik but its QQQ record could not be written", logPair("group", request.targetKey()), logPair("error", e.getMessage()));
         return ("Policy saved to Authentik, but its QQQ record could not be written: " + e.getMessage());
      }
      return (rules.isEmpty() ? "Policy removed from the group in Authentik." : "Policy saved to Authentik.");
   }



   /*******************************************************************************
    ** Create the user (no password), add them to their groups, send the
    ** password email. A failure after the user exists says so.
    *******************************************************************************/
   private String performCreateUser(AdminPlan plan, WriteAuthorization auth) throws QException
   {
      AdminRequest request = plan.getRequest();
      JSONObject   body    = new JSONObject()
         .put("username", request.str("username"))
         .put("name", request.str("name"))
         .put("email", request.str("email"))
         .put("is_active", true)
         .put("type", "internal")
         .put("path", config.getNewUserPath())
         .put("attributes", new JSONObject().put("qqq.io/created-by", guard.operatorEmail() == null ? "" : guard.operatorEmail()));
      JSONObject created = util.write(auth, "POST", "/core/users/", body);
      int        pk      = created.optInt("pk", -1);
      if(pk < 0)
      {
         throw (new QException("Authentik did not return the new user's id."));
      }

      try
      {
         for(String groupName : requestedGroupNames(request, "groups"))
         {
            util.write(auth, "POST", "/core/groups/" + safeKey(graph().byName(groupName).pk()) + "/add_user/", new JSONObject().put("pk", pk));
         }
         if(!request.params().containsKey("sendRecovery") || request.bool("sendRecovery"))
         {
            sendRecovery(auth, String.valueOf(pk));
         }
      }
      catch(Exception e)
      {
         throw (new QException("The user " + request.str("username") + " was created, but a later step failed: " + e.getMessage()
            + " Finish with Add to group and Send password reset email.", e));
      }
      return ("User created. They set their own password from the email Authentik sent.");
   }



   /*******************************************************************************
    ** Authentik's recovery email (the user gets the link; QQQ never does).
    *******************************************************************************/
   private void sendRecovery(WriteAuthorization auth, String userPk) throws QException
   {
      String stage = flowOrStageUuid("/stages/email/", config.getRecoveryEmailStage());
      if(stage == null)
      {
         throw (new QUserFacingException("The recovery email stage was not found in Authentik: " + config.getRecoveryEmailStage()));
      }
      util.write(auth, "POST", "/core/users/" + safeKey(userPk) + "/recovery_email/", new JSONObject().put("email_stage", stage).put("token_duration", "minutes=30"));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private int revokeAppPasswords(WriteAuthorization auth, String username) throws QException
   {
      int revoked = 0;
      for(JSONObject token : appPasswords(username))
      {
         util.write(auth, "DELETE", "/core/tokens/" + safeKey(token.optString("identifier")) + "/", null);
         revoked++;
      }
      return (revoked);
   }



   /*******************************************************************************
    ** The user's app passwords only (intent app_password): never API tokens,
    ** recovery or verification tokens.
    *******************************************************************************/
   private List<JSONObject> appPasswords(String username) throws QException
   {
      return (util.getAllPages("/core/tokens/?user__username=" + enc(username) + "&intent=app_password", 1000));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private List<JSONObject> sessions(String username) throws QException
   {
      return (util.getAllPages("/core/authenticated_sessions/?user__username=" + enc(username), 1000));
   }



   /*******************************************************************************
    ** A user's MFA devices (metadata only).
    *******************************************************************************/
   private List<JSONObject> mfaDevices(int userPk) throws QException
   {
      JSONArray devices = util.getApiArray("/authenticators/admin/all/?user=" + userPk);
      List<JSONObject> rs = new ArrayList<>();
      if(devices != null)
      {
         for(int i = 0; i < devices.length(); i++)
         {
            rs.add(devices.getJSONObject(i));
         }
      }
      return (rs);
   }



   /*******************************************************************************
    ** The delete path of an MFA device from its type and pk.
    *******************************************************************************/
   public static String devicePath(JSONObject device)
   {
      String type = (device.optString("type", "") + " " + device.optString("meta_model_name", "")).toLowerCase(Locale.ROOT);
      String pk   = device.has("pk") ? String.valueOf(device.get("pk")) : null;
      if(pk == null)
      {
         return (null);
      }
      for(String kind : List.of("totp", "webauthn", "static", "email", "sms", "duo"))
      {
         if(type.contains(kind))
         {
            return ("/authenticators/admin/" + kind + "/" + pk + "/");
         }
      }
      return (null);
   }



   //////////////////////////////////////////////////////////////////////////////////////////
   // reads
   //////////////////////////////////////////////////////////////////////////////////////////



   /*******************************************************************************
    ** The pk of the user with a username (within the qbit's user scope), or
    ** null.
    *******************************************************************************/
   public Integer userPkByUsername(String username) throws QException
   {
      JSONObject user = findUserByUsername(username);
      return (user == null || !guard.isUserInScope(user) ? null : user.optInt("pk"));
   }



   /*******************************************************************************
    ** The group graph without members (cached by the util).
    *******************************************************************************/
   private GroupGraph graph() throws QException
   {
      if(graph == null)
      {
         graph = util.groupGraph();
      }
      return (graph);
   }



   /*******************************************************************************
    ** The group graph with members.
    *******************************************************************************/
   private GroupGraph membersGraph() throws QException
   {
      if(membersGraph == null)
      {
         membersGraph = util.groupGraphWithMembers();
      }
      return (membersGraph);
   }



   /*******************************************************************************
    ** A resolver over the plain graph.
    *******************************************************************************/
   private EffectivePermissionResolver resolver() throws QException
   {
      return (new EffectivePermissionResolver(graph(), runtime.getPermissionCatalog()));
   }



   /*******************************************************************************
    ** Facts about every user, for last-admin protection.
    *******************************************************************************/
   private List<AuthentikSafety.UserFacts> userFacts() throws QException
   {
      if(userFacts == null)
      {
         userFacts = new ArrayList<>();
         for(JSONObject user : util.allUsers())
         {
            String type = user.optString("type");
            userFacts.add(new AuthentikSafety.UserFacts(user.optInt("pk"), user.optBoolean("is_active", true),
               "internal".equals(type) || "external".equals(type), guard.protection(user).isProtected()));
         }
      }
      return (userFacts);
   }



   /*******************************************************************************
    ** pks of the people who can administer memberships and permissions now.
    *******************************************************************************/
   private Set<Integer> adminsNow() throws QException
   {
      return (AuthentikSafety.qualifyingAdmins(membersGraph(), new EffectivePermissionResolver(membersGraph(), runtime.getPermissionCatalog()), userFacts()));
   }



   /*******************************************************************************
    ** A user by exact email (case-insensitive match on the result), or null.
    *******************************************************************************/
   private JSONObject findUserByEmail(String email) throws QException
   {
      for(JSONObject user : util.getAllPages("/core/users/?email=" + enc(email) + "&include_groups=true&include_roles=false", 10))
      {
         if(email.equalsIgnoreCase(user.optString("email")))
         {
            return (user);
         }
      }
      return (null);
   }



   /*******************************************************************************
    ** A user by exact username, or null.
    *******************************************************************************/
   private JSONObject findUserByUsername(String username) throws QException
   {
      for(JSONObject user : util.getAllPages("/core/users/?username=" + enc(username) + "&include_groups=false&include_roles=false", 10))
      {
         if(username.equalsIgnoreCase(user.optString("username")))
         {
            return (user);
         }
      }
      return (null);
   }



   /*******************************************************************************
    ** The uuid of a stage or flow given by uuid or by name/slug.
    *******************************************************************************/
   private String flowOrStageUuid(String listPath, String nameOrUuid) throws QException
   {
      if(!StringUtils.hasContent(nameOrUuid))
      {
         return (null);
      }
      if(UUID_PATTERN.matcher(nameOrUuid).matches())
      {
         return (nameOrUuid);
      }
      for(JSONObject stage : util.getAllPages(listPath + "?name=" + enc(nameOrUuid), 10))
      {
         if(nameOrUuid.equals(stage.optString("name")))
         {
            return (stage.optString("pk"));
         }
      }
      return (null);
   }



   /*******************************************************************************
    ** The uuid of the invitation flow (by uuid or slug).
    *******************************************************************************/
   private String flowUuid(String slugOrUuid) throws QException
   {
      if(UUID_PATTERN.matcher(slugOrUuid).matches())
      {
         return (slugOrUuid);
      }
      for(JSONObject flow : util.getAllPages("/flows/instances/?slug=" + enc(slugOrUuid), 10))
      {
         if(slugOrUuid.equals(flow.optString("slug")))
         {
            return (flow.optString("pk"));
         }
      }
      return (null);
   }



   //////////////////////////////////////////////////////////////////////////////////////////
   // small helpers
   //////////////////////////////////////////////////////////////////////////////////////////



   /*******************************************************************************
    ** Put a list attribute, or remove the key when empty.
    *******************************************************************************/
   private static void putList(JSONObject attributes, String key, List<String> values)
   {
      if(values.isEmpty())
      {
         attributes.remove(key);
      }
      else
      {
         attributes.put(key, new JSONArray(values));
      }
   }



   /*******************************************************************************
    ** Group names for pks, for before/after text.
    *******************************************************************************/
   private String names(List<String> pks) throws QException
   {
      List<String> names = new ArrayList<>();
      for(String pk : pks)
      {
         GroupGraph.Node node = graph().byPk(pk);
         names.add(node == null ? pk : node.name());
      }
      return (names.isEmpty() ? "none" : String.join(", ", names));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private static String joinOrNone(List<String> values)
   {
      return (values.isEmpty() ? "none" : String.join(", ", values));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private static List<String> nonNull(List<String> list)
   {
      return (list == null ? List.of() : list);
   }



   /*******************************************************************************
    ** A path segment that is a plain key (digits, letters, dashes, dots, colons).
    *******************************************************************************/
   public static String safeKey(String key) throws QUserFacingException
   {
      if(key == null || !key.matches("[A-Za-z0-9._-]{1,150}"))
      {
         throw (new QUserFacingException("Bad key: " + key));
      }
      return (key);
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   private static String enc(String value)
   {
      return (URLEncoder.encode(value, StandardCharsets.UTF_8));
   }

}
