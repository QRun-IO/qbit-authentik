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

package com.kingsrook.qbits.authentik.sync;

import javax.sql.DataSource;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import com.kingsrook.qbits.authentik.AuthentikQBitConfig;
import com.kingsrook.qbits.authentik.AuthentikTestSupport;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.model.session.QSystemUserSession;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;


/*******************************************************************************
 ** The tables the qbit writes with its own SQL (webhook inbox, sync state,
 ** session binding, invitation assignment) are not maintained by QQQ's insert
 ** and update actions, so each writer sets create_date on insert and
 ** modify_date on every insert and update. To prove a later write moves
 ** modify_date without waiting, each test first pins both columns to a fixed
 ** time in the past.
 *******************************************************************************/
class AuthentikSyncDatesTest
{
   private static final Timestamp PINNED = Timestamp.from(Instant.parse("2020-01-01T00:00:00Z"));

   private DataSource          source;
   private AuthentikQBitConfig config;



   /*******************************************************************************
    ** Install exactly the shipped schema into a private in-memory database.
    *******************************************************************************/
   @BeforeEach
   void setUp() throws Exception
   {
      JdbcDataSource dataSource = new JdbcDataSource();
      dataSource.setURL("jdbc:h2:mem:qbit_authentik_dates_" + UUID.randomUUID() + ";MODE=PostgreSQL;DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000");
      source = dataSource;
      config = AuthentikTestSupport.unitConfig().withLocalBackendName("hostLocal");
      sql(Files.readString(Path.of("docs/schema-sync.sql")));
      QContext.setQSession(new QSystemUserSession());
   }



   /*******************************************************************************
    ** Forget the internal session.
    *******************************************************************************/
   @AfterEach
   void tearDown() throws SQLException
   {
      QContext.clear();
      sql("DROP ALL OBJECTS");
   }



   /*******************************************************************************
    ** Inbox: accept inserts both dates; claim and complete each move modify_date.
    *******************************************************************************/
   @Test
   void webhookInboxSetsBothDatesOnInsertAndMovesModifyDateOnEveryUpdate() throws Exception
   {
      var inbox = new AuthentikWebhookInbox(source, config, Duration.ofMinutes(5));
      var event = new AuthentikWebhookEnvelope(UUID.randomUUID().toString(), "model_updated", Instant.parse("2026-11-04T12:00:00Z"),
         "synthetic", "authentik_core", "user", "123", "authentik_core");

      assertThat(inbox.accept(event)).isTrue();
      Timestamp[] inserted = dates("authentik_webhook_inbox");
      assertThat(inserted[0]).isNotNull();
      assertThat(inserted[1]).isNotNull();
      assertThat(inserted[0]).isAfter(PINNED);

      pin("authentik_webhook_inbox");
      var claim = inbox.claim(1).get(0);
      assertThat(dates("authentik_webhook_inbox")[0]).isEqualTo(PINNED);
      assertThat(dates("authentik_webhook_inbox")[1]).isAfter(PINNED);

      pin("authentik_webhook_inbox");
      assertThat(inbox.complete(claim)).isTrue();
      assertThat(dates("authentik_webhook_inbox")[0]).isEqualTo(PINNED);
      assertThat(dates("authentik_webhook_inbox")[1]).isAfter(PINNED);

      pin("authentik_webhook_inbox");
      var second = new AuthentikWebhookEnvelope(UUID.randomUUID().toString(), "model_updated", Instant.parse("2026-11-04T12:00:00Z"),
         "synthetic", "authentik_core", "user", "124", "authentik_core");
      assertThat(inbox.accept(second)).isTrue();
      var renewable = inbox.claim(1).get(0);
      pin("authentik_webhook_inbox");
      assertThat(inbox.renew(renewable)).isTrue();
      assertThat(dates("authentik_webhook_inbox", "event_pk='" + second.eventPk() + "'")[0]).isEqualTo(PINNED);
      assertThat(dates("authentik_webhook_inbox", "event_pk='" + second.eventPk() + "'")[1]).isAfter(PINNED);
   }



   /*******************************************************************************
    ** Sync state: acquire inserts the row; renew and release move modify_date.
    *******************************************************************************/
   @Test
   void syncStateSetsBothDatesOnInsertAndMovesModifyDateOnEveryUpdate() throws Exception
   {
      var lease = new AuthentikSyncLease(source::getConnection, config, Duration.ofMinutes(5));
      var claim = lease.acquire();
      assertThat(claim).isNotNull();
      Timestamp[] inserted = dates("authentik_sync_state");
      assertThat(inserted[0]).isAfter(PINNED);
      assertThat(inserted[1]).isAfter(PINNED);

      pin("authentik_sync_state");
      assertThat(lease.renew(claim)).isTrue();
      assertThat(dates("authentik_sync_state")[0]).isEqualTo(PINNED);
      assertThat(dates("authentik_sync_state")[1]).isAfter(PINNED);

      pin("authentik_sync_state");
      lease.release(claim);
      assertThat(dates("authentik_sync_state")[0]).isEqualTo(PINNED);
      assertThat(dates("authentik_sync_state")[1]).isAfter(PINNED);

      pin("authentik_sync_state");
      var next = lease.acquire();
      assertThat(next).isNotNull();
      assertThat(dates("authentik_sync_state")[0]).isEqualTo(PINNED);
      assertThat(dates("authentik_sync_state")[1]).isAfter(PINNED);

      pin("authentik_sync_state");
      try(var connection = source.getConnection())
      {
         connection.setAutoCommit(false);
         assertThat(lease.complete(connection, next, true)).isTrue();
         connection.commit();
      }
      assertThat(dates("authentik_sync_state")[0]).isEqualTo(PINNED);
      assertThat(dates("authentik_sync_state")[1]).isAfter(PINNED);
   }



   /*******************************************************************************
    ** Session binding: bind and the tombstone insert set both; revoke moves modify_date.
    *******************************************************************************/
   @Test
   void sessionBindingSetsBothDatesOnInsertAndMovesModifyDateOnUpdate() throws Exception
   {
      var bindings = new AuthentikSessionBindings(config, source::getConnection);
      String session = UUID.randomUUID().toString();
      bindings.bind(session, new AuthentikSessionBindings.Binding(7, UUID.randomUUID().toString(), "subject-7", Instant.now().plus(Duration.ofHours(1))));
      Timestamp[] inserted = dates("authentik_session_binding");
      assertThat(inserted[0]).isAfter(PINNED);
      assertThat(inserted[1]).isAfter(PINNED);

      pin("authentik_session_binding");
      bindings.revoke(session);
      assertThat(dates("authentik_session_binding")[0]).isEqualTo(PINNED);
      assertThat(dates("authentik_session_binding")[1]).isAfter(PINNED);

      String early = UUID.randomUUID().toString();
      bindings.revoke(early);
      assertThat(dates("authentik_session_binding", "revoked = TRUE AND user_pk IS NULL")[0]).isAfter(PINNED);
      assertThat(dates("authentik_session_binding", "revoked = TRUE AND user_pk IS NULL")[1]).isAfter(PINNED);
   }



   /*******************************************************************************
    ** Invitation assignment: create sets both; a transition moves modify_date.
    *******************************************************************************/
   @Test
   void invitationAssignmentSetsBothDatesOnInsertAndMovesModifyDateOnUpdate() throws Exception
   {
      var store = new AuthentikInvitationAssignments(config, source::getConnection);
      String reference = store.create(7, UUID.randomUUID().toString(), "flow-one", "a reason", List.of(UUID.randomUUID().toString()));
      Timestamp[] inserted = dates("authentik_invitation_assignment");
      assertThat(inserted[0]).isAfter(PINNED);
      assertThat(inserted[1]).isAfter(PINNED);

      pin("authentik_invitation_assignment");
      assertThat(store.attach(reference, UUID.randomUUID().toString())).isTrue();
      assertThat(dates("authentik_invitation_assignment")[0]).isEqualTo(PINNED);
      assertThat(dates("authentik_invitation_assignment")[1]).isAfter(PINNED);
   }



   /*******************************************************************************
    ** Both date columns of the table's only row.
    *******************************************************************************/
   private Timestamp[] dates(String table) throws SQLException
   {
      return (dates(table, "1 = 1"));
   }



   /*******************************************************************************
    ** Both date columns of the one row matching a condition.
    *******************************************************************************/
   private Timestamp[] dates(String table, String where) throws SQLException
   {
      try(var connection = source.getConnection(); var statement = connection.createStatement();
         var result = statement.executeQuery("SELECT create_date, modify_date FROM " + table + " WHERE " + where))
      {
         assertThat(result.next()).as(table + " has a row").isTrue();
         Timestamp[] values = { result.getTimestamp(1), result.getTimestamp(2) };
         assertThat(result.next()).as(table + " has one matching row").isFalse();
         return (values);
      }
   }



   /*******************************************************************************
    ** Move every row's dates to a fixed past time.
    *******************************************************************************/
   private void pin(String table) throws SQLException
   {
      try(var connection = source.getConnection(); var statement = connection.prepareStatement("UPDATE " + table + " SET create_date = ?, modify_date = ?"))
      {
         statement.setTimestamp(1, PINNED);
         statement.setTimestamp(2, PINNED);
         statement.executeUpdate();
      }
   }



   /*******************************************************************************
    ** Run a script.
    *******************************************************************************/
   private void sql(String sql) throws SQLException
   {
      try(var connection = source.getConnection(); var statement = connection.createStatement())
      {
         statement.execute(sql);
      }
   }

}
