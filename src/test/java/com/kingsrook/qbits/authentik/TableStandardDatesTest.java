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

package com.kingsrook.qbits.authentik;


import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import com.kingsrook.qbits.authentik.admin.AdminTestSupport;
import com.kingsrook.qbits.authentik.sync.AuthentikSyncTables;
import com.kingsrook.qqq.backend.core.model.metadata.fields.DynamicDefaultValueBehavior;
import com.kingsrook.qqq.backend.core.model.metadata.fields.QFieldMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.fields.QFieldType;
import com.kingsrook.qqq.backend.core.model.metadata.tables.QTableMetaData;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;


/*******************************************************************************
 ** QQQ table standard: every table the qbit stores in the host's database has a
 ** createDate and a modifyDate, DATE_TIME, not editable, maintained by QQQ
 ** (CREATE_DATE and MODIFY_DATE behaviours). The tables are iterated from what
 ** the producers declare, so a table added later without them fails here. The
 ** tables served live by the identity provider's API hold no rows of their own
 ** and are out of scope.
 *******************************************************************************/
class TableStandardDatesTest
{

   /*******************************************************************************
    ** Every table the producer registers on the local backend, and every sync
    ** table, has both dates declared as the standard says.
    *******************************************************************************/
   @Test
   void everyStoredTableHasTheTwoStandardDates() throws Exception
   {
      AdminTestSupport support = AdminTestSupport.create(EnumSet.of(AuthentikFeature.READ, AuthentikFeature.TOKENS, AuthentikFeature.POLICIES,
         AuthentikFeature.USERS, AuthentikFeature.GROUPS, AuthentikFeature.MEMBERSHIP, AuthentikFeature.CREDENTIALS, AuthentikFeature.SESSIONS));

      List<QTableMetaData> local = support.qInstance.getTables().values().stream()
         .filter(table -> table.getName().startsWith("authentik_"))
         .filter(table -> AdminTestSupport.LOCAL.equals(table.getBackendName()))
         .toList();
      assertThat(local.stream().map(QTableMetaData::getName).toList())
         .containsExactlyInAnyOrder("authentik_admin_action", "authentik_approval_request", "authentik_policy", "authentik_token_scope");

      List<QTableMetaData> sync = AuthentikSyncTables.all(support.config);
      assertThat(sync).hasSize(7);

      for(QTableMetaData table : java.util.stream.Stream.concat(local.stream(), sync.stream()).toList())
      {
         assertDate(table, "createDate", DynamicDefaultValueBehavior.CREATE_DATE);
         assertDate(table, "modifyDate", DynamicDefaultValueBehavior.MODIFY_DATE);
      }
   }



   /*******************************************************************************
    ** One standard date field.
    *******************************************************************************/
   private static void assertDate(QTableMetaData table, String name, DynamicDefaultValueBehavior behavior)
   {
      QFieldMetaData field = table.getFields().get(name);
      assertThat(field).as(table.getName() + "." + name).isNotNull();
      assertThat(field.getType()).as(table.getName() + "." + name + " type").isEqualTo(QFieldType.DATE_TIME);
      assertThat(field.getIsEditable()).as(table.getName() + "." + name + " editable").isFalse();
      assertThat(field.getBehaviors()).as(table.getName() + "." + name + " behaviours").contains(behavior);
   }



   /*******************************************************************************
    ** The shipped create scripts give every stored table both date columns.
    *******************************************************************************/
   @Test
   void shippedSchemaCreatesTheDateColumns() throws Exception
   {
      try(Connection connection = h2())
      {
         run(connection, Files.readString(Path.of("docs/schema.sql")));
         run(connection, Files.readString(Path.of("docs/schema-sync.sql")));
         for(String table : allStoredTables())
         {
            assertThat(columns(connection, table)).as(table).contains("create_date", "modify_date");
         }
      }
   }



   /*******************************************************************************
    ** The upgrade script adds the columns to a database made from the earlier
    ** scripts (the date columns removed from the tables that lacked them), keeps
    ** rows that exist, takes the table's own creation time where it has one, and
    ** can be run again.
    *******************************************************************************/
   @Test
   void upgradeScriptAddsTheDateColumnsToAnEarlierSchema() throws Exception
   {
      String schema = Files.readString(Path.of("docs/schema.sql"));
      int    scope  = schema.indexOf("CREATE TABLE authentik_token_scope");
      assertThat(scope).isGreaterThan(0);
      String earlierSchema = schema.substring(0, scope) + withoutDates(schema.substring(scope));
      String earlierSync   = withoutDates(Files.readString(Path.of("docs/schema-sync.sql")));
      String upgrade       = Files.readString(Path.of("docs/schema-upgrade-table-standard-dates.sql"));

      try(Connection connection = h2())
      {
         run(connection, earlierSchema);
         run(connection, earlierSync);
         for(String table : List.of("authentik_token_scope", "authentik_user_mirror", "authentik_webhook_inbox"))
         {
            assertThat(columns(connection, table)).as(table + " before").doesNotContain("create_date", "modify_date");
         }
         run(connection, "INSERT INTO authentik_token_scope(token_identifier, created_at, rotated_at) VALUES ('t1', TIMESTAMP WITH TIME ZONE '2025-01-02 03:04:05+00', TIMESTAMP WITH TIME ZONE '2025-03-04 05:06:07+00')");
         run(connection, "INSERT INTO authentik_invitation_assignment(reference, scope_fingerprint, status, payload_json, created_at, expires_at)"
            + " VALUES ('r1', 'f', 'WAITING', '{}', TIMESTAMP WITH TIME ZONE '2025-01-02 03:04:05+00', TIMESTAMP WITH TIME ZONE '2025-01-09 03:04:05+00')");
         run(connection, "INSERT INTO authentik_user_mirror(pk, username, refreshed_at) VALUES (1, 'one', CURRENT_TIMESTAMP)");
         run(connection, "INSERT INTO authentik_webhook_inbox(event_pk, payload_json, status, received_at)"
            + " VALUES ('e1', '{}', 'RECEIVED', TIMESTAMP WITH TIME ZONE '2025-01-02 03:04:05+00')");

         run(connection, upgrade);
         assertThat(scalar(connection, "SELECT CAST(modify_date AS VARCHAR) FROM authentik_token_scope")).startsWith("2025-03-04 05:06:07");
         List<String> backfilled = List.of("authentik_token_scope", "authentik_webhook_inbox", "authentik_invitation_assignment");
         for(String table : backfilled)
         {
            run(connection, "UPDATE " + table + " SET modify_date = TIMESTAMP WITH TIME ZONE '2026-01-01 00:00:00+00'");
         }
         run(connection, upgrade);
         for(String table : backfilled)
         {
            assertThat(scalar(connection, "SELECT CAST(modify_date AS VARCHAR) FROM " + table)).as(table).startsWith("2026-01-01 00:00:00");
         }

         for(String table : allStoredTables())
         {
            assertThat(columns(connection, table)).as(table + " after").contains("create_date", "modify_date");
         }
         assertThat(scalar(connection, "SELECT CAST(create_date AS VARCHAR) FROM authentik_token_scope")).startsWith("2025-01-02 03:04:05");
         assertThat(scalar(connection, "SELECT CAST(create_date AS VARCHAR) FROM authentik_invitation_assignment")).startsWith("2025-01-02 03:04:05");
         assertThat(scalar(connection, "SELECT CAST(create_date IS NOT NULL AND modify_date IS NOT NULL AS VARCHAR) FROM authentik_user_mirror")).isEqualTo("TRUE");
         run(connection, "INSERT INTO authentik_user_mirror(pk, username, refreshed_at) VALUES (2, 'two', CURRENT_TIMESTAMP)");
         assertThat(scalar(connection, "SELECT CAST(create_date IS NOT NULL AS VARCHAR) FROM authentik_user_mirror WHERE pk = 2")).isEqualTo("TRUE");
      }
   }



   /*******************************************************************************
    ** Every table the qbit stores in the host's database.
    *******************************************************************************/
   private static List<String> allStoredTables()
   {
      return (List.of("authentik_admin_action", "authentik_approval_request", "authentik_policy", "authentik_token_scope",
         "authentik_user_mirror", "authentik_group_mirror", "authentik_membership_mirror", "authentik_webhook_inbox", "authentik_sync_state",
         "authentik_session_binding", "authentik_invitation_assignment"));
   }



   /*******************************************************************************
    ** A script with the two date column definitions left out.
    *******************************************************************************/
   private static String withoutDates(String script)
   {
      return (script.lines().filter(line -> !line.trim().matches("(create|modify)_date\\s.*")).collect(java.util.stream.Collectors.joining("\n")));
   }



   /*******************************************************************************
    ** A private in-memory database.
    *******************************************************************************/
   private static Connection h2() throws SQLException
   {
      return (DriverManager.getConnection("jdbc:h2:mem:authentik_dates_" + UUID.randomUUID() + ";MODE=PostgreSQL"));
   }



   /*******************************************************************************
    ** Run a script.
    *******************************************************************************/
   private static void run(Connection connection, String sql) throws SQLException
   {
      try(var statement = connection.createStatement())
      {
         statement.execute(sql);
      }
   }



   /*******************************************************************************
    ** One value.
    *******************************************************************************/
   private static String scalar(Connection connection, String sql) throws SQLException
   {
      try(var statement = connection.createStatement(); var result = statement.executeQuery(sql))
      {
         assertThat(result.next()).isTrue();
         return (result.getString(1));
      }
   }



   /*******************************************************************************
    ** Lower-case column names of a table.
    *******************************************************************************/
   private static Set<String> columns(Connection connection, String table) throws SQLException
   {
      Set<String> columns = new HashSet<>();
      try(var result = connection.getMetaData().getColumns(null, null, table.toUpperCase(Locale.ROOT), null))
      {
         while(result.next())
         {
            columns.add(result.getString("COLUMN_NAME").toLowerCase(Locale.ROOT));
         }
      }
      return (columns);
   }

}
