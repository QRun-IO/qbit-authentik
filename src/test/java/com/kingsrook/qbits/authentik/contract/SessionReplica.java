/*
 * Copyright (c) 2026 Kingsrook, LLC
 * SPDX-License-Identifier: Apache-2.0
 */

package com.kingsrook.qbits.authentik.contract;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.util.Map;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import com.kingsrook.qbits.authentik.permissions.AuthentikRefreshingOAuth2Module;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.exceptions.QAuthenticationException;
import com.kingsrook.qqq.backend.core.model.session.QSession;
import com.kingsrook.qqq.backend.core.model.session.QSystemUserSession;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.containers.PostgreSQLContainer;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/*******************************************************************************
 ** A separate JVM with its own OAuth verifier, runtime, session and SQL pool.
 ** Credentials travel only over the child's stdin. Only acknowledgements return.
 *******************************************************************************/
final class SessionReplica implements AutoCloseable
{
   static final String READ = "authentik.users.read.hasAccess";
   private final Process process;
   private final DataOutputStream commands;

   /***************************************************************************
    ** Keep one session alive on the remote side throughout the contract.
    ***************************************************************************/
   enum Check
   {
      GRANTED, REMOVED, UNAVAILABLE, REVOKED, LOGOUT_CONTROL
   }

   /***************************************************************************
    ** Start the same Java runtime using the test classpath, without credentials
    ** on the command line or on disk.
    ***************************************************************************/
   SessionReplica() throws Exception
   {
      String java = ProcessHandle.current().info().command().orElseThrow();
      String classpath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
      process = new ProcessBuilder(java, "-cp", classpath, SessionReplica.class.getName())
         .redirectError(ProcessBuilder.Redirect.DISCARD).start();
      commands = new DataOutputStream(process.getOutputStream());
   }

   /***************************************************************************
    ** Send endpoint and disposable test credentials after resource acquisition.
    ***************************************************************************/
   void connect(AuthentikTestStack stack, PostgreSQLContainer<?> database, String bearer, String control) throws Exception
   {
      commands.writeUTF(stack.baseUrl());
      commands.writeUTF(stack.serviceAccountToken());
      commands.writeUTF(database.getJdbcUrl());
      commands.writeUTF(database.getUsername());
      commands.writeUTF(database.getPassword());
      commands.writeUTF(bearer);
      commands.writeUTF(control);
      commands.flush();
   }

   /***************************************************************************
    ** Synchronize with the remote assertion before changing the provider or DB.
    ***************************************************************************/
   void verify(Check check) throws Exception
   {
      commands.writeUTF(check.name());
      commands.flush();
      FutureTask<Integer> reply = new FutureTask<>(() -> process.getInputStream().read());
      Thread.startVirtualThread(reply);
      assertThat(reply.get(45, TimeUnit.SECONDS)).as("Independent JVM check %s", check).isEqualTo(1);
   }

   /***************************************************************************
    ** Stop only this probe, including after an assertion failure or timeout.
    ***************************************************************************/
   @Override
   public void close() throws Exception
   {
      try
      {
         commands.close();
      }
      finally
      {
         if(!process.waitFor(5, TimeUnit.SECONDS))
         {
            process.destroyForcibly();
            assertThat(process.waitFor(10, TimeUnit.SECONDS)).isTrue();
         }
      }
   }

   /***************************************************************************
    ** Separate process entry point. Silence library output before reading any
    ** credential. A failed assertion closes the pipe without an acknowledgement.
    ***************************************************************************/
   public static void main(String[] args) throws Exception
   {
      var reply = System.out;
      System.setOut(new PrintStream(OutputStream.nullOutputStream()));
      try(var input = new DataInputStream(System.in))
      {
         String url = input.readUTF();
         String service = input.readUTF();
         PGSimpleDataSource database = new PGSimpleDataSource();
         database.setURL(input.readUTF());
         database.setUser(input.readUTF());
         database.setPassword(input.readUTF());
         String bearer = input.readUTF();
         var request = Map.of("accessToken", bearer);
         var control = Map.of("accessToken", input.readUTF());
         var config = TokenContractIT.tokenConfig(url, service, bearer, 0);
         var instance = TokenContractIT.tokenInstance(config);
         config.withMapperEnabled(true);
         QContext.init(instance, new QSystemUserSession(instance));
         try(var host = new SessionSqlHost(instance, config, database, false))
         {
            TokenContractIT.configureBearerAuthentication(instance, config, url);
            var module = new AuthentikRefreshingOAuth2Module();
            QSession original = null;
            while(true)
            {
               Check check;
               try
               {
                  check = Check.valueOf(input.readUTF());
               }
               catch(java.io.EOFException done)
               {
                  return;
               }
               switch(check)
               {
                  case GRANTED, REMOVED ->
                  {
                     if(original == null)
                     {
                        original = module.createSession(instance, request);
                     }
                     assertThat(module.isSessionValid(instance, original)).isTrue();
                     assertThat(original.getPermissions().contains(READ)).isEqualTo(check == Check.GRANTED);
                     assertThat(module.createSession(instance, request).getPermissions().contains(READ)).isEqualTo(check == Check.GRANTED);
                  }
                  case UNAVAILABLE, REVOKED ->
                  {
                     if(original != null)
                     {
                        assertThat(module.isSessionValid(instance, original)).isFalse();
                        assertThat(original.getPermissions()).isEmpty();
                     }
                     assertThatThrownBy(() -> module.createSession(instance, request)).isInstanceOf(QAuthenticationException.class);
                     if(check == Check.REVOKED)
                     {
                        assertThat(module.createSession(instance, control).getPermissions()).contains(READ);
                     }
                  }
                  case LOGOUT_CONTROL -> module.logout(instance, module.createSession(instance, control).getUuid());
                  default -> throw new IllegalStateException("Unexpected session check.");
               }
               reply.write(1);
               reply.flush();
            }
         }
      }
   }
}
