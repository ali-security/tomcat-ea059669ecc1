/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.websocket;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.HexUtils;

/**
 * Tests for the websocket client {@link Authenticator}. Covers the security fix
 * for CVE-2026-42498 (the request method is now incorporated into the digest)
 * as well as the requirement that the fix is backwards compatible with existing
 * {@link Authenticator} implementations.
 */
public class TestAuthenticator {

    private static final String USER = "user";
    private static final String PASSWORD = "password";

    /**
     * A third-party {@link Authenticator} that only implements the original
     * five argument {@code getAuthorization} method. It must continue to work
     * unchanged - in particular it must not be forced to implement the newer
     * method that takes the request method, and the container must be able to
     * invoke it through that newer method.
     */
    private static class LegacyAuthenticator extends Authenticator {

        @Override
        public String getAuthorization(String requestUri, String authenticateHeader, String userName,
                String userPassword, String userRealm) throws AuthenticationException {
            return "legacy " + requestUri;
        }

        @Override
        public String getSchemeName() {
            return "legacy";
        }
    }

    @Test
    public void testLegacyAuthenticatorViaNewMethod() throws Exception {
        Authenticator auth = new LegacyAuthenticator();
        // The overload that takes the request method must delegate to the
        // legacy implementation rather than requiring it to be overridden. If
        // the new method had been made abstract this class would not compile.
        Assert.assertEquals("legacy /path",
                auth.getAuthorization("GET", "/path", "Legacy realm=\"test\"", USER, PASSWORD, null));
    }

    @Test
    public void testBasicAuthenticatorIgnoresMethod() throws Exception {
        Authenticator auth = new BasicAuthenticator();
        String challenge = "Basic realm=\"test\"";
        String viaNew = auth.getAuthorization("GET", "/path", challenge, USER, PASSWORD, null);
        String viaOld = auth.getAuthorization("/path", challenge, USER, PASSWORD, null);
        // Basic authentication does not depend on the request method so both
        // entry points must produce the same header.
        Assert.assertEquals(viaOld, viaNew);
        Assert.assertTrue(viaNew.contains("Basic "));
    }

    @Test
    public void testDigestAuthenticatorThreadsMethod() throws Exception {
        String challenge = "Digest realm=\"test\",nonce=\"abc123\",qop=\"auth\"";
        // The newer method (which threads the request method into the digest -
        // the fix) must produce a valid Digest header for the requested URI.
        String viaNew = new DigestAuthenticator()
                .getAuthorization("POST", "/path", challenge, USER, PASSWORD, null);
        Assert.assertTrue(viaNew.startsWith("Digest "));
        Assert.assertTrue(viaNew.contains("uri=\"/path\""));
        // The legacy method must still work (it delegates to the new method
        // with the GET request method).
        String viaOld = new DigestAuthenticator()
                .getAuthorization("/path", challenge, USER, PASSWORD, null);
        Assert.assertTrue(viaOld.startsWith("Digest "));
        Assert.assertTrue(viaOld.contains("uri=\"/path\""));
    }

    @Test
    public void testDigestAuthenticatorResponseUsesMethod() throws Exception {
        String challenge = "Digest realm=\"test\",nonce=\"abc123\",qop=\"auth\"";
        Authenticator auth = new DigestAuthenticator();

        // Proxy authentication uses CONNECT with the authority as the URI
        String connect = auth.getAuthorization("CONNECT", "example.org:443", challenge, USER, PASSWORD, null);
        Assert.assertEquals(expectedResponse("CONNECT", "example.org:443", connect), param(connect, "response"));
        Assert.assertNotEquals(expectedResponse("GET", "example.org:443", connect), param(connect, "response"));

        // The legacy method uses GET
        String get = auth.getAuthorization("/path", challenge, USER, PASSWORD, null);
        Assert.assertEquals(expectedResponse("GET", "/path", get), param(get, "response"));
    }

    @Test
    public void testDigestAuthenticatorOmitsNullOpaque() throws Exception {
        Authenticator auth = new DigestAuthenticator();
        // No opaque in the challenge: the generated header must omit the opaque
        // field rather than emitting the literal string "null".
        String challenge = "Digest realm=\"test\",nonce=\"abc123\",qop=\"auth\"";
        String header = auth.getAuthorization("GET", "/path", challenge, USER, PASSWORD, null);
        Assert.assertFalse(header.contains("opaque"));
    }

    private static String param(String header, String name) {
        Map<String,String> params = new BasicAuthenticator().parseAuthenticateHeader(header);
        String value = params.get(name);
        Assert.assertNotNull(name, value);
        return value;
    }

    /*
     * RFC 2617 digest with qop=auth: MD5(HA1:nonce:nc:cnonce:qop:HA2) where HA2 = MD5(method:uri)
     */
    private static String expectedResponse(String method, String uri, String header) throws Exception {
        String ha1 = md5(USER + ":" + param(header, "realm") + ":" + PASSWORD);
        String ha2 = md5(method + ":" + uri);
        return md5(ha1 + ":" + param(header, "nonce") + ":" + param(header, "nc") + ":" + param(header, "cnonce") +
                ":" + param(header, "qop") + ":" + ha2);
    }

    private static String md5(String value) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return HexUtils.toHexString(md.digest(value.getBytes(StandardCharsets.ISO_8859_1)));
    }
}
