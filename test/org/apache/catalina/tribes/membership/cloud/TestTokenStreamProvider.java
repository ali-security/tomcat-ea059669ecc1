/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.tribes.membership.cloud;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

/*
 * The service account token used to authenticate to the cloud membership API must not be exposed in exception
 * messages (which are typically logged) when the connection fails.
 */
public class TestTokenStreamProvider {

    private static final String TOKEN = "SecretServiceAccountToken-0123456789";

    @Test
    public void testTokenNotExposedOnConnectionFailure() throws Exception {
        // Find a local port with nothing listening on it
        int port;
        try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            port = serverSocket.getLocalPort();
        }
        String url = "http://127.0.0.1:" + port + "/api/v1/namespaces/default/pods";

        TokenStreamProvider provider = new TokenStreamProvider(TOKEN, null);
        Map<String,String> headers = new HashMap<>();

        IOException ioe = null;
        try (InputStream is = provider.openStream(url, headers, 2000, 2000)) {
            Assert.fail("Connection to [" + url + "] should have failed");
        } catch (IOException e) {
            ioe = e;
        }

        Assert.assertNotNull(ioe);
        Throwable t = ioe;
        while (t != null) {
            String message = t.getMessage();
            if (message != null) {
                Assert.assertFalse("Token exposed in exception message [" + message + "]", message.contains(TOKEN));
            }
            t = t.getCause();
        }
        // The URL is still reported to aid debugging
        Assert.assertTrue(ioe.getMessage().contains(url));
    }
}
