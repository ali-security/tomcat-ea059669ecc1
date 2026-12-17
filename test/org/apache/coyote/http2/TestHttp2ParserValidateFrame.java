/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.IOException;
import java.lang.reflect.Proxy;

import org.junit.Assert;
import org.junit.Test;

/**
 * Checks the order in which {@link Http2Parser#validateFrame(FrameType, FrameType, int, int, int)} applies its checks.
 * Errors that trigger a ConnectionException must not be masked by a less serious error that triggers a
 * StreamException.
 */
public class TestHttp2ParserValidateFrame {

    private static final int MAX_FRAME_SIZE = 16 * 1024;


    @Test
    public void testUnexpectedTypeWithPayloadTooBig() throws Exception {
        Http2Parser parser = createParser();
        try {
            // A frame that is not the expected SETTINGS frame and is larger than the maximum frame size
            parser.validateFrame(FrameType.SETTINGS, FrameType.PING, 0, 0, MAX_FRAME_SIZE + 1);
            Assert.fail("The frame should have been rejected");
        } catch (Http2Exception e) {
            Assert.assertTrue(e.getClass().getName(), e instanceof ConnectionException);
            Assert.assertEquals(Http2Error.FRAME_SIZE_ERROR, e.getError());
        }
    }


    @Test
    public void testUnexpectedTypeWithInvalidFrame() throws Exception {
        Http2Parser parser = createParser();
        try {
            // A frame that is not the expected SETTINGS frame and fails the frame type specific checks
            parser.validateFrame(FrameType.SETTINGS, FrameType.WINDOW_UPDATE, 0, 0, 5);
            Assert.fail("The frame should have been rejected");
        } catch (Http2Exception e) {
            Assert.assertTrue(e.getClass().getName(), e instanceof ConnectionException);
            Assert.assertEquals(Http2Error.FRAME_SIZE_ERROR, e.getError());
        }
    }


    @Test
    public void testUnexpectedTypeOtherwiseValid() throws Exception {
        Http2Parser parser = createParser();
        try {
            parser.validateFrame(FrameType.SETTINGS, FrameType.PING, 0, 0, 8);
            Assert.fail("The frame should have been rejected");
        } catch (Http2Exception e) {
            Assert.assertTrue(e.getClass().getName(), e instanceof StreamException);
            Assert.assertEquals(Http2Error.PROTOCOL_ERROR, e.getError());
        }
    }


    @Test
    public void testExpectedTypeValid() throws Exception {
        Http2Parser parser = createParser();
        parser.validateFrame(FrameType.SETTINGS, FrameType.SETTINGS, 0, 0, 6);
    }


    private static Http2Parser createParser() {
        return new Http2Parser("-1", new Http2Parser.Input() {

            @Override
            public boolean fill(boolean block, byte[] data, int offset, int length) throws IOException {
                throw new IOException();
            }

            @Override
            public int getMaxFrameSize() {
                return MAX_FRAME_SIZE;
            }
        }, createOutput());
    }


    /*
     * validateFrame() does not use the Output. The parser only needs it to provide the HPACK decoder.
     */
    private static Http2Parser.Output createOutput() {
        final HpackDecoder hpackDecoder = new HpackDecoder();
        return (Http2Parser.Output) Proxy.newProxyInstance(Http2Parser.Output.class.getClassLoader(),
                new Class<?>[] { Http2Parser.Output.class }, (proxy, method, args) -> {
                    if ("getHpackDecoder".equals(method.getName())) {
                        return hpackDecoder;
                    }
                    throw new UnsupportedOperationException(method.getName());
                });
    }
}
