/*
 * The contents of this file are subject to the terms of the Common Development and
 * Distribution License (the License). You may not use this file except in compliance with the
 * License.
 *
 * You can obtain a copy of the License at legal/CDDLv1.0.txt. See the License for the
 * specific language governing permission and limitations under the License.
 *
 * When distributing Covered Software, include this CDDL Header Notice in each file and include
 * the License file at legal/CDDLv1.0.txt. If applicable, add the following below the CDDL
 * Header, with the fields enclosed by brackets [] replaced by your own identifying
 * information: "Portions copyright [year] [name of copyright owner]".
 *
 * Copyright 2026 OSSTech Corporation
 */

package org.forgerock.openam.rest.service;

import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNull;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import javax.servlet.ReadListener;
import javax.servlet.ServletInputStream;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.restlet.Server;
import org.restlet.data.CharacterSet;
import org.restlet.data.Form;
import org.restlet.data.MediaType;
import org.restlet.data.Protocol;
import org.restlet.representation.Representation;
import org.testng.annotations.Test;

public class FormBodyServletCallTest {

    private static final String FORM = "application/x-www-form-urlencoded";

    @Test
    public void shouldReadFormFromBodyAndIgnoreQueryParameters() throws Exception {
        // Given
        HttpServletRequest request = mockRequest(FORM, "decision=deny&csrf=token");
        Map<String, String[]> parameters = new HashMap<>();
        parameters.put("decision", new String[] {"allow", "deny"});
        given(request.getParameterMap()).willReturn(parameters);

        // When
        Representation entity = createCall(request).getRequestEntity();
        Form form = new Form(entity);

        // Then
        assertEquals(form.subList("decision").size(), 1);
        assertEquals(form.getFirstValue("decision"), "deny");
        assertEquals(form.getFirstValue("csrf"), "token");
        assertEquals(entity.getMediaType(), MediaType.APPLICATION_WWW_FORM);
        verify(request, never()).getParameterMap();
    }

    @Test
    public void shouldDecodeFormWithoutCharsetAsUtf8() throws Exception {
        // Given
        HttpServletRequest request = mockRequest(FORM, "username=%E3%83%87%E3%83%A2");

        // When
        Representation entity = createCall(request).getRequestEntity();

        // Then
        assertNull(entity.getCharacterSet());
        assertEquals(new Form(entity).getFirstValue("username"), "デモ");
    }

    @Test
    public void shouldKeepDeclaredCharset() throws Exception {
        // Given
        HttpServletRequest request = mockRequest(FORM + "; charset=UTF-8", "username=%E3%83%87%E3%83%A2");

        // When
        Representation entity = createCall(request).getRequestEntity();

        // Then
        assertEquals(entity.getCharacterSet(), CharacterSet.UTF_8);
        assertEquals(new Form(entity).getFirstValue("username"), "デモ");
    }

    @Test
    public void shouldReadNonFormEntityFromBody() throws Exception {
        // Given
        HttpServletRequest request = mockRequest("application/json", "{\"decision\":\"deny\"}");

        // When
        Representation entity = createCall(request).getRequestEntity();

        // Then
        assertEquals(entity.getMediaType(), MediaType.APPLICATION_JSON);
        assertEquals(entity.getText(), "{\"decision\":\"deny\"}");
    }

    private FormBodyServletCall createCall(HttpServletRequest request) {
        return new FormBodyServletCall(new Server(Protocol.HTTP), request, mock(HttpServletResponse.class));
    }

    private HttpServletRequest mockRequest(String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        HttpServletRequest request = mock(HttpServletRequest.class);
        given(request.getContentType()).willReturn(contentType);
        given(request.getHeaderNames()).willAnswer(invocation ->
                Collections.enumeration(Arrays.asList("Content-Type", "Content-Length")));
        given(request.getHeaders("Content-Type")).willAnswer(invocation ->
                Collections.enumeration(Collections.singletonList(contentType)));
        given(request.getHeaders("Content-Length")).willAnswer(invocation ->
                Collections.enumeration(Collections.singletonList(String.valueOf(bytes.length))));
        given(request.getInputStream()).willReturn(new ByteArrayServletInputStream(bytes));
        return request;
    }

    private static final class ByteArrayServletInputStream extends ServletInputStream {

        private final ByteArrayInputStream stream;

        private ByteArrayServletInputStream(byte[] bytes) {
            this.stream = new ByteArrayInputStream(bytes);
        }

        @Override
        public int read() {
            return stream.read();
        }

        @Override
        public boolean isFinished() {
            return stream.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            throw new UnsupportedOperationException();
        }
    }
}
