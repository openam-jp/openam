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

import static org.assertj.core.api.Assertions.assertThat;

import org.restlet.data.Status;
import org.restlet.resource.ResourceException;
import org.testng.annotations.Test;

public class RestletUtilsTest {

    @Test
    public void shouldReturnReasonPhraseOfDefaultStatus() {
        ResourceException exception = new ResourceException(Status.SERVER_ERROR_INTERNAL);

        assertThat(RestletUtils.getMessage(exception)).isEqualTo("Internal Server Error");
    }

    @Test
    public void shouldReturnCustomReasonPhrase() {
        ResourceException exception = new ResourceException(
                new Status(512, "precondition_failed", "Require If-Match header to update Resource Set", null));

        assertThat(RestletUtils.getMessage(exception)).isEqualTo("precondition_failed");
    }

    @Test
    public void shouldReturnReasonPhraseWhenResourceExceptionHasCause() {
        ResourceException exception = new ResourceException(Status.SERVER_ERROR_INTERNAL,
                new IllegalStateException("cause"));

        assertThat(RestletUtils.getMessage(exception)).isEqualTo("Internal Server Error");
    }

    @Test
    public void shouldReturnOwnMessageOfSubclassOverridingGetMessage() {
        ResourceException exception = new ResourceException(new Status(500, "server_error", null, null)) {
            @Override
            public Status getStatus() {
                return new Status(super.getStatus(), (Throwable) null, "internal detail");
            }

            @Override
            public String getMessage() {
                return super.getStatus().getReasonPhrase();
            }
        };

        assertThat(RestletUtils.getMessage(exception)).isEqualTo("server_error");
    }

    @Test
    public void shouldReturnMessageOfOtherThrowable() {
        assertThat(RestletUtils.getMessage(new IllegalStateException("MESSAGE"))).isEqualTo("MESSAGE");
    }

    @Test
    public void shouldReturnNullForNullThrowable() {
        assertThat(RestletUtils.getMessage(null)).isNull();
    }
}
