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
 * Copyright 2014-2015 ForgeRock AS.
 * Portions copyright 2026 OSSTech Corporation
 */

package org.forgerock.openam.rest.service;

import org.forgerock.guice.core.InjectorHolder;
import org.restlet.Request;
import org.restlet.Response;
import org.restlet.data.Status;
import org.restlet.resource.Finder;
import org.restlet.resource.ResourceException;
import org.restlet.resource.ServerResource;

import com.google.inject.Key;

/**
 * Utility methods for dealing with Restlet resources.
 */
public class RestletUtils {

    private RestletUtils() {}

    /**
     * Creates a Finder instance that returns an injected instance of a resource. Prevents multiple instances of
     * the same resource class being created unnecessarily.
     * @param resource The type of the resource.
     * @return The injected instance.
     */
    public static Finder wrap(final Class<? extends ServerResource> resource) {
        return wrap(Key.get(resource));
    }

    /**
     * Creates a Finder instance that returns the specified instance of a resource. Prevents multiple instances of
     * the same resource class being created unnecessarily.
     * @param resource The resource.
     * @return The injected instance.
     */
    public static Finder wrap(final Key<? extends ServerResource> resource) {
        return new Finder() {
            @Override
            public ServerResource create(Request request, Response response) {
                return InjectorHolder.getInstance(resource);
            }
        };
    }

    /**
     * Returns the message of the given throwable to be included in an error response.
     * <p>
     * Since Restlet 2.5, the message of a Restlet {@link ResourceException} is the string representation of its
     * status, which contains the status code and description (e.g. "Internal Server Error (500) - The server
     * encountered an unexpected condition..."). In that case, the reason phrase of the status is returned instead,
     * which was the message in Restlet 2.3, to keep the error responses unchanged. A subclass that overrides
     * {@link ResourceException#getMessage()} keeps its own message.
     *
     * @param throwable The throwable, may be {@code null}.
     * @return The message, or {@code null} if not available.
     */
    public static String getMessage(Throwable throwable) {
        if (throwable == null) {
            return null;
        }
        String message = throwable.getMessage();
        if (throwable instanceof ResourceException) {
            Status status = ((ResourceException) throwable).getStatus();
            if (status != null && status.toString().equals(message)) {
                return status.getReasonPhrase();
            }
        }
        return message;
    }

}
