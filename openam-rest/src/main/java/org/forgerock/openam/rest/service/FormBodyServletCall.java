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

import java.io.InputStream;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.restlet.Server;
import org.restlet.data.MediaType;
import org.restlet.engine.header.ContentType;
import org.restlet.ext.servlet.internal.ServletCall;
import org.restlet.representation.EmptyRepresentation;
import org.restlet.representation.InputRepresentation;
import org.restlet.representation.Representation;

/**
 * A {@link ServletCall} that reads form encoded request entities from the request body.
 * <p>
 * Since Restlet 2.5, {@link ServletCall} builds the entity of an {@code application/x-www-form-urlencoded} request
 * from {@link HttpServletRequest#getParameterMap()}. The parameter map merges the query parameters into the form,
 * so code that must only trust the body (such as the consent decision) would also see the query parameters, and the
 * servlet container decodes the body with its default character set (ISO-8859-1) when the request does not declare
 * one. This class reads the entity from the request input stream as Restlet 2.3 did, so that the form only contains
 * the body parameters and is decoded as UTF-8 by default.
 */
class FormBodyServletCall extends ServletCall {

    /**
     * Constructs a FormBodyServletCall.
     *
     * @param server The parent server.
     * @param request The Servlet request.
     * @param response The Servlet response.
     */
    FormBodyServletCall(Server server, HttpServletRequest request, HttpServletResponse response) {
        super(server, request, response);
    }

    @Override
    public Representation getRequestEntity() {
        String contentType = getRequest().getContentType();
        if (contentType == null || !MediaType.APPLICATION_WWW_FORM.isCompatible(new MediaType(contentType))) {
            return super.getRequestEntity();
        }

        long size = getContentLength();
        InputStream stream = (size == 0) ? null : getRequestEntityStream(size);
        Representation entity = (stream == null) ? new EmptyRepresentation()
                : new InputRepresentation(stream, null, size);
        ContentType type = new ContentType(contentType);
        entity.setMediaType(type.getMediaType());
        entity.setCharacterSet(type.getCharacterSet());
        return entity;
    }
}
