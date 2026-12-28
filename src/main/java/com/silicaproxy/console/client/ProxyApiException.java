/*
 * Copyright 2026 SilicaProxy Contributors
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

package com.silicaproxy.console.client;

/**
 * A call to the proxy API failed : the message is meant to be shown to the console user as is.
 */
public class ProxyApiException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final int status;

    public ProxyApiException(int status, String message) {
        super(message);
        this.status = status;
    }

    public ProxyApiException(String message, Throwable cause) {
        super(message, cause);
        this.status = 0;
    }

    /**
     * HTTP status returned by the proxy, 0 when it could not be reached.
     */
    public int status() {
        return status;
    }

    /**
     * The proxy does not seem to know the endpoint. A SilicaProxy older than the endpoint takes a GET for a download
     * that it cannot relay (502) and refuses a POST (405).
     */
    public boolean endpointUnknown() {
        return status == 404 || status == 405 || status == 502;
    }
}
