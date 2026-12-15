/*
 * Copyright (C) Posten Norge AS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *         http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package no.digipost.security.cert;

/**
 * Which revocation methods are used, and in which order.
 */
public enum RevocationMethods {

    /**
     * OCSP, and CRL when OCSP gives no answer.
     */
    OCSP_THEN_CRL,

    /**
     * CRL, and OCSP when CRL gives no answer.
     */
    CRL_THEN_OCSP,

    /**
     * OCSP only.
     */
    OCSP_ONLY,

    /**
     * CRL only.
     */
    CRL_ONLY
}
