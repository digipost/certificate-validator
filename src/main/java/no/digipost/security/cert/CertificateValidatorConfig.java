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

import java.security.cert.X509CRL;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import static java.util.Arrays.asList;
import static java.util.Collections.emptyList;
import static java.util.Collections.unmodifiableList;
import static java.util.Objects.requireNonNull;

/**
 * Configuration of a {@link CertificateValidator}. Use {@link #MOST_STRICT} to acquire
 * a configuration instance, and optionally use it to customize into a new configuration.
 */
public final class CertificateValidatorConfig {

    /**
     * The most strict configuration, and the only way to acquire an instance:
     * {@link RevocationPolicy#MOST_STRICT} and no static CRLs.
     * If required, e.g. for test purposes, you may loosen the strictness by using methods as
     * {@link #withRevocationPolicy(RevocationPolicy)}.
     */
    public static final CertificateValidatorConfig MOST_STRICT =
            new CertificateValidatorConfig(RevocationPolicy.MOST_STRICT, emptyList(), OcspSignatureValidator.DEFAULT, false);

    final RevocationPolicy revocationPolicy;
    final List<X509CRL> staticCrls;

    final OcspSignatureValidator ocspSignatureValidator;
    final boolean ignoreCustomSigningCertificatesInOcspResponses;

    private CertificateValidatorConfig(
            RevocationPolicy revocationPolicy,
            List<X509CRL> staticCrls,
            OcspSignatureValidator ocspSignatureValidator,
            boolean ignoreCustomSigningCertificatesInOcspResponses) {

        this.revocationPolicy = requireNonNull(revocationPolicy, "revocationPolicy");
        this.staticCrls = staticCrls;
        this.ocspSignatureValidator = ocspSignatureValidator;
        this.ignoreCustomSigningCertificatesInOcspResponses = ignoreCustomSigningCertificatesInOcspResponses;
    }

    /**
     * The revocation policy to use. Takes both {@link RevocationPolicy#DISABLED} and
     * an {@link RevocationPolicy.Enabled} policy.
     */
    public CertificateValidatorConfig withRevocationPolicy(RevocationPolicy revocationPolicy) {
        return new CertificateValidatorConfig(revocationPolicy, staticCrls, ocspSignatureValidator, ignoreCustomSigningCertificatesInOcspResponses);
    }

    /**
     * CRLs supplied by the caller. They are read once and consulted before the CRL distribution
     * points in the certificate. A new CRL requires a new configuration.
     */
    public CertificateValidatorConfig withStaticCrls(X509CRL ... crls) {
        return withStaticCrls(asList(crls));
    }

    /**
     * @see #withStaticCrls(X509CRL...)
     */
    public CertificateValidatorConfig withStaticCrls(Collection<X509CRL> crls) {
        return new CertificateValidatorConfig(revocationPolicy, unmodifiableList(new ArrayList<>(crls)), ocspSignatureValidator, ignoreCustomSigningCertificatesInOcspResponses);
    }

    CertificateValidatorConfig validateOcspResponseSignatureUsing(OcspSignatureValidator ocspSignatureValidator) {
        return new CertificateValidatorConfig(revocationPolicy, staticCrls, ocspSignatureValidator, ignoreCustomSigningCertificatesInOcspResponses);
    }

    CertificateValidatorConfig ignoreCustomSigningCertificatesInOcspResponses() {
        return new CertificateValidatorConfig(revocationPolicy, staticCrls, ocspSignatureValidator, true);
    }

}
