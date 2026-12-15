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

import no.digipost.time.ControllableClock;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.junit.jupiter.api.Test;
import org.mockito.stubbing.Answer;

import java.math.BigInteger;
import java.net.SocketTimeoutException;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;

import static java.math.BigInteger.valueOf;
import static no.digipost.security.cert.CertStatus.OK;
import static no.digipost.security.cert.CertStatus.REVOKED;
import static no.digipost.security.cert.CertStatus.UNDECIDED;
import static no.digipost.security.cert.CertStatus.UNTRUSTED;
import static no.digipost.security.cert.CertificateValidatorConfig.MOST_STRICT;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;

/**
 * Tests the revocation policy with a generated chain of root CA, intermediate CA and leaf certificate,
 * and static CRLs, so no revocation lookups go over the network.
 */
class CertificateValidatorRevocationPolicyTest {

    private static final String OCSP_URL = "http://ocsp.example.com";

    private final ControllableClock clock = ControllableClock.freezedAt(Instant.parse("2024-01-01T12:00:00Z"));
    private final Instant validFrom = clock.instant().minus(Duration.ofDays(30));
    private final Instant validTo = clock.instant().plus(Duration.ofDays(30));

    private final GeneratedPki.Ca root = GeneratedPki.selfSignedCa("Root", validFrom, validTo);
    private final GeneratedPki.Ca intermediate = GeneratedPki.issueIntermediateCa(root, "Intermediate", validFrom, validTo, 10);
    private final X509Certificate leaf = GeneratedPki.issueCertificate(intermediate, "Leaf", validFrom, validTo, 100);
    private final X509Certificate leafWithOcsp = GeneratedPki.issueCertificate(intermediate, "Leaf with OCSP", validFrom, validTo, 101, null, OCSP_URL);

    private final Trust trust = Trust.in(clock, root.certificate, intermediate.certificate);
    private final CloseableHttpClient brokenHttp = mock(CloseableHttpClient.class, (Answer<?>) (v -> {throw new SocketTimeoutException("timed out");}));

    private X509CRL rootCrl(long ... revokedSerialNumbers) {
        return crl(root, revokedSerialNumbers);
    }

    private X509CRL intermediateCrl(long ... revokedSerialNumbers) {
        return crl(intermediate, revokedSerialNumbers);
    }

    private X509CRL crl(GeneratedPki.Ca ca, long ... revokedSerialNumbers) {
        return ca.crl(clock.instant().minus(Duration.ofMinutes(5)), clock.instant().plus(Duration.ofHours(1)),
                Arrays.stream(revokedSerialNumbers).mapToObj(n -> valueOf(n)).toArray(BigInteger[]::new));
    }

    private CertificateValidator validator(RevocationPolicy policy, X509CRL ... staticCrls) {
        return new CertificateValidator(MOST_STRICT.withRevocationPolicy(policy).withStaticCrls(staticCrls), trust, brokenHttp);
    }



    private static final RevocationPolicy.Enabled CRL_ONLY = RevocationPolicy.MOST_STRICT.withMethods(RevocationMethods.CRL_ONLY);

    @Test
    void certificateIsOkWhenEveryCertificateInTheChainIsCheckedWithCrl() {
        assertThat(validator(CRL_ONLY, rootCrl(), intermediateCrl()).validateCert(leaf), is(OK));
    }

    @Test
    void revokedIntermediateRevokesTheLeafWhenIntermediatesAreCovered() {
        CertificateValidator validator = validator(CRL_ONLY, rootCrl(10), intermediateCrl());
        assertThat(validator.validateCert(leaf), is(REVOKED));

        CertificateValidator leafOnly = validator(CRL_ONLY.withCoverage(RevocationCoverage.LEAF_ONLY), rootCrl(10), intermediateCrl());
        assertThat(leafOnly.validateCert(leaf), is(OK));
    }

    @Test
    void revokedLeafIsRevoked() {
        assertThat(validator(CRL_ONLY, rootCrl(), intermediateCrl(100)).validateCert(leaf), is(REVOKED));
    }

    @Test
    void revokedWinsOverUndecidedAndIsNeverAccepted() {
        RevocationPolicy.Enabled lenient = CRL_ONLY.acceptUndecided().acceptMissingRevocationInfo();
        // no CRL for the leaf's issuer is missing revocation info, but the root CRL revokes the intermediate
        assertThat(validator(lenient, rootCrl(10)).validateCert(leaf), is(REVOKED));
    }

    @Test
    void certificateWithMissingRevocationInfoIsUndecidedUntilAccepted() {
        X509CRL onlyForTheIntermediate = rootCrl();
        assertThat(validator(CRL_ONLY, onlyForTheIntermediate).validateCert(leaf), is(UNDECIDED));
        assertThat(validator(CRL_ONLY.acceptMissingRevocationInfo(), onlyForTheIntermediate).validateCert(leaf), is(OK));
        assertThat(validator(CRL_ONLY.acceptUndecided(), onlyForTheIntermediate).validateCert(leaf), is(OK));
    }

    @Test
    void undecidedIntermediateMakesTheChainUndecidedEvenWhenTheLeafIsOk() {
        assertThat(validator(CRL_ONLY, intermediateCrl()).validateCert(leaf), is(UNDECIDED));
    }

    @Test
    void ocspThenCrlFallsBackToCrlWhenOcspDoesNotAnswer() {
        assertThat(validator(RevocationPolicy.MOST_STRICT.withCoverage(RevocationCoverage.LEAF_ONLY), intermediateCrl()).validateCert(leafWithOcsp), is(OK));
        assertThat(validator(RevocationPolicy.MOST_STRICT.withCoverage(RevocationCoverage.LEAF_ONLY).withMethods(RevocationMethods.OCSP_ONLY), intermediateCrl()).validateCert(leafWithOcsp), is(UNDECIDED));
    }

    @Test
    void disabledPolicyMakesNoRevocationCheckButStillRequiresATrustedPath() {
        CertificateValidator validator = validator(RevocationPolicy.DISABLED);
        assertThat(validator.validateCert(leaf), is(OK));

        GeneratedPki.Ca otherRoot = GeneratedPki.selfSignedCa("Other root", validFrom, validTo);
        assertThat(validator.validateCert(GeneratedPki.issueCertificate(otherRoot, "Untrusted leaf", validFrom, validTo, 1)), is(UNTRUSTED));
    }

    @Test
    void anOkResultIsNotReusedByDefaultWhenTheNextCheckIsUndecided() {
        X509CRL crlThatExpires = intermediateCrl();
        CertificateValidator validator = validator(CRL_ONLY.withCoverage(RevocationCoverage.LEAF_ONLY), crlThatExpires);
        assertThat(validator.validateCert(leaf), is(OK));

        clock.timePasses(Duration.ofHours(2));
        assertThat(validator.validateCert(leaf), is(UNDECIDED));
    }

    @Test
    void anOkResultIsReusedWhenTheNextCheckIsUndecidedWithinTheStaleResultWindow() {
        CertificateValidator validator = validator(CRL_ONLY.withCoverage(RevocationCoverage.LEAF_ONLY).acceptStaleResultsFor(Duration.ofHours(48)), intermediateCrl());
        assertThat(validator.validateCert(leaf), is(OK));

        clock.timePasses(Duration.ofHours(2));
        assertThat(validator.validateCert(leaf), is(OK));

        clock.timePasses(Duration.ofHours(47));
        assertThat(validator.validateCert(leaf), is(UNDECIDED));
    }
}
