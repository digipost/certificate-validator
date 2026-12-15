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

import no.digipost.security.ocsp.OcspHttpClientMockitoHelper;
import no.digipost.security.ocsp.OcspResponses;
import no.digipost.security.ocsp.OcspResult;
import no.digipost.time.ControllableClock;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.core5.ssl.TrustStrategy;
import org.junit.jupiter.api.Test;
import org.mockito.stubbing.Answer;
import org.bouncycastle.cert.ocsp.CertificateStatus;

import java.math.BigInteger;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.security.cert.CertificateException;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;

import static java.math.BigInteger.valueOf;
import static java.util.Collections.singletonList;
import static no.digipost.security.cert.CertStatus.OK;
import static no.digipost.security.cert.CertStatus.REVOKED;
import static no.digipost.security.cert.CertStatus.UNDECIDED;
import static no.digipost.security.cert.CertStatus.UNTRUSTED;
import static no.digipost.security.cert.CertificateValidatorConfig.MOST_STRICT;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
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

    @Test
    void intermediatesFromTheCallerAreCandidatesWhenBuildingThePath() {
        Trust rootOnly = Trust.in(clock, root.certificate);
        CertificateValidator validator = new CertificateValidator(MOST_STRICT.withRevocationPolicy(CRL_ONLY).withStaticCrls(rootCrl(), intermediateCrl()), rootOnly, brokenHttp);

        assertThat(validator.validateCert(leaf), is(UNTRUSTED));
        assertThat(validator.validateCert(leaf, singletonList(intermediate.certificate)), is(OK));
    }

    @Test
    void intermediatesFromTheCallerMustStillLeadToATrustAnchor() {
        GeneratedPki.Ca otherRoot = GeneratedPki.selfSignedCa("Other root", validFrom, validTo);
        GeneratedPki.Ca otherIntermediate = GeneratedPki.issueIntermediateCa(otherRoot, "Other intermediate", validFrom, validTo, 20);
        X509Certificate otherLeaf = GeneratedPki.issueCertificate(otherIntermediate, "Other leaf", validFrom, validTo, 200);

        assertThat(validator(RevocationPolicy.DISABLED).validateCert(otherLeaf, singletonList(otherIntermediate.certificate)), is(UNTRUSTED));
    }

    @Test
    void delegatedOcspResponderIssuedByAnIntermediateFromTheCallerIsTrusted() {
        Trust rootOnly = Trust.in(clock, root.certificate);
        GeneratedPki.Ca responder = GeneratedPki.issueOcspResponder(intermediate, "OCSP responder", validFrom, validTo, 50);
        byte[] response = OcspResponses.create(intermediate.certificate, leafWithOcsp.getSerialNumber(), CertificateStatus.GOOD,
                clock.instant(), clock.instant().plus(Duration.ofHours(8)), responder.keyPair, responder.certificate);
        CloseableHttpClient ocspHttp = mock(CloseableHttpClient.class);
        new OcspHttpClientMockitoHelper(ocspHttp).whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create(OCSP_URL), 200, response));
        CertificateValidatorConfig config = MOST_STRICT.withRevocationPolicy(RevocationPolicy.MOST_STRICT
                .withMethods(RevocationMethods.OCSP_ONLY).withCoverage(RevocationCoverage.LEAF_ONLY));

        assertThat(new CertificateValidator(config, rootOnly, ocspHttp).validateCert(leafWithOcsp, singletonList(intermediate.certificate)), is(OK));
    }

    @Test
    void aResultIsOnlyReusedForTheSameIntermediatesFromTheCaller() {
        Trust rootOnly = Trust.in(clock, root.certificate);
        CertificateValidator validator = new CertificateValidator(MOST_STRICT.withRevocationPolicy(CRL_ONLY).withStaticCrls(rootCrl(), intermediateCrl()), rootOnly, brokenHttp);

        assertThat(validator.validateCert(leaf, singletonList(intermediate.certificate)), is(OK));
        assertThat(validator.validateCert(leaf), is(UNTRUSTED));
        assertThat(validator.validateCert(leaf, singletonList(intermediate.certificate)), is(OK));
    }

    @Test
    void intermediatesMustNotBeNull() {
        assertThrows(NullPointerException.class, () -> validator(CRL_ONLY).validateCert(leaf, null));
    }

    @Test
    void intermediatesFromTheCallerAreCheckedForRevocation() {
        Trust rootOnly = Trust.in(clock, root.certificate);
        CertificateValidator validator = new CertificateValidator(MOST_STRICT.withRevocationPolicy(CRL_ONLY).withStaticCrls(rootCrl(10), intermediateCrl()), rootOnly, brokenHttp);

        assertThat(validator.validateCert(leaf, singletonList(intermediate.certificate)), is(REVOKED));
    }

    @Test
    void trustStrategyReturnsFalseForOkSoTheTrustStoreValidatesAsWell() throws Exception {
        TrustStrategy strategy = validator(CRL_ONLY, rootCrl(), intermediateCrl()).asTrustStrategy();

        assertFalse(strategy.isTrusted(new X509Certificate[] {leaf, intermediate.certificate}, "RSA"));
    }

    @Test
    void trustStrategyUsesTheRestOfTheChainAsCandidateIntermediates() throws Exception {
        Trust rootOnly = Trust.in(clock, root.certificate);
        CertificateValidatorConfig config = MOST_STRICT.withRevocationPolicy(CRL_ONLY).withStaticCrls(rootCrl(), intermediateCrl());

        assertFalse(new CertificateValidator(config, rootOnly, brokenHttp).asTrustStrategy().isTrusted(new X509Certificate[] {leaf, intermediate.certificate}, "RSA"));
        assertThrows(CertificateException.class, () -> new CertificateValidator(config, rootOnly, brokenHttp).asTrustStrategy().isTrusted(new X509Certificate[] {leaf}, "RSA"));
    }

    @Test
    void trustStrategyRejectsRevokedUndecidedAndUntrusted() {
        X509Certificate[] chain = {leaf, intermediate.certificate};
        GeneratedPki.Ca otherRoot = GeneratedPki.selfSignedCa("Other root", validFrom, validTo);
        X509Certificate[] untrustedChain = {GeneratedPki.issueCertificate(otherRoot, "Untrusted leaf", validFrom, validTo, 1)};

        assertAll(
                () -> assertThrows(CertificateException.class, () -> validator(CRL_ONLY, rootCrl(), intermediateCrl(100)).asTrustStrategy().isTrusted(chain, "RSA")),
                () -> assertThrows(CertificateException.class, () -> validator(CRL_ONLY).asTrustStrategy().isTrusted(chain, "RSA")),
                () -> assertThrows(CertificateException.class, () -> validator(RevocationPolicy.DISABLED).asTrustStrategy().isTrusted(untrustedChain, "RSA")),
                () -> assertThrows(CertificateException.class, () -> validator(CRL_ONLY).asTrustStrategy().isTrusted(new X509Certificate[0], "RSA")),
                () -> assertThrows(CertificateException.class, () -> validator(CRL_ONLY).asTrustStrategy().isTrusted(new X509Certificate[] {null}, "RSA")));
    }
}
