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

import no.digipost.security.FilesAndDirs;
import no.digipost.security.HttpClient;
import no.digipost.security.ocsp.OcspHttpClientMockitoHelper;
import no.digipost.security.ocsp.OcspLookup;
import no.digipost.security.ocsp.OcspResponses;
import no.digipost.security.ocsp.OcspResult;
import no.digipost.time.ControllableClock;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.SingleResp;
import org.bouncycastle.cert.ocsp.UnknownStatus;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.Encodable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.stubbing.Answer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.math.BigInteger;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Date;

import static java.util.Optional.ofNullable;
import static no.digipost.DiggExceptions.applyUnchecked;
import static no.digipost.security.cert.CertStatus.OK;
import static no.digipost.security.cert.CertStatus.REVOKED;
import static no.digipost.security.cert.CertStatus.UNDECIDED;
import static no.digipost.security.cert.CertStatus.UNTRUSTED;
import static no.digipost.security.cert.CertificateValidatorConfig.MOST_STRICT;
import static no.digipost.security.cert.CertificatesForTesting.BUYPASS_SEID_2_CERT;
import static no.digipost.security.cert.CertificatesForTesting.BUYPASS_SEID_2_E_SEAL_CERT;
import static no.digipost.security.cert.CertificatesForTesting.digipostTestRotsertifikat;
import static no.digipost.security.cert.CertificatesForTesting.digipostUtstedtTestsertifikat;
import static org.bouncycastle.cert.ocsp.CertificateStatus.GOOD;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.quicktheories.QuickTheory.qt;
import static org.quicktheories.generators.SourceDSL.integers;

@ExtendWith(MockitoExtension.class)
class CertificateValidatorTest {

    /**
     * The behaviour of the validator before {@link RevocationPolicy}: OCSP lookup for the leaf certificate only,
     * and reuse of earlier OK results for 48 hours.
     */
    private static final RevocationPolicy.Enabled OCSP_FOR_LEAF = RevocationPolicy.MOST_STRICT
            .withMethods(RevocationMethods.OCSP_ONLY)
            .withCoverage(RevocationCoverage.LEAF_ONLY)
            .acceptStaleResultsFor(Duration.ofHours(48));

    private static final CertificateValidatorConfig STRICT = MOST_STRICT.withRevocationPolicy(OCSP_FOR_LEAF);
    private static final CertificateValidatorConfig SOFT_FAIL = MOST_STRICT.withRevocationPolicy(OCSP_FOR_LEAF.acceptUndecided());

    private CertificateValidator prodValidator;
    private CertificateValidator qaValidator;

    private final ControllableClock clock = ControllableClock.freezedAt(LocalDateTime.of(2020, 2, 24, 12, 5));
    private final TrustFactory trustFactory = new TrustFactory(clock);

    private final Instant validFrom = clock.instant().minus(Duration.ofDays(3650));
    private final Instant validTo = clock.instant().plus(Duration.ofDays(3650));
    private final GeneratedPki.Ca prodRoot = GeneratedPki.selfSignedCa("Prod Root CA", validFrom, validTo);
    private final GeneratedPki.Ca prodCa = GeneratedPki.issueIntermediateCa(prodRoot, "Prod CA", validFrom, validTo, 2);
    private final GeneratedPki.Ca qaRoot = GeneratedPki.selfSignedCa("QA Root CA", validFrom, validTo);
    private final GeneratedPki.Ca qaCa = GeneratedPki.issueIntermediateCa(qaRoot, "QA CA", validFrom, validTo, 2);
    private final X509Certificate prodCertificate = GeneratedPki.issueCertificate(prodCa, "Prod certificate", validFrom, validTo, 1000, null, "http://ocsp.example.com");
    private final X509Certificate qaCertificate = GeneratedPki.issueCertificate(qaCa, "QA certificate", validFrom, validTo, 2000, null, "http://ocsp.example.com");

    private final Trust prodTrust = Trust.in(clock, prodRoot.certificate, prodCa.certificate);
    private final Trust qaTrust = Trust.merge(prodTrust, Trust.in(clock, qaRoot.certificate, qaCa.certificate));

    private X509Certificate digipostVirksomhetssertifikat() {
        return prodCertificate;
    }

    private X509Certificate digipostVirksomhetsTestsertifikat() {
        return qaCertificate;
    }

    private final OcspHttpClientMockitoHelper ocsp;

    CertificateValidatorTest(@Mock CloseableHttpClient httpClient) {
        this.ocsp = new OcspHttpClientMockitoHelper(httpClient);
    }

    @BeforeEach
    void stubHttpClientAndInitCertificateValidator() throws Exception {
        prodValidator = new CertificateValidator(STRICT
                .ignoreCustomSigningCertificatesInOcspResponses()
                .validateOcspResponseSignatureUsing((resp, cert) -> true), prodTrust, ocsp.httpClient);
        qaValidator = new CertificateValidator(SOFT_FAIL
                .ignoreCustomSigningCertificatesInOcspResponses()
                .validateOcspResponseSignatureUsing((resp, cert) -> true), qaTrust, ocsp.httpClient);
    }


    @Test
    void doesntTrustOtherCertificatesButX509() {
        Certificate nonX509Certificate = mock(Certificate.class);
        assertThat(prodValidator.validateCert(nonX509Certificate), is(UNTRUSTED));
        assertThat(qaValidator.validateCert(nonX509Certificate), is(UNTRUSTED));
    }

    @Test
    void qaCertificatesAreUntrustedInProduction() {
        assertThat(prodValidator.validateCert(digipostVirksomhetsTestsertifikat()), is(UNTRUSTED));
    }

    @Test
    void prodCertificatesAreTrusted() throws Exception {
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp-url"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD)));

        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(OK));
        assertThat(qaValidator.validateCert(digipostVirksomhetssertifikat()), is(OK));
    }


    @Test
    void ocspLookupReturningAnythingButStatus200IsUndecidedForProductionAndOKForOtherEnvironments() {
        qt()
            .forAll(integers().between(100, 599))
            .assuming(code -> code != 200)
            .checkAssert(otherThan200 -> {
                ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), otherThan200, null));

                assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
                assertThat(qaValidator.validateCert(digipostVirksomhetssertifikat()), is(OK));
            });
    }


    @Test
    void undecidedOcspLookupsAreCachedForOneMinute() throws Exception {
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 500, null));

        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
        ocsp.verifyOcspLookupRequest(times(1));

        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD)));
        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
        ocsp.verifyNoMoreRequests();

        clock.timePasses(Duration.ofMinutes(1));
        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(OK));
        ocsp.verifyOcspLookupRequest(times(2));
    }



    @Test
    void undecidedOcspLookupWillUseOldOkResponseForUpTo48Hours() {
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD)));

        prodValidator.validateCert(digipostVirksomhetssertifikat());
        prodValidator.validateCert(digipostVirksomhetssertifikat());
        prodValidator.validateCert(digipostVirksomhetssertifikat());
        ocsp.verifyOcspLookupRequest(times(1));


        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 500, null));

        clock.timePasses(Duration.ofMinutes(59));
        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(OK));
        ocsp.verifyOcspLookupRequest(times(2));

        clock.timePasses(Duration.ofHours(47));
        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(OK));

        clock.timePasses(Duration.ofHours(48));
        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
    }

    @Test
    void revokedCertificate() {
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), revoked())));

        assertThat(new CertificateValidator(STRICT
                .ignoreCustomSigningCertificatesInOcspResponses()
                .validateOcspResponseSignatureUsing((resp, cert) -> true), prodTrust, ocsp.httpClient)
                .validateCert(digipostVirksomhetssertifikat()), is(REVOKED));
    }

    @Test
    void cachesRevokedStatusForever() {
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), revoked())));

        CertificateValidator validator = new CertificateValidator(STRICT
                .ignoreCustomSigningCertificatesInOcspResponses()
                .validateOcspResponseSignatureUsing((resp, cert) -> true),
                prodTrust, ocsp.httpClient);
        assertThat(validator.validateCert(digipostVirksomhetssertifikat()), is(REVOKED));
        ocsp.verifyOcspLookupRequest(times(1));

        clock.timePasses(Duration.ofSeconds(59));
        assertThat(validator.validateCert(digipostVirksomhetssertifikat()), is(REVOKED));
        clock.timePasses(Duration.ofHours(1));
        assertThat(validator.validateCert(digipostVirksomhetssertifikat()), is(REVOKED));
        clock.timePasses(Duration.ofDays(4));
        assertThat(validator.validateCert(digipostVirksomhetssertifikat()), is(REVOKED));
        clock.timePasses(Duration.ofDays(365 * 100));
        assertThat(validator.validateCert(digipostVirksomhetssertifikat()), is(REVOKED));

        ocsp.verifyNoMoreRequests();
    }

    @Test
    void unknownCertificateFromOcspIsUndecidedInProductionAndOkForQA() {
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), new UnknownStatus())));

        assertThat(new CertificateValidator(STRICT
                .ignoreCustomSigningCertificatesInOcspResponses()
                .validateOcspResponseSignatureUsing((resp, cert) -> true), prodTrust, ocsp.httpClient)
                .validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
        assertThat(new CertificateValidator(SOFT_FAIL
                .ignoreCustomSigningCertificatesInOcspResponses()
                .validateOcspResponseSignatureUsing((resp, cert) -> true), qaTrust, ocsp.httpClient)
                .validateCert(digipostVirksomhetssertifikat()), is(OK));
    }

    @Test
    void malformedResponseFromOcspResponerIsUndecidedInProductionAndOkForQA() {
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, new byte[0]));

        assertThat(new CertificateValidator(STRICT
                .validateOcspResponseSignatureUsing((resp, cert) -> true), prodTrust, ocsp.httpClient)
                .validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
        assertThat(new CertificateValidator(SOFT_FAIL
                .validateOcspResponseSignatureUsing((resp, cert) -> true), qaTrust, ocsp.httpClient)
                .validateCert(digipostVirksomhetssertifikat()), is(OK));

    }

    @Test
    void signatureVerificationFailureIsUndecidedInProductionAndOkForQA() throws Exception {
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD)));

        assertThat(new CertificateValidator(STRICT
                .validateOcspResponseSignatureUsing((resp, cert) -> false),
                prodTrust, ocsp.httpClient)
                .validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
        assertThat(new CertificateValidator(SOFT_FAIL
                .validateOcspResponseSignatureUsing((resp, cert) -> false),
                qaTrust, ocsp.httpClient)
                .validateCert(digipostVirksomhetssertifikat()), is(OK));
    }

    @Test
    void failingOcspHttpRequestResultsInUndecided() {
        CloseableHttpClient brokenHttp = mock(CloseableHttpClient.class, (Answer<?>) (v -> {throw new SocketTimeoutException("timed out");}));

        assertThat(new CertificateValidator(STRICT, prodTrust, brokenHttp).validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
        assertThat(new CertificateValidator(SOFT_FAIL, qaTrust, brokenHttp).validateCert(digipostVirksomhetssertifikat()), is(OK));
    }


    @Test
    void alreadyKnownCertificatesIsOkEvenOnFailingOcspHttpRequest() throws Exception {
        ocsp.whenExecutingOcspLookupRequest().thenReturn(
                new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD)),
                new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetsTestsertifikat(), GOOD)));

        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(OK));
        assertThat(qaValidator.validateCert(digipostVirksomhetsTestsertifikat()), is(OK));

        ocsp.whenExecutingOcspLookupRequest().thenThrow(new SocketTimeoutException("timed out"));
        clock.timePasses(Duration.ofHours(6));
        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(OK));
        assertThat(qaValidator.validateCert(digipostVirksomhetsTestsertifikat()), is(OK));

        clock.timePasses(Duration.ofDays(5));
        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
        assertThat(qaValidator.validateCert(digipostVirksomhetsTestsertifikat()), is(OK));
    }

    @Test
    void skipOcspForDigipostIssuedCertificate() throws Exception {
        Trust trust = Trust.merge(qaTrust, Trust.in(clock, digipostTestRotsertifikat()));

        CertificateValidator skipOcspForDigipostCert = new CertificateValidator(
                MOST_STRICT.withRevocationPolicy(OCSP_FOR_LEAF.acceptMissingRevocationInfo()),
                trust, ocsp.httpClient);

        X509Certificate digipostCertWithoutOcspResponderUrl = digipostUtstedtTestsertifikat();

        assertThat(skipOcspForDigipostCert.validateCert(digipostCertWithoutOcspResponderUrl), is(OK));
        ocsp.verifyNeverAnyRequests();

        CertificateValidator alwaysOcspValidator = new CertificateValidator(
                STRICT.ignoreCustomSigningCertificatesInOcspResponses().validateOcspResponseSignatureUsing((ocspResponse, issuer) -> true),
                trust, ocsp.httpClient);

        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetsTestsertifikat(), revoked())));

        assertThat(alwaysOcspValidator.validateCert(digipostCertWithoutOcspResponderUrl), is(UNDECIDED));
        ocsp.verifyNeverAnyRequests();

        X509Certificate dpVirksomhetsSertifikat = digipostVirksomhetsTestsertifikat();
        assertThat(alwaysOcspValidator.validateCert(dpVirksomhetsSertifikat), is(REVOKED));

    }

    @Test
    void validateBuypassSeid2Cert() throws IOException {
        ControllableClock clockForValidSeid2Certs = ControllableClock.freezedAt(Instant.parse("2021-08-10T15:00:00Z"));
        Trust qaTrustForValidSeid2Certs = new TrustFactory(clockForValidSeid2Certs).seid2.buypassTestEnterpriseCertificates();
        CertificateValidator validator = new CertificateValidator(STRICT, qaTrustForValidSeid2Certs, ocsp.httpClient);

        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, OcspResponses.OK_SEID2_BUYPASS));

        assertThat(validator.validateCert(BUYPASS_SEID_2_CERT), is(OK));
        assertThat(validator.validateCert(BUYPASS_SEID_2_E_SEAL_CERT), is(UNDECIDED));
    }

    @Test
    void okResponseForAnotherCertificateIsUndecided() {
        X509Certificate certificate = digipostVirksomhetssertifikat();
        byte[] okForAnotherCertificate = OcspResponses.create(issuerOf(certificate), certificate.getSerialNumber().add(BigInteger.ONE), GOOD, clock.instant(), clock.instant().plus(Duration.ofHours(8)));
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, okForAnotherCertificate));

        assertThat(prodValidator.validateCert(certificate), is(UNDECIDED));
    }

    @Test
    void responseWithoutAnyCertificateStatusIsUndecided() {
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, OcspResponses.createWithoutAnyCertificateStatus(clock.instant())));

        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
    }

    @Test
    void responseAfterNextUpdateIsUndecided() {
        Instant now = clock.instant();
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD, now.minus(Duration.ofHours(9)), now.minus(Duration.ofHours(1)))));

        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
    }

    @Test
    void outdatedRevokedResponseIsRevoked() {
        Instant now = clock.instant();
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), revoked(), now.minus(Duration.ofHours(9)), now.minus(Duration.ofHours(1)))));

        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(REVOKED));
    }

    @Test
    void responseWithoutNextUpdateIsValidForEightHours() {
        Instant now = clock.instant();
        ocsp.whenExecutingOcspLookupRequest().thenReturn(
                new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD, now.minus(Duration.ofHours(7)), null)),
                new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD, now.minus(Duration.ofHours(9)), null)));

        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(OK));
        assertThat(new CertificateValidator(STRICT
                .ignoreCustomSigningCertificatesInOcspResponses()
                .validateOcspResponseSignatureUsing((resp, cert) -> true), prodTrust, ocsp.httpClient)
                .validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
    }

    @Test
    void maxAgeAndClockSkewForOcspResponsesAreConfigurable() {
        Instant now = clock.instant();
        ocsp.whenExecutingOcspLookupRequest().thenReturn(
                new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD, now.minus(Duration.ofHours(9)), null)),
                new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD, now.plus(Duration.ofMinutes(9)), null)));
        CertificateValidatorConfig config = STRICT
                .ignoreCustomSigningCertificatesInOcspResponses()
                .validateOcspResponseSignatureUsing((resp, cert) -> true);

        assertThat(new CertificateValidator(config.withRevocationPolicy(OCSP_FOR_LEAF.withMaxAgeWithoutNextUpdate(Duration.ofHours(10))), prodTrust, ocsp.httpClient)
                .validateCert(digipostVirksomhetssertifikat()), is(OK));
        assertThat(new CertificateValidator(config.withRevocationPolicy(OCSP_FOR_LEAF.withAllowedClockSkew(Duration.ofMinutes(10))), prodTrust, ocsp.httpClient)
                .validateCert(digipostVirksomhetssertifikat()), is(OK));
    }

    @Test
    void responseFromTheFutureIsUndecided() {
        Instant now = clock.instant();
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, ocspResponseFor(digipostVirksomhetssertifikat(), GOOD, now.plus(Duration.ofMinutes(10)), now.plus(Duration.ofHours(8)))));

        assertThat(prodValidator.validateCert(digipostVirksomhetssertifikat()), is(UNDECIDED));
    }

    @Test
    void ocspSigningCertificateFromAnotherTrustedCaIsUndecided() throws Exception {
        KeyPair otherCaKey = OcspResponses.newKeyPair();
        X509Certificate otherCa = certificate("CN=Other CA", otherCaKey, "CN=Other CA", otherCaKey, Extension.basicConstraints, new BasicConstraints(true));
        KeyPair ocspSignerKey = OcspResponses.newKeyPair();
        X509Certificate ocspSigner = certificate("CN=Other CA OCSP", ocspSignerKey, "CN=Other CA", otherCaKey, Extension.extendedKeyUsage, new ExtendedKeyUsage(KeyPurposeId.id_kp_OCSPSigning));
        Trust trust = Trust.merge(prodTrust, Trust.in(clock, otherCa));

        X509Certificate certificate = digipostVirksomhetssertifikat();
        byte[] response = OcspResponses.create(issuerOf(certificate), certificate.getSerialNumber(), GOOD, clock.instant(), clock.instant().plus(Duration.ofHours(8)), ocspSignerKey, ocspSigner);
        ocsp.whenExecutingOcspLookupRequest().thenReturn(new OcspResult(URI.create("ocsp.ca.com"), 200, response));

        assertThat(new CertificateValidator(STRICT, trust, ocsp.httpClient).validateCert(certificate), is(UNDECIDED));
    }

    private X509Certificate issuerOf(X509Certificate certificate) {
        return qaTrust.resolveCertPath(certificate).getTrustedCertificateAndIssuer().issuer;
    }

    private byte[] ocspResponseFor(X509Certificate certificate, CertificateStatus status) {
        return ocspResponseFor(certificate, status, clock.instant(), clock.instant().plus(Duration.ofHours(8)));
    }

    private byte[] ocspResponseFor(X509Certificate certificate, CertificateStatus status, Instant thisUpdate, Instant nextUpdate) {
        return OcspResponses.create(issuerOf(certificate), certificate.getSerialNumber(), status, thisUpdate, nextUpdate);
    }

    private RevokedStatus revoked() {
        return new RevokedStatus(Date.from(clock.instant().minus(Duration.ofDays(1))), 0);
    }

    private X509Certificate certificate(String subject, KeyPair subjectKey, String issuer, KeyPair issuerKey, ASN1ObjectIdentifier extension, ASN1Encodable extensionValue) throws Exception {
        Instant now = clock.instant();
        return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(
                new X500Name(issuer), BigInteger.valueOf(now.toEpochMilli()), Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(1))), new X500Name(subject), subjectKey.getPublic())
                .addExtension(extension, true, extensionValue)
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(issuerKey.getPrivate())));
    }

    private static final Logger LOG = LoggerFactory.getLogger(CertificateValidatorTest.class);

    @Test
    @Disabled("use this to do an actual OCSP-lookup to store the response")
    void doRealOcspLookup() throws Exception {


        try (CloseableHttpClient realClient = HttpClient.create()) {
            X509Certificate certificate = CertificatesForTesting.revoked();
            X509Certificate issuer = CertificatesForTesting.revokedIssuer();

            byte[] response = new TrustedCertificateAndIssuer(certificate, issuer)
                    .ocspLookupRequest
                    .map(OcspLookup::new)
                    .map(l -> l.executeUsing(realClient))
                    .map(ocspResult -> applyUnchecked(Encodable::getEncoded, ocspResult.getResponseObject()))
                    .get();

            BasicOCSPResp ocspResp = (BasicOCSPResp) new OCSPResp(response).getResponseObject();
            for (SingleResp singleResp : ocspResp.getResponses()) {
                LOG.info("got {}", ofNullable(singleResp.getCertStatus()).map(r -> r.getClass().getSimpleName()).orElse("GOOD"));
            }

            Path responseDir = FilesAndDirs.newWorkDir("ocsp");
            Files.createDirectories(responseDir);
            Path ocspOutputFile = responseDir.resolve(Paths.get("ocsp.response"));
            Files.write(ocspOutputFile, response);
            LOG.info("Written OCSP-response to {}", ocspOutputFile);
        }
    }

}
