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

import no.digipost.security.DigipostSecurity;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuingDistributionPoint;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.http.io.HttpClientResponseHandler;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;

import java.math.BigInteger;
import java.net.SocketTimeoutException;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static java.time.ZoneOffset.UTC;
import static java.util.Arrays.asList;
import static java.util.Collections.emptyList;
import static no.digipost.security.cert.CertStatus.OK;
import static no.digipost.security.cert.CertStatus.REVOKED;
import static no.digipost.security.cert.CertStatus.UNDECIDED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CrlCheckerTest {

    private static final String CRL_URL = "http://crl.example.com/ca.crl";
    private static final Instant NOW = Instant.parse("2024-01-01T12:00:00Z");
    private static final Instant VALID_FROM = NOW.minus(Duration.ofDays(30));
    private static final Instant VALID_TO = NOW.plus(Duration.ofDays(30));

    private final Clock clock = Clock.fixed(NOW, UTC);
    private final RevocationPolicy.Enabled policy = RevocationPolicy.MOST_STRICT;

    private final GeneratedPki.Ca ca = GeneratedPki.selfSignedCa("Test CA", VALID_FROM, VALID_TO);
    private final X509Certificate leaf = GeneratedPki.issueCertificate(ca, "Leaf", VALID_FROM, VALID_TO, 100, CRL_URL);
    private final X509Certificate leafWithoutCdp = GeneratedPki.issueCertificate(ca, "Leaf without CDP", VALID_FROM, VALID_TO, 101);

    @Mock
    private CloseableHttpClient httpClient;

    private X509CRL validCrl(BigInteger... revoked) {
        return ca.crl(NOW.minus(Duration.ofHours(1)), NOW.plus(Duration.ofHours(23)), revoked);
    }

    private Optional<CertStatus> check(X509Certificate certificate, List<X509CRL> staticCrls) {
        return new CrlChecker(staticCrls, httpClient, clock).check(new TrustedCertificateAndIssuer(certificate, ca.certificate), policy);
    }

    private void serveFromCdp(X509CRL crl) throws Exception {
        when(httpClient.execute(any(ClassicHttpRequest.class), Mockito.<HttpClientResponseHandler<byte[]>>any())).thenReturn(crl.getEncoded());
    }

    @BeforeEach
    void ensureProviderIsRegistered() {
        DigipostSecurity.ensureSecurityProvider();
    }

    @Test
    void noRevocationInformationGivesNoAnswer() {
        assertEquals(Optional.empty(), check(leafWithoutCdp, emptyList()));
    }

    @Test
    void staticCrlFromTheIssuerCountsAsRevocationInformationEvenWithoutCdp() {
        assertEquals(Optional.of(OK), check(leafWithoutCdp, asList(validCrl())));
        assertEquals(Optional.of(REVOKED), check(leafWithoutCdp, asList(validCrl(leafWithoutCdp.getSerialNumber()))));
    }

    @Test
    void staticCrlIsUsedBeforeCdp() throws Exception {
        assertEquals(Optional.of(OK), check(leaf, asList(validCrl())));
        verify(httpClient, never()).execute(any(ClassicHttpRequest.class), Mockito.<HttpClientResponseHandler<byte[]>>any());
    }

    @Test
    void crlFromCdpIsUsed() throws Exception {
        serveFromCdp(validCrl());
        assertEquals(Optional.of(OK), check(leaf, emptyList()));

        serveFromCdp(validCrl(leaf.getSerialNumber()));
        assertEquals(Optional.of(REVOKED), new CrlChecker(emptyList(), httpClient, clock)
                .check(new TrustedCertificateAndIssuer(leaf, ca.certificate), policy));
    }

    @Test
    void staticCrlWhichIsNotCurrentFallsBackToCdp() throws Exception {
        X509CRL expired = ca.crl(NOW.minus(Duration.ofDays(3)), NOW.minus(Duration.ofDays(2)));
        serveFromCdp(validCrl());
        assertEquals(Optional.of(OK), check(leaf, asList(expired)));
    }

    @Test
    void crlWithoutNextUpdateIsCurrentOnlyForTheMaxAge() throws Exception {
        assertEquals(Optional.of(OK), check(leafWithoutCdp, asList(ca.crl(NOW.minus(Duration.ofHours(7)), null))));
        assertEquals(Optional.of(UNDECIDED), check(leafWithoutCdp, asList(ca.crl(NOW.minus(Duration.ofHours(9)), null))));
    }

    @Test
    void crlWhichCannotBeDownloadedIsUndecided() throws Exception {
        when(httpClient.execute(any(ClassicHttpRequest.class), Mockito.<HttpClientResponseHandler<byte[]>>any())).thenThrow(new SocketTimeoutException("timed out"));
        assertEquals(Optional.of(UNDECIDED), check(leaf, emptyList()));
    }

    @Test
    void crlWithInvalidSignatureIsIgnored() throws Exception {
        X509CRL signedByAnotherKeyWithTheSameName = GeneratedPki.selfSignedCa("Test CA", VALID_FROM, VALID_TO)
                .crl(NOW.minus(Duration.ofHours(1)), NOW.plus(Duration.ofHours(23)));
        assertEquals(Optional.of(UNDECIDED), check(leafWithoutCdp, asList(signedByAnotherKeyWithTheSameName)));
    }

    @Test
    void revokedStatusIsNotDecidedByAForgedCrl() throws Exception {
        X509CRL forged = GeneratedPki.selfSignedCa("Test CA", VALID_FROM, VALID_TO)
                .crl(NOW.minus(Duration.ofHours(1)), NOW.plus(Duration.ofHours(23)), leafWithoutCdp.getSerialNumber());
        assertEquals(Optional.of(UNDECIDED), check(leafWithoutCdp, asList(forged)));
    }

    @Test
    void cRLSignIsRequiredForCrlFromCdpButToleratedForStaticCrl() throws Exception {
        GeneratedPki.Ca caWithoutCrlSign = GeneratedPki.selfSignedCaWithoutCrlSign("Digipost Root CA", VALID_FROM, VALID_TO);
        X509Certificate certificate = GeneratedPki.issueCertificate(caWithoutCrlSign, "Leaf", VALID_FROM, VALID_TO, 5, CRL_URL);
        X509CRL crl = caWithoutCrlSign.crl(NOW.minus(Duration.ofHours(1)), NOW.plus(Duration.ofHours(23)));
        TrustedCertificateAndIssuer certificateAndIssuer = new TrustedCertificateAndIssuer(certificate, caWithoutCrlSign.certificate);

        assertEquals(Optional.of(OK), new CrlChecker(asList(crl), httpClient, clock).check(certificateAndIssuer, policy));

        serveFromCdp(crl);
        assertEquals(Optional.of(UNDECIDED), new CrlChecker(emptyList(), httpClient, clock).check(certificateAndIssuer, policy));
    }

    @Test
    void downloadedCrlIsReusedWhileItIsCurrent() throws Exception {
        serveFromCdp(validCrl());
        CrlChecker checker = new CrlChecker(emptyList(), httpClient, clock);
        TrustedCertificateAndIssuer certificateAndIssuer = new TrustedCertificateAndIssuer(leaf, ca.certificate);
        checker.check(certificateAndIssuer, policy);
        checker.check(certificateAndIssuer, policy);
        Mockito.verify(httpClient, Mockito.times(1)).execute(any(ClassicHttpRequest.class), Mockito.<HttpClientResponseHandler<byte[]>>any());
    }

    @Test
    void failedDownloadIsNotRetriedImmediately() throws Exception {
        when(httpClient.execute(any(ClassicHttpRequest.class), Mockito.<HttpClientResponseHandler<byte[]>>any())).thenThrow(new SocketTimeoutException("timed out"));
        CrlChecker checker = new CrlChecker(emptyList(), httpClient, clock);
        TrustedCertificateAndIssuer certificateAndIssuer = new TrustedCertificateAndIssuer(leaf, ca.certificate);

        assertEquals(Optional.of(UNDECIDED), checker.check(certificateAndIssuer, policy));
        assertEquals(Optional.of(UNDECIDED), checker.check(certificateAndIssuer, policy));
        Mockito.verify(httpClient, Mockito.times(1)).execute(any(ClassicHttpRequest.class), Mockito.<HttpClientResponseHandler<byte[]>>any());
    }

    private X509CRL crlWithIssuingDistributionPoint(IssuingDistributionPoint idp, BigInteger... revoked) {
        return ca.crlWithCriticalExtension(NOW.minus(Duration.ofHours(1)), NOW.plus(Duration.ofHours(23)), Extension.issuingDistributionPoint, idp, revoked);
    }

    private static IssuingDistributionPoint idp(boolean onlyUser, boolean onlyCa) {
        return new IssuingDistributionPoint(null, onlyUser, onlyCa, null, false, false);
    }

    @Test
    void crlWhichOnlyCoversCaCertificatesDoesNotCoverALeaf() {
        assertEquals(Optional.of(UNDECIDED), check(leafWithoutCdp, asList(crlWithIssuingDistributionPoint(idp(false, true)))));
        assertEquals(Optional.of(OK), check(leafWithoutCdp, asList(crlWithIssuingDistributionPoint(idp(true, false)))));
    }

    @Test
    void crlWhichOnlyCoversUserCertificatesDoesNotCoverACa() {
        GeneratedPki.Ca intermediate = GeneratedPki.issueIntermediateCa(ca, "Intermediate", VALID_FROM, VALID_TO, 10);
        TrustedCertificateAndIssuer certificateAndIssuer = new TrustedCertificateAndIssuer(intermediate.certificate, ca.certificate);

        assertEquals(Optional.of(UNDECIDED), new CrlChecker(asList(crlWithIssuingDistributionPoint(idp(true, false))), httpClient, clock).check(certificateAndIssuer, policy));
        assertEquals(Optional.of(OK), new CrlChecker(asList(crlWithIssuingDistributionPoint(idp(false, true))), httpClient, clock).check(certificateAndIssuer, policy));
    }

    @Test
    void partitionedCrlOnlyCoversCertificatesWithThatDistributionPoint() {
        IssuingDistributionPoint forTheCertificatesCdp = new IssuingDistributionPoint(
                new DistributionPointName(new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, CRL_URL))), false, false, null, false, false);
        IssuingDistributionPoint forAnotherCdp = new IssuingDistributionPoint(
                new DistributionPointName(new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, "http://crl.example.com/other.crl"))), false, false, null, false, false);

        assertEquals(Optional.of(OK), check(leaf, asList(crlWithIssuingDistributionPoint(forTheCertificatesCdp))));
        assertEquals(Optional.of(UNDECIDED), check(leaf, asList(crlWithIssuingDistributionPoint(forAnotherCdp))));
    }

    @Test
    void crlWithUnsupportedCriticalExtensionIsIgnored() {
        X509CRL crl = ca.crlWithCriticalExtension(NOW.minus(Duration.ofHours(1)), NOW.plus(Duration.ofHours(23)), new ASN1ObjectIdentifier("1.2.3.4"), DERNull.INSTANCE);
        assertEquals(Optional.of(UNDECIDED), check(leafWithoutCdp, asList(crl)));
    }

    @Test
    void outdatedDownloadedCrlIsNotDownloadedAgainImmediatelyButStillTellsWhatIsRevoked() throws Exception {
        serveFromCdp(ca.crl(NOW.minus(Duration.ofDays(3)), NOW.minus(Duration.ofDays(2)), leaf.getSerialNumber()));
        CrlChecker checker = new CrlChecker(emptyList(), httpClient, clock);

        assertEquals(Optional.of(REVOKED), checker.check(new TrustedCertificateAndIssuer(leaf, ca.certificate), policy));
        assertEquals(Optional.of(UNDECIDED), checker.check(new TrustedCertificateAndIssuer(
                GeneratedPki.issueCertificate(ca, "Other leaf", VALID_FROM, VALID_TO, 102, CRL_URL), ca.certificate), policy));
        Mockito.verify(httpClient, Mockito.times(1)).execute(any(ClassicHttpRequest.class), Mockito.<HttpClientResponseHandler<byte[]>>any());
    }
}
