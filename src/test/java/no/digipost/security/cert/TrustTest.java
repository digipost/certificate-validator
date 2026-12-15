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

import nl.jqno.equalsverifier.EqualsVerifier;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import javax.security.auth.x500.X500Principal;

import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.cert.CertPath;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.Collections;
import java.util.Set;

import static java.time.ZoneOffset.UTC;
import static java.util.stream.Collectors.toSet;
import static no.digipost.security.cert.CertificatesForTesting.BUYPASS_SEID_2_CERT;
import static no.digipost.security.cert.ProdEnvCertificates.buypassClass3CaG2HardToken;
import static no.digipost.security.cert.ProdEnvCertificates.buypassClass3CaG2SoftToken;
import static no.digipost.security.cert.ProdEnvCertificates.buypassClass3RootCaG2HardToken;
import static no.digipost.security.cert.ProdEnvCertificates.buypassClass3RootCaG2SoftToken;
import static no.digipost.security.cert.ProdEnvCertificates.commfidesG3LegalPersonCa;
import static no.digipost.security.cert.ProdEnvCertificates.commfidesG3RootCa;
import static no.digipost.security.cert.ProdEnvCertificates.digipostRootCa;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.aMapWithSize;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasEntry;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static uk.co.probablyfine.matchers.Java8Matchers.where;
import static uk.co.probablyfine.matchers.Java8Matchers.whereNot;

class TrustTest {

    private static final Clock clockSetWhenCertificatesAreValid = Clock.fixed(LocalDateTime.of(2021, 8, 24, 12, 5).toInstant(UTC), UTC);
    private static final TrustFactory trustFactory = new TrustFactory(clockSetWhenCertificatesAreValid);

    private final Trust trust = trustFactory.seid2.buypassAndCommfidesEnterpriseCertificates();


    @Test
    void detects_trust_achors_and_intermediate_certificates() {
        assertThat(trust, where(Trust::getTrustAnchorCertificates, containsInAnyOrder(
                buypassClass3RootCaG2SoftToken(), buypassClass3RootCaG2HardToken(), commfidesG3RootCa())));
        assertAll("intermediate certs",
                () -> assertThat(trust, where(Trust::getTrustedIntermediateCertificates, hasEntry(is(buypassClass3CaG2SoftToken().getSubjectX500Principal()), contains(buypassClass3CaG2SoftToken())))),
                () -> assertThat(trust, where(Trust::getTrustedIntermediateCertificates, hasEntry(is(commfidesG3LegalPersonCa().getSubjectX500Principal()), contains(commfidesG3LegalPersonCa())))),
                () -> assertThat(trust, where(Trust::getTrustedIntermediateCertificates, aMapWithSize(3)))
                );
    }

    @Test
    void must_contain_trust_anchors_for_intermediate_certificates() {
        MissingTrustAnchorException missingAnchorsForAll =
                assertThrows(MissingTrustAnchorException.class, () -> Trust.in(clockSetWhenCertificatesAreValid, buypassClass3CaG2SoftToken(), commfidesG3LegalPersonCa()));
        assertThat(missingAnchorsForAll.getCertificates(), containsInAnyOrder(buypassClass3CaG2SoftToken(), commfidesG3LegalPersonCa()));


        MissingTrustAnchorException missingBuypassRoot =
                assertThrows(MissingTrustAnchorException.class, () -> Trust.in(clockSetWhenCertificatesAreValid, commfidesG3RootCa(), buypassClass3CaG2SoftToken(), commfidesG3LegalPersonCa()));
        assertThat(missingBuypassRoot.getCertificates(), contains(buypassClass3CaG2SoftToken()));
    }



    @Test
    void returns_only_trust_anchors_when_no_intermediates_match_the_principal() {
        X500Principal randomUnknownPrincipal = digipostRootCa().getSubjectX500Principal();
        Set<X509Certificate> allCerts = trust.getTrustAnchorsAndAnyIntermediateCertificatesFor(randomUnknownPrincipal).collect(toSet());
        assertThat(allCerts, containsInAnyOrder(buypassClass3RootCaG2SoftToken(), buypassClass3RootCaG2HardToken(), commfidesG3RootCa()));
    }

    @Test
    void returns_trust_anchors_and_trusted_intermediate_certificates() {
        X500Principal buypassCertificateIssuer = buypassClass3CaG2SoftToken().getSubjectX500Principal();
        Set<X509Certificate> allCerts = trust.getTrustAnchorsAndAnyIntermediateCertificatesFor(buypassCertificateIssuer).collect(toSet());
        assertThat(allCerts, containsInAnyOrder(buypassClass3RootCaG2SoftToken(), buypassClass3RootCaG2HardToken(), commfidesG3RootCa(), buypassClass3CaG2SoftToken()));
    }


    @Test
    void builds_keystore_with_trust_anchor_certificates() throws KeyStoreException {
        Collection<X509Certificate> certificates = trust.getTrustAnchorCertificates();
        assertThat(certificates, hasSize(greaterThan(0)));

        KeyStore keystore = trust.getTrustAnchorsKeyStore();

        assertThat(keystore.aliases(), where(Collections::list, hasSize(certificates.size())));
        for (String alias : Collections.list(keystore.aliases())) {
            assertTrue(keystore.isCertificateEntry(alias));
        }
    }

    @Test
    void convert_to_keystore() throws KeyStoreException {
        Trust trust = Trust.in(clockSetWhenCertificatesAreValid, buypassClass3RootCaG2HardToken(), buypassClass3CaG2HardToken(), commfidesG3RootCa(), commfidesG3LegalPersonCa());
        KeyStore keyStore = trust.asKeyStore();
        assertThat(keyStore.aliases(), where(Collections::list, hasSize(4)));
        assertThat(trust.getTrustAnchorsKeyStore().aliases(), where(Collections::list, hasSize(2)));

        for (String alias : Collections.list(keyStore.aliases())) {
            assertTrue(keyStore.isCertificateEntry(alias));
        }
    }


    @Test
    void resolve_cert_path_from_seid2_certificate() {
        Clock clockForValidSeid2Certs = Clock.fixed(LocalDateTime.of(2021, 8, 24, 12, 5).toInstant(UTC), UTC);
        ReviewedCertPath certPath = new TrustFactory(clockForValidSeid2Certs).seid2.buypassTestEnterpriseCertificates().resolveCertPath(BUYPASS_SEID_2_CERT);
        assertThat(certPath, where(ReviewedCertPath::isTrusted));
        assertThat(certPath.getPath(), where(CertPath::getCertificates, hasSize(2)));
    }


    @Test
    void cert_path_of_qa_certificate_is_not_trusted_in_production() {
        ReviewedCertPath reviewedPath = trust.resolveCertPath(BUYPASS_SEID_2_CERT);

        assertThat(reviewedPath, whereNot(ReviewedCertPath::isTrusted));
        Exception thrown = assertThrows(Exception.class, reviewedPath::getPath);
        assertThat(thrown, where(Exception::getMessage, containsString("unable to find valid certification path")));
    }

    @Test
    void trust_anchored_in_a_trust_store_makes_every_trusted_certificate_entry_an_anchor() throws Exception {
        Instant now = Instant.parse("2024-01-01T00:00:00Z");
        Clock clock = Clock.fixed(now, UTC);
        GeneratedPki.Ca root = GeneratedPki.selfSignedCa("Root", now.minusSeconds(3600), now.plusSeconds(3600));
        GeneratedPki.Ca intermediate = GeneratedPki.issueIntermediateCa(root, "Intermediate", now.minusSeconds(3600), now.plusSeconds(3600), 2);
        X509Certificate leaf = GeneratedPki.issueCertificate(intermediate, "Leaf", now.minusSeconds(3600), now.plusSeconds(3600), 3);

        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(null, null);
        trustStore.setCertificateEntry("intermediate", intermediate.certificate);
        trustStore.setKeyEntry("private-key", root.keyPair.getPrivate(), new char[0], new X509Certificate[] { root.certificate });

        Trust anchoredTrust = Trust.anchoredIn(clock, trustStore);

        assertAll(
                () -> assertThat(anchoredTrust.getTrustAnchorCertificates(), contains(intermediate.certificate)),
                () -> assertThat(anchoredTrust.getTrustedIntermediateCertificates(), aMapWithSize(0)),
                () -> assertTrue(anchoredTrust.resolveCertPath(leaf).isTrusted()));
    }

    @Test
    void trust_equality() {
        EqualsVerifier.forClass(Trust.class)
            .withPrefabValues(X509Certificate.class, buypassClass3RootCaG2SoftToken(), commfidesG3RootCa())
            .withPrefabValues(X500Principal.class, buypassClass3RootCaG2SoftToken().getSubjectX500Principal(), commfidesG3LegalPersonCa().getSubjectX500Principal())
            .verify();
    }


    @Nested
    class Merging {

        @Test
        void trusts_with_different_clocks_is_not_possible() {
            Trust trust1 = Trust.in(Clock.fixed(Instant.ofEpochSecond(1_234_567), UTC));
            Trust trust2 = Trust.in(Clock.fixed(Instant.ofEpochSecond(9_000_000), UTC));
            assertThrows(NonMatchingClocksException.class, () -> Trust.merge(trust1, trust2));
        }

        @Test
        void trusts_with_no_overlapping_certificates() {
            Trust buypassTrust = trustFactory.seid2.buypassEnterpriseCertificates();
            Trust commfidesTrust = trustFactory.seid2.commfidesEnterpriseCertificates();
            Trust merged = Trust.merge(buypassTrust, commfidesTrust);
            assertThat(merged, equalTo(Trust.in(clockSetWhenCertificatesAreValid,
                    buypassClass3RootCaG2SoftToken(), buypassClass3CaG2SoftToken(), buypassClass3RootCaG2HardToken(), buypassClass3CaG2HardToken(),
                    commfidesG3RootCa(), commfidesG3LegalPersonCa())));
        }

        @Test
        void trusts_with_some_overlapping_certificates() {
            Trust buypassAndCommfidesRootTrust = Trust.in(clockSetWhenCertificatesAreValid,
                    buypassClass3RootCaG2SoftToken(), buypassClass3CaG2SoftToken(), buypassClass3RootCaG2HardToken(), buypassClass3CaG2HardToken(), commfidesG3RootCa());
            Trust commfidesTrust = Trust.in(clockSetWhenCertificatesAreValid, commfidesG3RootCa(), commfidesG3LegalPersonCa());
            Trust merged = Trust.merge(buypassAndCommfidesRootTrust, commfidesTrust);
            assertThat(merged, equalTo(trust));
        }

    }

}
