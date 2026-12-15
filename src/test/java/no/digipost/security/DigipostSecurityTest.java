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
package no.digipost.security;

import no.digipost.security.cert.GeneratedPki;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Principal;
import java.security.cert.CertPath;
import java.security.cert.Certificate;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.stream.Stream;

import static java.util.stream.Collectors.toList;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.any;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class DigipostSecurityTest {

    @Test
    void readOneCertificate() {
        X509Certificate digipostCert = DigipostSecurity.readCertificate("digipost.no-certchain.pem");
        Principal subject = digipostCert.getSubjectDN();
        assertThat(subject.getName(), containsString("POSTEN NORGE AS"));
    }

    @Test
    void readAChainOfCertificatesFromOnePem() {
        Stream<String> certs = DigipostSecurity.readCertificates("digipost.no-certchain.pem").map(c -> c.getSubjectDN().getName());
        assertThat(certs.collect(toList()), contains(containsString("POSTEN NORGE AS"), any(String.class), containsString("VeriSign")));
    }

    @Test
    void describeCertPathAndCertificateAreNullSafe() {
        DigipostSecurity.describe((CertPath) null);
        DigipostSecurity.describe((Certificate) null);
    }

    @Test
    void failFastCastingOfX509Certificate() {
        assertThrows(IllegalCertificateType.class, () -> DigipostSecurity.requireX509(mock(Certificate.class)));
    }

    @Test
    void readCrlInDerAndPemFormat(@TempDir Path dir) throws Exception {
        Instant now = Instant.parse("2024-01-01T00:00:00Z");
        GeneratedPki.Ca ca = GeneratedPki.selfSignedCa("Test CA", now.minusSeconds(3600), now.plusSeconds(3600));
        X509CRL crl = ca.crl(now, now.plusSeconds(60), BigInteger.TEN);
        byte[] der = crl.getEncoded();
        String pem = "-----BEGIN X509 CRL-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der) + "\n-----END X509 CRL-----\n";
        Path file = Files.write(dir.resolve("test.crl.pem"), pem.getBytes());

        assertEquals(crl, DigipostSecurity.readCrl(der));
        assertEquals(crl, DigipostSecurity.readCrl(new ByteArrayInputStream(der)));
        assertEquals(crl, DigipostSecurity.readCrl(file));
        assertTrue(DigipostSecurity.readCrl(file).getRevokedCertificate(BigInteger.TEN) != null);
    }

    @Test
    void readCrlFailsOnGarbage() {
        assertThrows(DigipostSecurityException.class, () -> DigipostSecurity.readCrl(new byte[] {1, 2, 3}));
    }
}
