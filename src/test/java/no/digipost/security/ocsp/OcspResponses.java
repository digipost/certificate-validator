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
package no.digipost.security.ocsp;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;

import static no.digipost.DiggBase.nonNull;
import static no.digipost.DiggExceptions.asUnchecked;
import static org.apache.commons.io.IOUtils.toByteArray;

public final class OcspResponses {

    public static final byte[] OK_OLD;
    public static final byte[] UNKNOWN;
    public static final byte[] REVOKED;
    public static final byte[] OK_SEID2_BUYPASS;

    static {
        try {
            OK_OLD = toByteArray(nonNull("/ocsp/ok.response", OcspResponses.class::getResourceAsStream));
            UNKNOWN = toByteArray(nonNull("/ocsp/unknown.response", OcspResponses.class::getResourceAsStream));
            REVOKED = toByteArray(nonNull("/ocsp/revoked.response", OcspResponses.class::getResourceAsStream));

            OK_SEID2_BUYPASS = toByteArray(nonNull("/ocsp/ok_seid2_buypass.response", OcspResponses.class::getResourceAsStream));
        } catch (IOException e) {
            throw asUnchecked(e);
        }
    }

    public static InputStream ok() {
        return new ByteArrayInputStream(OK_OLD);
    }

    public static InputStream okSeid2Buypass() {
        return new ByteArrayInputStream(OK_SEID2_BUYPASS);
    }

    public static InputStream unknown() {
        return new ByteArrayInputStream(UNKNOWN);
    }

    public static InputStream revoked() {
        return new ByteArrayInputStream(REVOKED);
    }

    private static final KeyPair UNTRUSTED_SIGNING_KEY = newKeyPair();

    public static KeyPair newKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw asUnchecked(e);
        }
    }

    public static byte[] create(X509Certificate issuer, BigInteger serialNumber, CertificateStatus status, Instant thisUpdate, Instant nextUpdate) {
        return create(issuer, serialNumber, status, thisUpdate, nextUpdate, UNTRUSTED_SIGNING_KEY, null);
    }

    public static byte[] create(X509Certificate issuer, BigInteger serialNumber, CertificateStatus status, Instant thisUpdate, Instant nextUpdate, KeyPair signingKey, X509Certificate signingCertificate) {
        try {
            BasicOCSPRespBuilder builder = new BasicOCSPRespBuilder(new RespID(new X500Name("CN=Test OCSP Responder")));
            if (issuer != null) {
                CertificateID certificateId = new CertificateID(new Sha1Calculator(), new JcaX509CertificateHolder(issuer), serialNumber);
                builder.addResponse(certificateId, status, Date.from(thisUpdate), nextUpdate != null ? Date.from(nextUpdate) : null, null);
            }
            X509CertificateHolder[] chain = signingCertificate != null ? new X509CertificateHolder[] {new JcaX509CertificateHolder(signingCertificate)} : null;
            return new OCSPRespBuilder()
                    .build(OCSPRespBuilder.SUCCESSFUL, builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(signingKey.getPrivate()), chain, Date.from(thisUpdate)))
                    .getEncoded();
        } catch (Exception e) {
            throw asUnchecked(e);
        }
    }

    public static byte[] createWithoutAnyCertificateStatus(Instant producedAt) {
        return create(null, null, null, producedAt, null);
    }

    private OcspResponses() {}

}
