package io.seswar.warrant.node.enroll;

import io.seswar.warrant.node.NodePeer;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.regex.Pattern;

/**
 * 노드 인증서를 서명하는 사내 CA — {@code deploy/pki/pki.sh node} 가 맥에서 하던 일을 서버가 한다.
 * 만드는 인증서도 같다: {@code O=Session Warrant, CN=<hostname>}, clientAuth, SAN DNS:<hostname>, 기본 825일.
 *
 * <p>키 파일이 없으면 꺼진다({@link #enabled()}) — mtls 프로필이 아니거나, CA 키를 서버에 두지 않기로 한 경우다.
 */
@Slf4j
@Component
public class NodeCa {

    /** pki.sh 와 같은 규칙. CN 이 그대로 노드가 NodeHello 로 말할 hostname 이다. */
    static final Pattern HOSTNAME = Pattern.compile("^[A-Za-z0-9._-]{1,253}$");

    private static final SecureRandom RANDOM = new SecureRandom();

    private final X509Certificate certificate;
    private final PrivateKey key;
    private final Duration validity;
    private final Clock clock;

    public NodeCa(@Value("${warrant.node-ca.certificate:}") String certPath,
                  @Value("${warrant.node-ca.private-key:}") String keyPath,
                  @Value("${warrant.node-join.cert-validity:P825D}") Duration validity,
                  Clock clock) {
        this.validity = validity;
        this.clock = clock;
        if (certPath.isBlank() || keyPath.isBlank() || !Files.exists(Path.of(keyPath))) {
            this.certificate = null;
            this.key = null;
            return;
        }
        try {
            this.certificate = readCertificate(Path.of(certPath));
            this.key = readKey(Path.of(keyPath));
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("node CA " + certPath + " / " + keyPath, e);
        }
        log.info("node enrollment on: CA {} pin {}", certificate.getSubjectX500Principal(), pin());
    }

    public boolean enabled() {
        return key != null;
    }

    public X509Certificate certificate() {
        return certificate;
    }

    /** 토큰과 함께 사람에게 건네는 CA 지문. 노드는 GetCa 응답을 이것과 대조한 뒤에만 토큰을 보낸다. */
    public String pin() {
        try {
            return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** CSR 의 CN. 서명 전에 토큰의 hostname 제한과 대조하려고 따로 꺼낸다. */
    static String commonName(PKCS10CertificationRequest csr) {
        RDN[] cn = csr.getSubject().getRDNs(BCStyle.CN);
        if (cn.length != 1) {
            throw new IllegalArgumentException("CSR 에 CN 이 하나 있어야 한다");
        }
        String host = IETFUtils.valueToString(cn[0].getFirst().getValue());
        if (!HOSTNAME.matcher(host).matches()) {
            throw new IllegalArgumentException("CN 이 호스트 이름이 아니다: " + host);
        }
        return host;
    }

    static PKCS10CertificationRequest parse(byte[] der) {
        try {
            return new PKCS10CertificationRequest(der);
        } catch (IOException | RuntimeException e) {
            throw new IllegalArgumentException("CSR 을 읽지 못했다", e);
        }
    }

    /**
     * Called by NodeEnrollmentService.join after the token checks out. The CSR must be self-signed (the node holds
     * the key) and carry an EC key; the subject is rebuilt from the CN, so nothing else in the CSR reaches the cert.
     */
    X509Certificate sign(PKCS10CertificationRequest csr) {
        if (!enabled()) {
            throw new IllegalStateException("node enrollment is off: no CA key");
        }
        String host = commonName(csr);
        try {
            if (!csr.isSignatureValid(new JcaContentVerifierProviderBuilder().build(csr.getSubjectPublicKeyInfo()))) {
                throw new IllegalArgumentException("CSR 서명이 맞지 않는다");
            }
            PublicKey pub = new JcaPKCS10CertificationRequest(csr).getPublicKey();
            if (!(pub instanceof ECPublicKey)) {
                throw new IllegalArgumentException("노드 키는 EC 여야 한다: " + pub.getAlgorithm());
            }
            Instant now = clock.instant();
            X500Name subject = new X500NameBuilder(BCStyle.INSTANCE)
                    .addRDN(BCStyle.O, "Session Warrant").addRDN(BCStyle.CN, host).build();
            X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(certificate, new BigInteger(127, RANDOM),
                    Date.from(now.minus(Duration.ofMinutes(5))), Date.from(now.plus(validity)), subject, pub);
            JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
            b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth));
            b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.dNSName, host)));
            b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(pub));
            b.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(certificate));
            String alg = "RSA".equals(key.getAlgorithm()) ? "SHA256withRSA" : "SHA256withECDSA";
            return new JcaX509CertificateConverter().getCertificate(b.build(new JcaContentSignerBuilder(alg).build(key)));
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("cannot sign node certificate for " + host, e);
        }
    }

    static String fingerprint(X509Certificate cert) {
        return NodePeer.of(cert).identity();
    }

    private static X509Certificate readCertificate(Path p) throws IOException, GeneralSecurityException {
        try (InputStream in = Files.newInputStream(p)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    // pki.sh writes the CA key with openssl genpkey: PKCS#8 PEM ("BEGIN PRIVATE KEY").
    private static PrivateKey readKey(Path p) throws IOException, GeneralSecurityException {
        String pem = Files.readString(p, StandardCharsets.US_ASCII);
        if (!pem.contains("BEGIN PRIVATE KEY")) {
            throw new GeneralSecurityException("CA key must be PKCS#8 PEM (BEGIN PRIVATE KEY): " + p);
        }
        byte[] der = Base64.getMimeDecoder().decode(pem.replaceAll("-----[A-Z ]+-----", ""));
        for (String alg : new String[]{"EC", "RSA"}) {
            try {
                return KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (GeneralSecurityException ignored) {
                // try the next algorithm
            }
        }
        throw new GeneralSecurityException("CA key is neither EC nor RSA: " + p);
    }
}
