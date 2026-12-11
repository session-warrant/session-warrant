package io.seswar.warrant.node.enroll;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import com.google.protobuf.ByteString;
import io.grpc.Grpc;
import io.grpc.ManagedChannel;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.TlsChannelCredentials;
import io.grpc.stub.StreamObserver;
import io.seswar.warrant.identity.Subject;
import io.seswar.warrant.identity.SubjectRepository;
import io.seswar.warrant.node.NodeRepository;
import io.seswar.warrant.proto.AgentProtos.AuditAck;
import io.seswar.warrant.proto.AgentProtos.AuditBatch;
import io.seswar.warrant.proto.AgentProtos.GetCaRequest;
import io.seswar.warrant.proto.AgentProtos.JoinRequest;
import io.seswar.warrant.proto.AgentProtos.JoinResponse;
import io.seswar.warrant.proto.AgentProtos.NodeHello;
import io.seswar.warrant.proto.AuditIngestServiceGrpc;
import io.seswar.warrant.proto.NodeEnrollmentServiceGrpc;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.grpc.test.autoconfigure.LocalGrpcServerPort;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 노드 등록: 승인자가 토큰을 발급하고, 인증서 없는 노드가 토큰 + CSR 로 노드 인증서를 받아 그걸로 붙는다.
// 시험 CA 는 여기서 만든다 — src/test/resources/mtls 에는 CA 키가 없다.
@SpringBootTest(properties = "spring.grpc.server.port=0")
@AutoConfigureMockMvc
@ActiveProfiles({"dev", "mtls"})
@Testcontainers
class NodeJoinTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18");

    static final String OPS = "ops@test", PW = "pw";
    static Path dir;
    static X509Certificate caCert;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        dir = Files.createTempDirectory("join");
        KeyPair ca = ec();
        X500Name caName = name("Test node CA");
        var cb = new JcaX509v3CertificateBuilder(caName, BigInteger.ONE, Date.from(Instant.now().minusSeconds(60)),
                Date.from(Instant.now().plusSeconds(86400)), caName, ca.getPublic());
        cb.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        cb.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        caCert = cert(cb, ca);
        KeyPair srv = ec();
        var sb = new JcaX509v3CertificateBuilder(caName, BigInteger.TWO, Date.from(Instant.now().minusSeconds(60)),
                Date.from(Instant.now().plusSeconds(86400)), name("server"), srv.getPublic());
        sb.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.dNSName, "localhost")));
        X509Certificate srvCert = cert(sb, ca);

        Files.writeString(dir.resolve("ca.pem"), pem("CERTIFICATE", caCert.getEncoded()));
        Files.writeString(dir.resolve("ca.key"), pem("PRIVATE KEY", ca.getPrivate().getEncoded()));
        Files.writeString(dir.resolve("server.pem"), pem("CERTIFICATE", srvCert.getEncoded()));
        Files.writeString(dir.resolve("server.key"), pem("PRIVATE KEY", srv.getPrivate().getEncoded()));

        String sk = Files.createTempDirectory("sk").resolve("signing.key").toString();
        r.add("warrant.signing.key-path", () -> sk);
        r.add("warrant.dev.accounts[0].email", () -> OPS);
        r.add("warrant.dev.accounts[0].password", () -> "{noop}" + PW);
        r.add("spring.ssl.bundle.pem.node-grpc.keystore.certificate", () -> "file:" + dir.resolve("server.pem"));
        r.add("spring.ssl.bundle.pem.node-grpc.keystore.private-key", () -> "file:" + dir.resolve("server.key"));
        r.add("spring.ssl.bundle.pem.node-grpc.truststore.certificate", () -> "file:" + dir.resolve("ca.pem"));
        r.add("warrant.node-ca.certificate", () -> dir.resolve("ca.pem").toString());
        r.add("warrant.node-ca.private-key", () -> dir.resolve("ca.key").toString());
    }

    @LocalGrpcServerPort int port;
    @Autowired MockMvc mvc;
    @Autowired NodeRepository nodes;
    @Autowired JdbcTemplate jdbc;
    @Autowired SubjectRepository subjects;
    final JsonMapper json = new JsonMapper();
    final List<ManagedChannel> channels = new ArrayList<>();

    // The issuer is recorded on the token, so the login needs a subject row.
    @BeforeEach
    void seed() {
        if (subjects.findByPrincipal(OPS).isEmpty()) {
            subjects.saveAndFlush(Subject.of("oidc|" + OPS, OPS, "ops", List.of()));
        }
    }

    @AfterEach
    void close() {
        channels.forEach(ManagedChannel::shutdownNow);
    }

    // ── 시험 도구 ──

    static KeyPair ec() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    static X500Name name(String cn) {
        return new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.O, "Session Warrant").addRDN(BCStyle.CN, cn).build();
    }

    static X509Certificate cert(JcaX509v3CertificateBuilder b, KeyPair signer) throws Exception {
        return new JcaX509CertificateConverter().getCertificate(b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(signer.getPrivate())));
    }

    static String pem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der) + "\n-----END " + type + "-----\n";
    }

    static byte[] csr(String cn, KeyPair key) throws Exception {
        return new JcaPKCS10CertificationRequestBuilder(name(cn), key.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA").build(key.getPrivate())).getEncoded();
    }

    // What the node does before it has a certificate: TLS trusting the CA, no client certificate.
    ManagedChannel anonymous() throws Exception {
        var creds = TlsChannelCredentials.newBuilder().trustManager(dir.resolve("ca.pem").toFile()).build();
        ManagedChannel ch = Grpc.newChannelBuilderForAddress("localhost", port, creds).build();
        channels.add(ch);
        return ch;
    }

    ManagedChannel withCertificate(X509Certificate cert, KeyPair key) throws Exception {
        var creds = TlsChannelCredentials.newBuilder().trustManager(dir.resolve("ca.pem").toFile())
                .keyManager(new ByteArrayInputStream(pem("CERTIFICATE", cert.getEncoded()).getBytes(StandardCharsets.US_ASCII)),
                        new ByteArrayInputStream(pem("PRIVATE KEY", key.getPrivate().getEncoded()).getBytes(StandardCharsets.US_ASCII)))
                .build();
        ManagedChannel ch = Grpc.newChannelBuilderForAddress("localhost", port, creds).build();
        channels.add(ch);
        return ch;
    }

    JsonNode issue(String body) throws Exception {
        String res = mvc.perform(post("/api/nodes/join-tokens").with(httpBasic(OPS, PW))
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        return json.readTree(res);
    }

    JoinResponse join(String token, byte[] csr) throws Exception {
        return NodeEnrollmentServiceGrpc.newBlockingStub(anonymous()).withDeadlineAfter(10, TimeUnit.SECONDS)
                .join(JoinRequest.newBuilder().setToken(token).setCsrDer(ByteString.copyFrom(csr)).build());
    }

    static X509Certificate parse(ByteString der) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(der.newInput());
    }

    static Status.Code code(Throwable t) {
        return Status.fromThrowable(t).getCode();
    }

    static AuditAck firstAck(ManagedChannel ch, String host) throws Exception {
        CompletableFuture<AuditAck> got = new CompletableFuture<>();
        StreamObserver<AuditBatch> up = AuditIngestServiceGrpc.newStub(ch).stream(new StreamObserver<>() {
            @Override public void onNext(AuditAck a) { got.complete(a); }
            @Override public void onError(Throwable t) { got.completeExceptionally(t); }
            @Override public void onCompleted() { }
        });
        up.onNext(AuditBatch.newBuilder().setSeqEpoch(9)
                .setNode(NodeHello.newBuilder().setHostname(host).setKernelVersion("6.1").setAgentVersion("test")).build());
        try {
            return got.get(10, TimeUnit.SECONDS);
        } catch (java.util.concurrent.ExecutionException e) {
            throw (Exception) e.getCause();
        } finally {
            up.onCompleted();
        }
    }

    // ── 시험 ──

    @Test
    void 토큰으로_받은_인증서로_감사_스트림에_붙는다() throws Exception {
        String token = issue("{}").get("token").asString();
        KeyPair key = ec();

        JoinResponse r = join(token, csr("ec2-node-1", key));
        X509Certificate cert = parse(r.getCertificateDer());

        assertThat(cert.getSubjectX500Principal().getName()).contains("CN=ec2-node-1");
        assertThat(cert.getPublicKey()).isEqualTo(key.getPublic());
        assertThat(cert.getExtendedKeyUsage()).containsExactly("1.3.6.1.5.5.7.3.2");
        cert.verify(caCert.getPublicKey());
        assertThat(r.getSigningKeyPem()).contains("BEGIN PUBLIC KEY");

        firstAck(withCertificate(cert, key), "ec2-node-1");
        String fp = "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        assertThat(nodes.findByClientCertFingerprint(fp)).isPresent();
        assertThat(jdbc.queryForObject("select used_fingerprint from node_join_token where used_hostname = 'ec2-node-1'", String.class))
                .isEqualTo(fp);
    }

    // 발급 응답의 caPin 은 노드가 GetCa 로 받은 CA 와 맞춰 보는 값이다.
    @Test
    void 발급_응답의_CA_지문이_서버가_내주는_CA와_같다() throws Exception {
        String pin = issue("{}").get("caPin").asString();
        byte[] ca = NodeEnrollmentServiceGrpc.newBlockingStub(anonymous()).getCa(GetCaRequest.getDefaultInstance())
                .getCaDer().toByteArray();
        assertThat(pin).isEqualTo("sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(ca)));
    }

    @Test
    void 같은_토큰은_두_번_못_쓴다() throws Exception {
        String token = issue("{}").get("token").asString();
        join(token, csr("node-once", ec()));
        assertThatThrownBy(() -> join(token, csr("node-twice", ec())))
                .isInstanceOfSatisfying(StatusRuntimeException.class,
                        e -> assertThat(e.getStatus().getCode()).isEqualTo(Status.Code.PERMISSION_DENIED));
    }

    @Test
    void 호스트_이름을_정해_발급한_토큰은_다른_이름의_노드가_못_쓴다() throws Exception {
        String token = issue("{\"hostname\":\"web-1\"}").get("token").asString();
        assertThatThrownBy(() -> join(token, csr("web-2", ec())))
                .satisfies(t -> assertThat(code(t)).isEqualTo(Status.Code.PERMISSION_DENIED));
        assertThat(parse(join(token, csr("web-1", ec())).getCertificateDer()).getSubjectX500Principal().getName())
                .contains("CN=web-1");
    }

    @Test
    void 만료된_토큰은_못_쓴다() throws Exception {
        JsonNode t = issue("{}");
        jdbc.update("update node_join_token set expires_at = now() - interval '1 minute' where id = ?::uuid", t.get("id").asString());
        assertThatThrownBy(() -> join(t.get("token").asString(), csr("late-node", ec())))
                .satisfies(e -> assertThat(code(e)).isEqualTo(Status.Code.PERMISSION_DENIED));
    }

    @Test
    void 모르는_토큰은_못_쓴다() {
        assertThatThrownBy(() -> join("swj_made-up", csr("node-x", ec())))
                .satisfies(e -> assertThat(code(e)).isEqualTo(Status.Code.PERMISSION_DENIED));
    }

    // 실패한 시도가 토큰을 태우지 않는다 — 고쳐서 다시 부를 수 있다.
    @Test
    void 호스트_이름이_아닌_CN은_거부하고_토큰은_남는다() throws Exception {
        String token = issue("{}").get("token").asString();
        assertThatThrownBy(() -> join(token, csr("not a host", ec())))
                .satisfies(e -> assertThat(code(e)).isEqualTo(Status.Code.INVALID_ARGUMENT));
        join(token, csr("good-host", ec()));
    }

    @Test
    void 인증서가_없으면_등록_말고는_부를_수_없다() {
        assertThatThrownBy(() -> firstAck(anonymous(), "sneaky"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(Status.Code.UNAUTHENTICATED));
    }

    @Test
    void 로그인하지_않으면_토큰을_발급할_수_없다() throws Exception {
        mvc.perform(post("/api/nodes/join-tokens").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void 중앙_주소를_주면_설치_한_줄을_같이_준다() throws Exception {
        JsonNode t = issue("{\"upstream\":\"central.example:9090\"}");
        assertThat(t.get("command").asString())
                .startsWith("curl -fsSL https://github.com/session-warrant/session-warrant/releases/latest/download/get.sh")
                .contains("-join central.example:9090", "-token " + t.get("token").asString(), "-ca-pin " + t.get("caPin").asString());
    }
}
