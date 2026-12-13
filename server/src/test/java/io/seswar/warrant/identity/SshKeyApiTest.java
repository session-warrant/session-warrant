package io.seswar.warrant.identity;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.nio.file.Files;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.empty;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// "My SSH keys": a signed-up user asks to register the key they log in with; another approver approves it,
// and only then do their warrants bind to sessions using that key.
@SpringBootTest(properties = "spring.grpc.server.port=0")
@AutoConfigureMockMvc
@ActiveProfiles("dev")
@Testcontainers
class SshKeyApiTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18");

    @DynamicPropertySource
    static void signingKey(DynamicPropertyRegistry r) throws Exception {
        String path = Files.createTempDirectory("sk").resolve("signing.key").toString();
        r.add("warrant.signing.key-path", () -> path);
    }

    // ssh-keygen -t ed25519; `ssh-keygen -lf` prints the fingerprint below.
    static final String ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFeECbL7m794GlTd2rl3dR18PcBks3jSe+whydTD4SR test@host";

    @Autowired MockMvc mvc;
    @Autowired SubjectRepository subjects;

    Cookie xsrf(MockHttpSession s) throws Exception {
        return mvc.perform(get("/api/auth/me").session(s)).andReturn().getResponse().getCookie("XSRF-TOKEN");
    }

    MockHttpSession member() throws Exception {
        return signup("REQUESTER");
    }

    MockHttpSession signup(String role) throws Exception {
        MockHttpSession s = new MockHttpSession();
        Cookie x = xsrf(s);
        mvc.perform(post("/api/auth/signup").session(s).cookie(x).header("X-XSRF-TOKEN", x.getValue())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"k%s@example.com\",\"password\":\"correct horse\",\"role\":\"%s\"}"
                                .formatted(UUID.randomUUID().toString().substring(0, 8), role)))
                .andExpect(status().isCreated());
        return s;
    }

    ResultActions decide(MockHttpSession s, String fp, String action) throws Exception {
        String list = mvc.perform(get("/api/ssh-key-requests").session(s)).andReturn().getResponse().getContentAsString();
        int at = list.indexOf(fp);
        String id = list.substring(list.lastIndexOf("\"id\":\"", at) + 6, list.indexOf("\"", list.lastIndexOf("\"id\":\"", at) + 6));
        Cookie x = xsrf(s);
        return mvc.perform(post("/api/ssh-key-requests/" + id + "/" + action).session(s).cookie(x).header("X-XSRF-TOKEN", x.getValue()));
    }

    ResultActions add(MockHttpSession s, String key) throws Exception {
        Cookie x = xsrf(s);
        return mvc.perform(post("/api/me/ssh-keys").session(s).cookie(x).header("X-XSRF-TOKEN", x.getValue())
                .contentType(MediaType.APPLICATION_JSON).content("{\"key\":\"%s\"}".formatted(key)));
    }

    @Test
    void 공개키를_붙여넣으면_OpenSSH와_같은_지문으로_등록된다() throws Exception {
        String fp = SshKeys.fingerprint(ED25519);
        assertThat(fp).matches("SHA256:[A-Za-z0-9+/]{43}");
        MockHttpSession s = member();
        add(s, ED25519).andExpect(status().isCreated())
                .andExpect(jsonPath("$.fingerprints", empty())).andExpect(jsonPath("$.pending[0].fingerprint").value(fp));
        // The same key twice stays one request.
        add(s, ED25519).andExpect(status().isCreated()).andExpect(jsonPath("$.pending.length()").value(1));
    }

    @Test
    void 다른_관리자가_승인해야_키가_쓰인다() throws Exception {
        String fp = "SHA256:" + "D".repeat(43);
        MockHttpSession s = member();
        add(s, fp).andExpect(status().isCreated());
        mvc.perform(get("/api/auth/me").session(s)).andExpect(jsonPath("$.subject.sshKeyFingerprints", empty()));
        // A requester cannot see or decide key requests.
        mvc.perform(get("/api/ssh-key-requests").session(s)).andExpect(status().isForbidden());

        decide(signup("APPROVER"), fp, "approve").andExpect(status().isOk());

        mvc.perform(get("/api/me/ssh-keys").session(s))
                .andExpect(jsonPath("$.fingerprints", contains(fp))).andExpect(jsonPath("$.pending", empty()));
        mvc.perform(get("/api/auth/me").session(s)).andExpect(jsonPath("$.subject.sshKeyFingerprints", contains(fp)));
    }

    @Test
    void 관리자도_자기_키는_자기가_승인하지_못한다() throws Exception {
        String fp = "SHA256:" + "E".repeat(43);
        MockHttpSession admin = signup("APPROVER");
        add(admin, fp).andExpect(status().isCreated());
        mvc.perform(get("/api/ssh-key-requests").session(admin)).andExpect(jsonPath("$[*].fingerprint", hasItem(fp)));
        decide(admin, fp, "approve").andExpect(status().isForbidden());
    }

    @Test
    void 반려된_키는_쓰이지_않고_다시_신청할_수_있다() throws Exception {
        String fp = "SHA256:" + "F".repeat(43);
        MockHttpSession s = member();
        add(s, fp).andExpect(status().isCreated());
        decide(signup("APPROVER"), fp, "reject").andExpect(status().isOk());
        mvc.perform(get("/api/me/ssh-keys").session(s))
                .andExpect(jsonPath("$.fingerprints", empty())).andExpect(jsonPath("$.pending", empty()));
        add(s, fp).andExpect(status().isCreated()).andExpect(jsonPath("$.pending.length()").value(1));
    }

    @Test
    void 키를_신청하거나_승인하면_열린_화면에_알림이_간다() throws Exception {
        mvc.perform(get("/api/changes/stream")).andExpect(status().isUnauthorized());
        MockHttpSession s = member();
        MvcResult stream = mvc.perform(get("/api/changes/stream").session(s)).andExpect(request().asyncStarted()).andReturn();

        add(s, "SHA256:" + "G".repeat(43)).andExpect(status().isCreated());

        // Sent on another thread after commit.
        long until = System.currentTimeMillis() + 5_000;
        String body = "";
        while (System.currentTimeMillis() < until && !(body = stream.getResponse().getContentAsString()).contains("event:keys")) {
            Thread.sleep(50);
        }
        assertThat(body).contains("event:ready").contains("event:keys");
    }

    @Test
    void 지문을_직접_넣어도_된다() throws Exception {
        String fp = "SHA256:" + "A".repeat(43);
        add(member(), fp).andExpect(status().isCreated()).andExpect(jsonPath("$.pending[0].fingerprint").value(fp));
    }

    @Test
    void 남의_키는_등록할_수_없다() throws Exception {
        String fp = "SHA256:" + "B".repeat(43);
        add(member(), fp).andExpect(status().isCreated());
        // Pending for someone else already.
        add(member(), fp).andExpect(status().isConflict());
    }

    @Test
    void 키를_지우면_목록에서_빠진다() throws Exception {
        MockHttpSession s = member();
        String fp = "SHA256:" + "C".repeat(43);
        add(s, fp).andExpect(status().isCreated());
        decide(signup("APPROVER"), fp, "approve").andExpect(status().isOk());
        Cookie x = xsrf(s);
        mvc.perform(delete("/api/me/ssh-keys").param("fingerprint", fp).session(s).cookie(x).header("X-XSRF-TOKEN", x.getValue()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.fingerprints", empty()));
        // Withdrawing a pending request works the same way.
        String other = "SHA256:" + "G".repeat(43);
        add(s, other).andExpect(status().isCreated());
        x = xsrf(s);
        mvc.perform(delete("/api/me/ssh-keys").param("fingerprint", other).session(s).cookie(x).header("X-XSRF-TOKEN", x.getValue()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.pending", empty()));
    }

    @Test
    void 공개키가_아닌_것은_거절한다() throws Exception {
        MockHttpSession s = member();
        add(s, "hello").andExpect(status().isBadRequest());
        add(s, "ssh-ed25519 notbase64!!").andExpect(status().isBadRequest());
        // Type says rsa, blob says ed25519.
        add(s, ED25519.replace("ssh-ed25519", "ssh-rsa")).andExpect(status().isBadRequest());
        add(s, "SHA256:short").andExpect(status().isBadRequest());
    }

    @Test
    void 로그인하지_않으면_401이다() throws Exception {
        mvc.perform(get("/api/me/ssh-keys")).andExpect(status().isUnauthorized());
    }

    @Test
    void 지문_계산은_ssh_keygen과_같다() {
        // `ssh-keygen -lf` on the key in ED25519 above.
        assertThat(SshKeys.fingerprint(ED25519)).isEqualTo(SSH_KEYGEN);
        assertThatThrownBy(() -> SshKeys.fingerprint("ssh-dss AAAA x")).isInstanceOf(IllegalArgumentException.class);
    }

    static final String SSH_KEYGEN = "SHA256:bRFE1SeCBdtKWnDqcicmDyuxXnzcrHeOatM/Nq/HzBI";
}
