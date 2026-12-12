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
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.nio.file.Files;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Console sign-up in the dev profile: a new account gets a subject and a session, but only request and audit roles.
@SpringBootTest(properties = "spring.grpc.server.port=0")
@AutoConfigureMockMvc
@ActiveProfiles("dev")
@Testcontainers
class SignupApiTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18");

    @DynamicPropertySource
    static void signingKey(DynamicPropertyRegistry r) throws Exception {
        String path = Files.createTempDirectory("sk").resolve("signing.key").toString();
        r.add("warrant.signing.key-path", () -> path);
    }

    @Autowired MockMvc mvc;
    @Autowired SubjectRepository subjects;
    @Autowired LocalAccountRepository accounts;

    static String fresh() {
        return "u" + UUID.randomUUID().toString().substring(0, 8) + "@example.com";
    }

    ResultActions send(MockHttpSession session, String path, String json) throws Exception {
        Cookie xsrf = mvc.perform(get("/api/auth/me").session(session)).andReturn().getResponse().getCookie("XSRF-TOKEN");
        return mvc.perform(post(path).session(session).cookie(xsrf).header("X-XSRF-TOKEN", xsrf.getValue())
                .contentType(MediaType.APPLICATION_JSON).content(json));
    }

    ResultActions signup(MockHttpSession session, String email, String password) throws Exception {
        return send(session, "/api/auth/signup",
                "{\"email\":\"%s\",\"password\":\"%s\",\"loginAccount\":\"ubuntu\"}".formatted(email, password));
    }

    @Test
    void 가입하면_바로_로그인되고_내_주체가_생긴다() throws Exception {
        String email = fresh();
        MockHttpSession session = new MockHttpSession();
        signup(session, email, "correct horse")
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.subject.principal").value(email))
                .andExpect(jsonPath("$.subject.loginAccount").value("ubuntu"));

        mvc.perform(get("/api/auth/me").session(session)).andExpect(status().isOk())
                .andExpect(jsonPath("$.subject.oidcSubject").value("dev|" + email));
        assertThat(accounts.findById(email).orElseThrow().getPasswordHash()).startsWith("{bcrypt}");
    }

    @Test
    void 가입한_계정으로_다시_로그인할_수_있다_이메일_대소문자는_가리지_않는다() throws Exception {
        String email = fresh();
        signup(new MockHttpSession(), email.toUpperCase(), "correct horse").andExpect(status().isCreated());

        send(new MockHttpSession(), "/api/auth/login",
                "{\"email\":\"%s\",\"password\":\"correct horse\"}".formatted(email)).andExpect(status().isOk());
        send(new MockHttpSession(), "/api/auth/login",
                "{\"email\":\"%s\",\"password\":\"wrong horse\"}".formatted(email)).andExpect(status().isUnauthorized());
    }

    @Test
    void 가입한_계정은_승인과_노드_토큰_발급을_못_한다() throws Exception {
        MockHttpSession session = new MockHttpSession();
        signup(session, fresh(), "correct horse").andExpect(status().isCreated());

        send(session, "/api/approvals/" + UUID.randomUUID() + "/approve", "{}").andExpect(status().isForbidden());
        send(session, "/api/nodes/join-tokens", "{}").andExpect(status().isForbidden());
        mvc.perform(get("/api/audit/unwarranted").session(session)).andExpect(status().isOk());
    }

    @Test
    void 이미_있는_이메일은_다시_가입할_수_없다() throws Exception {
        String email = fresh();
        signup(new MockHttpSession(), email, "correct horse").andExpect(status().isCreated());
        signup(new MockHttpSession(), email, "another one").andExpect(status().isConflict());
        // A configured account.
        signup(new MockHttpSession(), "dev@example.com", "correct horse").andExpect(status().isConflict());
    }

    @Test
    void 이미_주체가_있는_이메일은_가입으로_가로챌_수_없다() throws Exception {
        String email = fresh();
        subjects.saveAndFlush(Subject.of("oidc|someone", email, null, java.util.List.of()));
        signup(new MockHttpSession(), email, "correct horse").andExpect(status().isConflict());
    }

    @Test
    void 짧은_비밀번호와_이상한_이메일은_거절한다() throws Exception {
        signup(new MockHttpSession(), fresh(), "short").andExpect(status().isBadRequest());
        signup(new MockHttpSession(), "not-an-email", "correct horse").andExpect(status().isBadRequest());
        assertThat(accounts.findById("not-an-email")).isEmpty();
    }

    @Test
    void 설정은_회원가입과_관리자_선택이_켜져_있다고_알린다() throws Exception {
        mvc.perform(get("/api/auth/config")).andExpect(status().isOk())
                .andExpect(jsonPath("$.mode").value("dev"))
                .andExpect(jsonPath("$.signup").value("true"))
                .andExpect(jsonPath("$.signupAdmin").value("true"));
    }

    @Test
    void 관리자로_가입하면_승인_역할까지_받고_노드_토큰_발급이_막히지_않는다() throws Exception {
        MockHttpSession session = new MockHttpSession();
        send(session, "/api/auth/signup",
                "{\"email\":\"%s\",\"password\":\"correct horse\",\"role\":\"APPROVER\"}".formatted(fresh()))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.roles", org.hamcrest.Matchers.contains("APPROVER", "AUDITOR", "REQUESTER")));
        // No node CA in tests: 409, not the 403 a requester gets.
        send(session, "/api/nodes/join-tokens", "{}").andExpect(status().is(org.hamcrest.Matchers.not(403)));
    }

    @Test
    void 역할을_고르지_않으면_신청자다() throws Exception {
        signup(new MockHttpSession(), fresh(), "correct horse")
                .andExpect(jsonPath("$.roles", org.hamcrest.Matchers.contains("AUDITOR", "REQUESTER")));
    }

    @Test
    void 모르는_역할로는_가입할_수_없다() throws Exception {
        String email = fresh();
        send(new MockHttpSession(), "/api/auth/signup",
                "{\"email\":\"%s\",\"password\":\"correct horse\",\"role\":\"ADMIN\"}".formatted(email))
                .andExpect(status().isBadRequest());
        assertThat(accounts.findById(email)).isEmpty();
    }
}
