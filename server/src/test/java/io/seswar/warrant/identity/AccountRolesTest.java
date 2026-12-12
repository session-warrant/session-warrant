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

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.contains;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Per-account roles in the dev profile, and the roles the console sees in "me".
@SpringBootTest(properties = {
        "spring.grpc.server.port=0",
        "warrant.dev.accounts[0].email=boss@example.com",
        "warrant.dev.accounts[0].password={noop}boss-password",
        "warrant.dev.accounts[1].email=staff@example.com",
        "warrant.dev.accounts[1].password={noop}staff-password",
        "warrant.dev.accounts[1].roles=REQUESTER,AUDITOR",
})
@AutoConfigureMockMvc
@ActiveProfiles("dev")
@Testcontainers
class AccountRolesTest {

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

    // Both accounts have a subject, so a 403 below can only come from the role check (a missing subject is also 403).
    @org.junit.jupiter.api.BeforeEach
    void seed() {
        for (String e : java.util.List.of("boss@example.com", "staff@example.com")) {
            if (subjects.findByPrincipal(e).isEmpty()) {
                subjects.saveAndFlush(Subject.of("dev|" + e, e, null, java.util.List.of()));
            }
        }
    }

    ResultActions send(MockHttpSession session, String path, String json) throws Exception {
        Cookie xsrf = mvc.perform(get("/api/auth/me").session(session)).andReturn().getResponse().getCookie("XSRF-TOKEN");
        return mvc.perform(post(path).session(session).cookie(xsrf).header("X-XSRF-TOKEN", xsrf.getValue())
                .contentType(MediaType.APPLICATION_JSON).content(json));
    }

    MockHttpSession login(String email, String password) throws Exception {
        MockHttpSession session = new MockHttpSession();
        send(session, "/api/auth/login", "{\"email\":\"%s\",\"password\":\"%s\"}".formatted(email, password))
                .andExpect(status().isOk());
        return session;
    }

    @Test
    void 역할을_적지_않은_설정_계정은_셋_다_받고_나에_보인다() throws Exception {
        MockHttpSession s = login("boss@example.com", "boss-password");
        mvc.perform(get("/api/auth/me").session(s)).andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", contains("APPROVER", "AUDITOR", "REQUESTER")));
        send(s, "/api/nodes/join-tokens", "{}").andExpect(status().is(org.hamcrest.Matchers.not(403)));  // no CA in tests: 409, not 403
    }

    @Test
    void 역할을_고른_설정_계정은_승인과_노드_토큰_발급이_막힌다() throws Exception {
        MockHttpSession s = login("staff@example.com", "staff-password");
        mvc.perform(get("/api/auth/me").session(s)).andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", contains("AUDITOR", "REQUESTER")));
        send(s, "/api/nodes/join-tokens", "{}").andExpect(status().isForbidden());
        send(s, "/api/approvals/" + UUID.randomUUID() + "/approve", "{}").andExpect(status().isForbidden());
        mvc.perform(get("/api/audit/unwarranted").session(s)).andExpect(status().isOk());
    }

    @Test
    void 로그인_응답에도_역할이_실린다() throws Exception {
        send(new MockHttpSession(), "/api/auth/login", "{\"email\":\"staff@example.com\",\"password\":\"staff-password\"}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", contains("AUDITOR", "REQUESTER")));
    }

    @Test
    void 가입한_계정의_역할은_신청과_감사다() throws Exception {
        send(new MockHttpSession(), "/api/auth/signup",
                "{\"email\":\"new-%s@example.com\",\"password\":\"correct horse\"}".formatted(UUID.randomUUID().toString().substring(0, 6)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.roles", contains("AUDITOR", "REQUESTER")));
    }

    @Test
    void 모르는_역할_이름은_설정을_읽을_때_거부한다() {
        assertThatThrownBy(() -> new DevAccounts.Account("x@example.com", "{noop}x", null, java.util.List.of("ADMIN")))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("ADMIN");
    }
}
