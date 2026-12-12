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
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.nio.file.Files;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// warrant.dev.signup-admin=false: sign-up stays open, choosing admin does not.
@SpringBootTest(properties = {"spring.grpc.server.port=0", "warrant.dev.signup-admin=false"})
@AutoConfigureMockMvc
@ActiveProfiles("dev")
@Testcontainers
class SignupAdminOffTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18");

    @DynamicPropertySource
    static void signingKey(DynamicPropertyRegistry r) throws Exception {
        String path = Files.createTempDirectory("sk").resolve("signing.key").toString();
        r.add("warrant.signing.key-path", () -> path);
    }

    @Autowired MockMvc mvc;
    @Autowired LocalAccountRepository accounts;

    @Test
    void 관리자_선택을_끄면_관리자_가입은_403이고_신청자_가입은_된다() throws Exception {
        mvc.perform(get("/api/auth/config")).andExpect(jsonPath("$.signupAdmin").value("false"));

        MockHttpSession session = new MockHttpSession();
        Cookie xsrf = mvc.perform(get("/api/auth/me").session(session)).andReturn().getResponse().getCookie("XSRF-TOKEN");
        mvc.perform(post("/api/auth/signup").session(session).cookie(xsrf).header("X-XSRF-TOKEN", xsrf.getValue())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"boss@example.org\",\"password\":\"correct horse\",\"role\":\"APPROVER\"}"))
                .andExpect(status().isForbidden());
        assertThat(accounts.findById("boss@example.org")).isEmpty();

        mvc.perform(post("/api/auth/signup").session(session).cookie(xsrf).header("X-XSRF-TOKEN", xsrf.getValue())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"staff@example.org\",\"password\":\"correct horse\"}"))
                .andExpect(status().isCreated());
    }
}
