package com.example.api.security

import com.example.application.security.TokenProvider
import org.assertj.core.api.Assertions.assertThat
import org.hamcrest.Matchers.containsString
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.slf4j.MDC
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status

@SpringBootTest(
    properties = [
        "spring.mail.username=test@example.com",
        "spring.mail.password=test-password"
    ]
)
@AutoConfigureMockMvc
@ActiveProfiles("local")
@ExtendWith(OutputCaptureExtension::class)
class AuthSecurityIntegrationTest(
    @Autowired private val mockMvc: MockMvc,
    @Autowired private val tokenProvider: TokenProvider
) {

    @Test
    fun `auth endpoints are publicly accessible`(output: CapturedOutput) {
        mockMvc.perform(
            post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"email":"invalid","password":"password123"}""")
        )
            .andExpect(status().isBadRequest)

        assertThat(output.out)
            .contains("[REQ END] POST /api/v1/auth/login status=400")
            .contains("userId=GUEST")
    }

    @Test
    fun `protected endpoint rejects missing token`() {
        mockMvc.perform(get("/api/v1/test/me"))
            .andExpect(status().isUnauthorized)
    }

    @Test
    fun `protected endpoint logs request lifecycle for missing token`(output: CapturedOutput) {
        mockMvc.perform(
            get("/api/v1/test/me")
                .header("X-Forwarded-For", "203.0.113.10, 10.0.0.5")
        )
            .andExpect(status().isUnauthorized)

        assertThat(output.out)
            .contains("[REQ START] GET /api/v1/test/me")
            .contains("[REQ END] GET /api/v1/test/me status=401")
            .contains("WARN")
            .contains("clientIp=203.0.113.10")
            .contains("userId=GUEST")

        assertThat(MDC.get("traceId")).isNull()
        assertThat(MDC.get("eventId")).isNull()
        assertThat(MDC.get("clientIp")).isNull()
        assertThat(MDC.get("userId")).isNull()
    }

    @Test
    fun `request lifecycle logging accepts proxy client ip header from trusted proxy`(output: CapturedOutput) {
        mockMvc.perform(
            get("/api/v1/test/me")
                .with { request ->
                    request.remoteAddr = "10.0.0.10"
                    request
                }
                .header("Proxy-Client-IP", "198.51.100.42")
        )
            .andExpect(status().isUnauthorized)

        assertThat(output.out)
            .contains("[REQ END] GET /api/v1/test/me status=401")
            .contains("clientIp=198.51.100.42")
            .contains("userId=GUEST")
    }

    @Test
    fun `request lifecycle logging ignores spoofed forwarded header from public remote address`(output: CapturedOutput) {
        mockMvc.perform(
            get("/api/v1/test/me")
                .with { request ->
                    request.remoteAddr = "198.51.100.9"
                    request
                }
                .header("X-Forwarded-For", "203.0.113.10")
        )
            .andExpect(status().isUnauthorized)

        assertThat(output.out)
            .contains("[REQ END] GET /api/v1/test/me status=401")
            .contains("clientIp=198.51.100.9")
            .doesNotContain("clientIp=203.0.113.10")
            .contains("userId=GUEST")
    }

    @Test
    fun `protected endpoint accepts valid jwt`(output: CapturedOutput) {
        val accessToken = tokenProvider.createAccessToken(42L, "ROLE_USER")

        mockMvc.perform(
            get("/api/v1/test/me")
                .header(HttpHeaders.AUTHORIZATION, "Bearer $accessToken")
        )
            .andExpect(status().isOk)
            .andExpect(content().string(containsString("42")))

        assertThat(output.out)
            .contains("[REQ START] GET /api/v1/test/me")
            .contains("[REQ END] GET /api/v1/test/me status=200")
            .contains("userId=42")
    }

    @Test
    fun `refresh token cannot authenticate protected endpoint`() {
        val refreshToken = tokenProvider.createRefreshToken(42L)

        mockMvc.perform(
            get("/api/v1/test/me")
                .header(HttpHeaders.AUTHORIZATION, "Bearer $refreshToken")
        )
            .andExpect(status().isUnauthorized)
    }

    @Test
    fun `logout requires authentication`() {
        mockMvc.perform(post("/api/v1/auth/logout"))
            .andExpect(status().isUnauthorized)
    }
}
