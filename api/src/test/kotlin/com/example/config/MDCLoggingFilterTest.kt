package com.example.config

import com.example.ApiApplication
import com.example.application.security.TokenProvider
import jakarta.servlet.FilterChain
import jakarta.servlet.ServletException
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.slf4j.MDC
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.http.HttpHeaders
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status

@SpringBootTest(
    classes = [ApiApplication::class],
    properties = [
        "KAKAO_KEY=test-kakao-key",
        "KAKAO_CLIENT_SECRET=test-kakao-secret",
    ]
)
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension::class)
class MDCLoggingFilterTest {

    @Autowired
    private lateinit var mockMvc: MockMvc

    @Autowired
    private lateinit var tokenProvider: TokenProvider

    @Test
    fun `protected unauthenticated api request keeps denial behavior and logs failure lifecycle`(
        output: CapturedOutput
    ) {
        mockMvc.perform(
            get("/api/v1/test/me")
                .header("X-Forwarded-For", "203.0.113.10, 10.0.0.2")
        )
            .andExpect(status().isUnauthorized)

        val logs = output.all
        assertThat(logs).contains("[REQ START]")
        assertThat(logs).contains("[REQ END]")
        assertThat(logs).contains("method=GET")
        assertThat(logs).contains("uri=/api/v1/test/me")
        assertThat(logs).contains("status=401")
        assertThat(logs).contains("WARN")
        assertThat(logs).contains("clientIp=203.0.113.10")
        assertThat(logs).contains("userId=GUEST")
        assertFilterMdcKeysRemoved()
    }

    @Test
    fun `authenticated api request logs jwt user after jwt authentication filter`(
        output: CapturedOutput
    ) {
        val token = tokenProvider.createAccessToken(42L)

        mockMvc.perform(
            get("/api/v1/test/me")
                .header(HttpHeaders.AUTHORIZATION, "Bearer $token")
        )
            .andExpect(status().isOk)

        val logs = output.all
        assertThat(logs).contains("[REQ START]")
        assertThat(logs).contains("[REQ END]")
        assertThat(logs).contains("status=200")
        assertThat(logs).contains("userId=42")
        assertFilterMdcKeysRemoved()
    }

    @Test
    fun `trusted proxy request uses proxy client ip when x forwarded for is unavailable`(
        output: CapturedOutput
    ) {
        mockMvc.perform(
            get("/api/v1/test/me")
                .header("X-Forwarded-For", " ")
                .header("Proxy-Client-IP", "198.51.100.7")
        )
            .andExpect(status().isUnauthorized)

        val logs = output.all
        assertThat(logs).contains("[REQ START]")
        assertThat(logs).contains("[REQ END]")
        assertThat(logs).contains("clientIp=198.51.100.7")
        assertFilterMdcKeysRemoved()
    }

    @Test
    fun `public remote address ignores spoofed x forwarded for`(
        output: CapturedOutput
    ) {
        mockMvc.perform(
            get("/api/v1/test/me")
                .with { request ->
                    request.remoteAddr = "198.51.100.99"
                    request
                }
                .header("X-Forwarded-For", "203.0.113.10")
        )
            .andExpect(status().isUnauthorized)

        val logs = output.all
        assertThat(logs).contains("[REQ START]")
        assertThat(logs).contains("[REQ END]")
        assertThat(logs).contains("clientIp=198.51.100.99")
        assertThat(logs).doesNotContain("clientIp=203.0.113.10")
        assertFilterMdcKeysRemoved()
    }

    @Test
    fun `trusted proxy rejects invalid forwarded candidates before accepting valid fallback`(
        output: CapturedOutput
    ) {
        mockMvc.perform(
            get("/api/v1/test/me")
                .header("X-Forwarded-For", "unknown")
                .header("Proxy-Client-IP", "999.1.1.1")
                .header("WL-Proxy-Client-IP", "client.example.test")
                .header("HTTP_CLIENT_IP", "2001:db8::1")
        )
            .andExpect(status().isUnauthorized)

        val logs = output.all
        assertThat(logs).contains("[REQ START]")
        assertThat(logs).contains("[REQ END]")
        assertThat(logs).contains("clientIp=2001:db8::1")
        assertThat(logs).doesNotContain("clientIp=999.1.1.1")
        assertThat(logs).doesNotContain("clientIp=client.example.test")
        assertFilterMdcKeysRemoved()
    }

    @Test
    fun `throwing filter chain logs internal server error and removes own mdc keys`(
        output: CapturedOutput
    ) {
        val filter = MDCLoggingFilter()
        val request = MockHttpServletRequest("GET", "/api/v1/test/failure")
        val response = MockHttpServletResponse()
        val exception = ServletException("boom")
        val chain = FilterChain { _, _ -> throw exception }

        MDC.put("unrelated", "preserved")

        try {
            assertThatThrownBy {
                filter.doFilter(request, response, chain)
            }.isSameAs(exception)

            val logs = output.all
            assertThat(logs).contains("[REQ START]")
            assertThat(logs).contains("[REQ END]")
            assertThat(logs).contains("status=500")
            assertThat(logs).contains("ERROR")
            assertFilterMdcKeysRemoved()
            assertThat(MDC.get("unrelated")).isEqualTo("preserved")
        } finally {
            MDC.remove("unrelated")
        }
    }

    @Test
    fun `throwing filter chain keeps client error status and logs warning`(
        output: CapturedOutput
    ) {
        val filter = MDCLoggingFilter()
        val request = MockHttpServletRequest("GET", "/api/v1/test/client-failure")
        val response = MockHttpServletResponse()
        val exception = ServletException("client boom")
        val chain = FilterChain { _, servletResponse ->
            (servletResponse as MockHttpServletResponse).status = 404
            throw exception
        }

        assertThatThrownBy {
            filter.doFilter(request, response, chain)
        }.isSameAs(exception)

        val logs = output.all
        assertThat(logs).contains("[REQ END]")
        assertThat(logs).contains("status=404")
        assertThat(logs).contains("WARN")
        assertThat(logs).doesNotContain("ERROR")
        assertFilterMdcKeysRemoved()
    }

    @Test
    fun `throwing filter chain keeps server error status and logs warning`(
        output: CapturedOutput
    ) {
        val filter = MDCLoggingFilter()
        val request = MockHttpServletRequest("GET", "/api/v1/test/server-failure")
        val response = MockHttpServletResponse()
        val exception = ServletException("server boom")
        val chain = FilterChain { _, servletResponse ->
            (servletResponse as MockHttpServletResponse).status = 500
            throw exception
        }

        assertThatThrownBy {
            filter.doFilter(request, response, chain)
        }.isSameAs(exception)

        val logs = output.all
        assertThat(logs).contains("[REQ END]")
        assertThat(logs).contains("status=500")
        assertThat(logs).contains("WARN")
        assertThat(logs).doesNotContain("ERROR")
        assertFilterMdcKeysRemoved()
    }

    @Test
    fun `swagger endpoints are excluded from lifecycle logging`(
        output: CapturedOutput
    ) {
        mockMvc.perform(get("/swagger-ui.html"))

        assertThat(output.all).doesNotContain("[REQ START]")
        assertThat(output.all).doesNotContain("[REQ END]")
        assertFilterMdcKeysRemoved()
    }

    private fun assertFilterMdcKeysRemoved() {
        assertThat(MDC.get("traceId")).isNull()
        assertThat(MDC.get("eventId")).isNull()
        assertThat(MDC.get("clientIp")).isNull()
        assertThat(MDC.get("userId")).isNull()
    }
}
