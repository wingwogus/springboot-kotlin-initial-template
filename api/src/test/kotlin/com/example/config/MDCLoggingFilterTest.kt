package com.example.config

import jakarta.servlet.FilterChain
import jakarta.servlet.ServletException
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.slf4j.MDC
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.authentication.TestingAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder

@ExtendWith(OutputCaptureExtension::class)
class MDCLoggingFilterTest {

    private val filter = MDCLoggingFilter()

    @AfterEach
    fun tearDown() {
        SecurityContextHolder.clearContext()
        MDC.clear()
    }

    @Test
    fun `logs status 500 at error level and cleans own MDC keys when chain throws`(output: CapturedOutput) {
        MDC.put("existingKey", "existingValue")
        val exception = ServletException("boom")
        val request = apiRequest()
        val response = MockHttpServletResponse()
        val throwingChain = FilterChain { _, _ -> throw exception }

        assertThatThrownBy {
            filter.doFilter(request, response, throwingChain)
        }.isSameAs(exception)

        assertThat(output.out)
            .contains("[REQ END] GET /api/v1/test/me status=500")
            .contains("ERROR")
            .contains("userId=GUEST")

        assertThat(MDC.get("traceId")).isNull()
        assertThat(MDC.get("eventId")).isNull()
        assertThat(MDC.get("clientIp")).isNull()
        assertThat(MDC.get("userId")).isNull()
        assertThat(MDC.get("existingKey")).isEqualTo("existingValue")
    }

    @Test
    fun `logs existing client error status at warn level when chain throws after setting status`(output: CapturedOutput) {
        MDC.put("existingKey", "existingValue")
        val exception = ServletException("boom")
        val request = apiRequest()
        val response = MockHttpServletResponse()
        val throwingChain = FilterChain { _, servletResponse ->
            (servletResponse as MockHttpServletResponse).status = 404
            throw exception
        }

        assertThatThrownBy {
            filter.doFilter(request, response, throwingChain)
        }.isSameAs(exception)

        assertThat(output.out)
            .contains("[REQ END] GET /api/v1/test/me status=404")
            .contains("WARN")
            .doesNotContain("ERROR")
            .contains("userId=GUEST")

        assertThat(MDC.get("traceId")).isNull()
        assertThat(MDC.get("eventId")).isNull()
        assertThat(MDC.get("clientIp")).isNull()
        assertThat(MDC.get("userId")).isNull()
        assertThat(MDC.get("existingKey")).isEqualTo("existingValue")
    }

    @Test
    fun `unknown principal type falls back to guest`(output: CapturedOutput) {
        SecurityContextHolder.getContext().authentication = TestingAuthenticationToken(
            UnknownPrincipal(),
            null,
            "ROLE_USER"
        )
        val request = apiRequest()
        val response = MockHttpServletResponse()
        val chain = FilterChain { _, servletResponse ->
            (servletResponse as MockHttpServletResponse).status = 200
        }

        filter.doFilter(request, response, chain)

        assertThat(output.out)
            .contains("[REQ START] GET /api/v1/test/me")
            .contains("[REQ END] GET /api/v1/test/me status=200")
            .contains("userId=GUEST")
            .doesNotContain("sensitive-user@example.com")
    }

    @Test
    fun `trusted proxy uses first valid forwarded header in approved order`(output: CapturedOutput) {
        val request = apiRequest(remoteAddr = "10.0.0.10").apply {
            addHeader("X-Forwarded-For", "unknown")
            addHeader("Proxy-Client-IP", "198.51.100.42")
        }
        val response = MockHttpServletResponse()

        filter.doFilter(request, response, FilterChain { _, _ -> })

        assertThat(output.out)
            .contains("[REQ END] GET /api/v1/test/me status=200")
            .contains("clientIp=198.51.100.42")
    }

    @Test
    fun `public remote address ignores spoofed forwarded header`(output: CapturedOutput) {
        val request = apiRequest(remoteAddr = "198.51.100.9").apply {
            addHeader("X-Forwarded-For", "203.0.113.10")
        }
        val response = MockHttpServletResponse()

        filter.doFilter(request, response, FilterChain { _, _ -> })

        assertThat(output.out)
            .contains("[REQ END] GET /api/v1/test/me status=200")
            .contains("clientIp=198.51.100.9")
            .doesNotContain("clientIp=203.0.113.10")
    }

    @Test
    fun `trusted proxy rejects invalid forwarded candidate`(output: CapturedOutput) {
        val request = apiRequest(remoteAddr = "10.0.0.10").apply {
            addHeader("X-Forwarded-For", "999.1.1.1")
            addHeader("Proxy-Client-IP", "not-a-hostname.example")
        }
        val response = MockHttpServletResponse()

        filter.doFilter(request, response, FilterChain { _, _ -> })

        assertThat(output.out)
            .contains("[REQ END] GET /api/v1/test/me status=200")
            .contains("clientIp=10.0.0.10")
            .doesNotContain("999.1.1.1")
            .doesNotContain("not-a-hostname.example")
    }

    private fun apiRequest(remoteAddr: String = "127.0.0.1"): MockHttpServletRequest {
        return MockHttpServletRequest("GET", "/api/v1/test/me").apply {
            this.remoteAddr = remoteAddr
        }
    }

    private class UnknownPrincipal {
        override fun toString(): String = "sensitive-user@example.com"
    }
}
