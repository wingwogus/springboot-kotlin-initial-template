package com.example.config

import jakarta.servlet.FilterChain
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
    fun `logs thrown filter chain exception as internal server error and removes owned MDC keys`(
        output: CapturedOutput
    ) {
        MDC.put("upstreamKey", "keep-me")
        val request = MockHttpServletRequest("GET", "/api/v1/test/error").apply {
            remoteAddr = "127.0.0.1"
        }
        val response = MockHttpServletResponse()
        val exception = IllegalStateException("boom")
        val chain = FilterChain { _, _ -> throw exception }

        assertThatThrownBy { filter.doFilter(request, response, chain) }
            .isSameAs(exception)

        val logs = output.toString()
        assertThat(logs).contains("[REQ END]")
        assertThat(logs).contains("status=500")
        assertThat(logs).contains("ERROR")
        assertThat(logs).contains("java.lang.IllegalStateException: boom")

        assertFilterMdcCleared()
        assertThat(MDC.get("upstreamKey")).isEqualTo("keep-me")
    }

    @Test
    fun `logs thrown filter chain exception with existing error status as warning and removes owned MDC keys`(
        output: CapturedOutput
    ) {
        MDC.put("upstreamKey", "keep-me")
        val request = MockHttpServletRequest("GET", "/api/v1/test/denied").apply {
            remoteAddr = "127.0.0.1"
        }
        val response = MockHttpServletResponse()
        val exception = IllegalArgumentException("denied")
        val chain = FilterChain { _, servletResponse ->
            (servletResponse as MockHttpServletResponse).status = 403
            throw exception
        }

        assertThatThrownBy { filter.doFilter(request, response, chain) }
            .isSameAs(exception)

        val logs = output.toString()
        assertThat(logs).contains("[REQ END]")
        assertThat(logs).contains("status=403")
        assertThat(logs).contains("WARN")
        assertThat(logs).doesNotContain("ERROR")
        assertThat(logs).doesNotContain("java.lang.IllegalArgumentException: denied")

        assertFilterMdcCleared()
        assertThat(MDC.get("upstreamKey")).isEqualTo("keep-me")
    }

    @Test
    fun `trusted proxy skips invalid forwarded candidates and uses valid fallback header`(
        output: CapturedOutput
    ) {
        val request = MockHttpServletRequest("GET", "/api/v1/test/me").apply {
            remoteAddr = "192.168.1.10"
            addHeader("X-Forwarded-For", "999.1.1.1")
            addHeader("Proxy-Client-IP", "2001:db8::42")
        }
        val response = MockHttpServletResponse()
        val chain = FilterChain { _, servletResponse ->
            (servletResponse as MockHttpServletResponse).status = 200
        }

        filter.doFilter(request, response, chain)

        val logs = output.toString()
        assertThat(logs).contains("clientIp=2001:db8::42")
        assertThat(logs).doesNotContain("clientIp=999.1.1.1")
    }

    @Test
    fun `trusted proxy rejects unknown and hostname forwarded values`(
        output: CapturedOutput
    ) {
        val request = MockHttpServletRequest("GET", "/api/v1/test/me").apply {
            remoteAddr = "169.254.1.10"
            addHeader("X-Forwarded-For", "unknown")
            addHeader("Proxy-Client-IP", "api.example.com")
            addHeader("WL-Proxy-Client-IP", "203.0.113.7")
        }
        val response = MockHttpServletResponse()
        val chain = FilterChain { _, servletResponse ->
            (servletResponse as MockHttpServletResponse).status = 200
        }

        filter.doFilter(request, response, chain)

        val logs = output.toString()
        assertThat(logs).contains("clientIp=203.0.113.7")
        assertThat(logs).doesNotContain("clientIp=unknown")
        assertThat(logs).doesNotContain("clientIp=api.example.com")
    }

    private fun assertFilterMdcCleared() {
        assertThat(MDC.get("traceId")).isNull()
        assertThat(MDC.get("eventId")).isNull()
        assertThat(MDC.get("clientIp")).isNull()
        assertThat(MDC.get("userId")).isNull()
    }
}
