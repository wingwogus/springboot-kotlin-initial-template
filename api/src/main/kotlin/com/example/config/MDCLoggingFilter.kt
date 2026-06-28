package com.example.config

import com.example.application.common.LoggingUtil
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.slf4j.MDC
import org.springframework.security.authentication.AnonymousAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import java.net.Inet6Address
import java.net.InetAddress
import java.util.UUID

@Component
class MDCLoggingFilter : OncePerRequestFilter() {

    private val log = LoggerFactory.getLogger(MDCLoggingFilter::class.java)

    override fun shouldNotFilter(request: HttpServletRequest): Boolean {
        val path = request.requestURI
        return !path.startsWith("/api/") ||
            path.startsWith("/v3/api-docs/") ||
            path.startsWith("/swagger-ui/") ||
            path == "/swagger-ui.html"
    }

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        chain: FilterChain
    ) {
        val startTime = System.currentTimeMillis()
        val clientIp = resolveClientIp(request)
        var failure: Exception? = null

        try {
            MDC.put("traceId", UUID.randomUUID().toString())
            MDC.put("eventId", LoggingUtil.generateEventId())
            MDC.put("clientIp", clientIp)
            MDC.put("userId", resolveUserId())

            log.info("[REQ START] method={} uri={} clientIp={} userId={}", request.method, request.requestURI, clientIp, MDC.get("userId"))

            chain.doFilter(request, response)
        } catch (exception: Exception) {
            failure = exception
            throw exception
        } finally {
            MDC.put("userId", resolveUserId())

            val durationMs = System.currentTimeMillis() - startTime
            val shouldLogFailureAsError = failure != null && response.status < HttpServletResponse.SC_BAD_REQUEST
            val status = if (shouldLogFailureAsError) {
                HttpServletResponse.SC_INTERNAL_SERVER_ERROR
            } else {
                response.status
            }
            val message = "[REQ END] method={} uri={} status={} durationMs={} clientIp={} userId={}"
            val args = arrayOf(request.method, request.requestURI, status, durationMs, clientIp, MDC.get("userId"))

            if (shouldLogFailureAsError) {
                log.error(message, *args, failure)
            } else if (status >= HttpServletResponse.SC_BAD_REQUEST) {
                log.warn(message, *args)
            } else {
                log.info(message, *args)
            }

            FILTER_MDC_KEYS.forEach(MDC::remove)
        }
    }

    private fun resolveClientIp(request: HttpServletRequest): String {
        if (!isTrustedProxyAddress(request.remoteAddr)) {
            return request.remoteAddr
        }

        return CLIENT_IP_HEADERS.firstNotNullOfOrNull { headerName ->
            request.getHeader(headerName)
                ?.split(",")
                ?.firstOrNull()
                ?.trim()
                ?.takeIf(::isValidIpLiteral)
        } ?: request.remoteAddr
    }

    private fun isTrustedProxyAddress(remoteAddr: String?): Boolean {
        val address = remoteAddr?.trim()?.takeIf { it.isNotBlank() } ?: return false
        val ipv4Parts = parseIpv4Literal(address)

        if (ipv4Parts != null) {
            return ipv4Parts[0] == 127 ||
                ipv4Parts[0] == 10 ||
                (ipv4Parts[0] == 172 && ipv4Parts[1] in 16..31) ||
                (ipv4Parts[0] == 192 && ipv4Parts[1] == 168) ||
                (ipv4Parts[0] == 169 && ipv4Parts[1] == 254)
        }

        val ipv6 = parseIpv6Literal(address) ?: return false
        val bytes = ipv6.address
        val firstByte = bytes[0].toInt() and 0xff

        return ipv6.isLoopbackAddress ||
            ipv6.isLinkLocalAddress ||
            ipv6.isSiteLocalAddress ||
            firstByte and 0xfe == 0xfc
    }

    private fun isValidIpLiteral(candidate: String): Boolean {
        val value = candidate.trim()
        return value.isNotBlank() &&
            !value.equals("unknown", ignoreCase = true) &&
            (parseIpv4Literal(value) != null || parseIpv6Literal(value) != null)
    }

    private fun parseIpv4Literal(value: String): List<Int>? {
        val parts = value.split(".")

        if (parts.size != 4) {
            return null
        }

        return parts.map { part ->
            if (part.isEmpty() || part.any { !it.isDigit() }) {
                return null
            }

            part.toIntOrNull()?.takeIf { it in 0..255 } ?: return null
        }
    }

    private fun parseIpv6Literal(value: String): Inet6Address? {
        if (!value.contains(":") || value.any { it !in IPV6_LITERAL_CHARS }) {
            return null
        }

        return runCatching { InetAddress.getByName(value) as? Inet6Address }.getOrNull()
    }

    private fun resolveUserId(): String {
        val authentication = SecurityContextHolder.getContext().authentication

        if (authentication == null ||
            !authentication.isAuthenticated ||
            authentication is AnonymousAuthenticationToken
        ) {
            return GUEST_USER_ID
        }

        return authentication.name?.takeIf { it.isNotBlank() } ?: GUEST_USER_ID
    }

    companion object {
        private const val GUEST_USER_ID = "GUEST"
        private val FILTER_MDC_KEYS = listOf("traceId", "eventId", "clientIp", "userId")
        private val IPV6_LITERAL_CHARS = "0123456789abcdefABCDEF:.".toSet()
        private val CLIENT_IP_HEADERS = listOf(
            "X-Forwarded-For",
            "Proxy-Client-IP",
            "WL-Proxy-Client-IP",
            "HTTP_CLIENT_IP",
            "HTTP_X_FORWARDED_FOR",
        )
    }
}
