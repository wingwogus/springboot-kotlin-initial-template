package com.example.config

import com.example.application.common.LoggingUtil
import com.example.application.security.OAuth2MemberPrincipal
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.MDC
import org.springframework.security.core.Authentication
import org.springframework.security.authentication.AnonymousAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.UUID

@Component
class MDCLoggingFilter : OncePerRequestFilter() {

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
        filterChain: FilterChain
    ) {
        val startedAt = System.currentTimeMillis()
        val clientIp = resolveClientIp(request)
        var failure: Exception? = null

        try {
            MDC.put("traceId", UUID.randomUUID().toString())
            MDC.put("eventId", LoggingUtil.generateEventId())
            MDC.put("clientIp", clientIp)
            MDC.put("userId", resolveUserId())

            logger.info("[REQ START] ${request.method} ${request.requestURI} clientIp=$clientIp userId=${MDC.get("userId")}")

            filterChain.doFilter(request, response)
        } catch (exception: Exception) {
            failure = exception
            throw exception
        } finally {
            MDC.put("userId", resolveUserId())

            val durationMs = System.currentTimeMillis() - startedAt
            val status = if (failure != null && response.status < HttpServletResponse.SC_BAD_REQUEST) {
                HttpServletResponse.SC_INTERNAL_SERVER_ERROR
            } else {
                response.status
            }
            val message =
                "[REQ END] ${request.method} ${request.requestURI} status=$status durationMs=$durationMs clientIp=$clientIp userId=${MDC.get("userId")}"

            if (failure != null && response.status < HttpServletResponse.SC_BAD_REQUEST) {
                logger.error(message, failure)
            } else if (status >= HttpServletResponse.SC_BAD_REQUEST) {
                logger.warn(message)
            } else {
                logger.info(message)
            }

            FILTER_MDC_KEYS.forEach(MDC::remove)
        }
    }

    private fun resolveClientIp(request: HttpServletRequest): String {
        if (!request.remoteAddr.isTrustedProxyAddress()) {
            return request.remoteAddr
        }

        val forwardedFor = CLIENT_IP_HEADERS
            .asSequence()
            .mapNotNull { headerName -> request.getHeader(headerName).firstForwardedIpOrNull() }
            .firstOrNull()

        return forwardedFor ?: request.remoteAddr
    }

    private fun String?.firstForwardedIpOrNull(): String? {
        return this
            ?.split(",")
            ?.firstOrNull()
            ?.trim()
            ?.takeIf { it.isValidIpLiteral() }
            ?.takeIf { !it.equals("unknown", ignoreCase = true) }
    }

    private fun String?.isTrustedProxyAddress(): Boolean {
        val address = this?.parseIpLiteral() ?: return false
        return address.isLoopbackAddress ||
            address.isSiteLocalAddress ||
            address.isLinkLocalAddress ||
            address.isUniqueLocalIpv6()
    }

    private fun String.isValidIpLiteral(): Boolean {
        return parseIpLiteral() != null
    }

    private fun String.parseIpLiteral(): InetAddress? {
        val value = trim()
        if (value.isBlank() || value.equals("unknown", ignoreCase = true)) {
            return null
        }

        return when {
            IPV4_PATTERN.matches(value) -> parseIpv4Literal(value)
            value.contains(":") && IPV6_CANDIDATE_PATTERN.matches(value) -> runCatching {
                InetAddress.getByName(value)
            }.getOrNull()?.takeIf { it is Inet6Address || it is Inet4Address }
            else -> null
        }
    }

    private fun parseIpv4Literal(value: String): InetAddress? {
        val octets = value.split(".")
        if (octets.size != 4) {
            return null
        }

        val bytes = octets.map { octet ->
            octet.toIntOrNull()?.takeIf { it in 0..255 }?.toByte() ?: return null
        }.toByteArray()

        return InetAddress.getByAddress(bytes)
    }

    private fun InetAddress.isUniqueLocalIpv6(): Boolean {
        if (this !is Inet6Address) {
            return false
        }

        val firstByte = address.first().toInt() and 0xff
        return firstByte in 0xfc..0xfd
    }

    private fun resolveUserId(): String {
        val authentication = SecurityContextHolder.getContext().authentication
        if (
            authentication == null ||
            !authentication.isAuthenticated ||
            authentication is AnonymousAuthenticationToken
        ) {
            return GUEST_USER
        }

        return authentication.toUserId()
    }

    private fun Authentication.toUserId(): String {
        return when (val principal = principal) {
            is OAuth2MemberPrincipal -> principal.memberId.toString()
            is String -> principal.takeIf { it.isSafeStringPrincipal() } ?: GUEST_USER
            else -> GUEST_USER
        }
    }

    private fun String.isSafeStringPrincipal(): Boolean {
        return isNotBlank() &&
            !equals("anonymous", ignoreCase = true) &&
            !equals("anonymousUser", ignoreCase = true)
    }

    private companion object {
        const val GUEST_USER = "GUEST"
        val FILTER_MDC_KEYS = listOf("traceId", "eventId", "clientIp", "userId")
        val CLIENT_IP_HEADERS = listOf(
            "X-Forwarded-For",
            "Proxy-Client-IP",
            "WL-Proxy-Client-IP",
            "HTTP_CLIENT_IP",
            "HTTP_X_FORWARDED_FOR"
        )
        val IPV4_PATTERN = Regex("""\d{1,3}(?:\.\d{1,3}){3}""")
        val IPV6_CANDIDATE_PATTERN = Regex("""[0-9A-Fa-f:.%]+""")
    }
}
