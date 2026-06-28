package com.example.config

import com.example.application.common.LoggingUtil
import com.example.application.security.CustomUserDetails
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.MDC
import org.slf4j.LoggerFactory
import org.springframework.security.authentication.AnonymousAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.UUID

@Component
class MDCLoggingFilter : OncePerRequestFilter() {

    companion object {
        private val log = LoggerFactory.getLogger(MDCLoggingFilter::class.java)
        private const val GUEST_USER_ID = "GUEST"
        private val CLIENT_IP_HEADERS = listOf(
            "X-Forwarded-For",
            "Proxy-Client-IP",
            "WL-Proxy-Client-IP",
            "HTTP_CLIENT_IP",
            "HTTP_X_FORWARDED_FOR",
        )
        private val MDC_KEYS = listOf("traceId", "eventId", "clientIp", "userId")
    }

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        chain: FilterChain
    ) {
        val startedAt = System.currentTimeMillis()
        val clientIp = resolveClientIp(request)
        var failure: Exception? = null

        try {
            MDC.put("traceId", UUID.randomUUID().toString())
            MDC.put("eventId", LoggingUtil.generateEventId())
            MDC.put("clientIp", clientIp)
            MDC.put("userId", resolveUserId())

            log.info("[REQ START] method=${request.method} uri=${request.requestURI} clientIp=$clientIp userId=${MDC.get("userId")}")

            chain.doFilter(request, response)
        } catch (ex: Exception) {
            failure = ex
            throw ex
        } finally {
            val durationMs = System.currentTimeMillis() - startedAt
            MDC.put("userId", resolveUserId())
            val logThrownSuccessAsError = failure != null && response.status < 400
            val status = if (logThrownSuccessAsError) {
                HttpServletResponse.SC_INTERNAL_SERVER_ERROR
            } else {
                response.status
            }

            val message =
                "[REQ END] method=${request.method} uri=${request.requestURI} status=$status durationMs=$durationMs clientIp=$clientIp userId=${MDC.get("userId")}"
            if (logThrownSuccessAsError) {
                log.error(message)
            } else if (status >= 400) {
                log.warn(message)
            } else {
                log.info(message)
            }

            MDC_KEYS.forEach(MDC::remove)
        }
    }

    override fun shouldNotFilter(request: HttpServletRequest): Boolean {
        val path = request.requestURI
        return !path.isApiPath() || path.isSwaggerPath()
    }

    private fun String.isApiPath(): Boolean =
        this == "/api" || startsWith("/api/")

    private fun String.isSwaggerPath(): Boolean =
        startsWith("/v3/api-docs/") ||
            this == "/v3/api-docs" ||
            startsWith("/swagger-ui/") ||
            this == "/swagger-ui.html"

    private fun resolveClientIp(request: HttpServletRequest): String {
        if (!request.remoteAddr.isTrustedProxyAddress()) {
            return request.remoteAddr
        }

        return CLIENT_IP_HEADERS.asSequence()
            .mapNotNull { header -> request.getHeader(header).firstIpLiteralOrNull() }
            .firstOrNull()
            ?: request.remoteAddr
    }

    private fun String?.firstIpLiteralOrNull(): String? =
        this
            ?.split(",")
            ?.firstOrNull()
            ?.trim()
            ?.takeIf { it.isNotEmpty() && !it.equals("unknown", ignoreCase = true) }
            ?.takeIf { it.isIpLiteral() }

    private fun String.isTrustedProxyAddress(): Boolean {
        val address = parseIpLiteral() ?: return false
        return address.isLoopbackAddress ||
            address.isSiteLocalAddress ||
            address.isLinkLocalAddress ||
            address.isUniqueLocalIpv6Address()
    }

    private fun String.isIpLiteral(): Boolean =
        parseIpLiteral() != null

    private fun String.parseIpLiteral(): InetAddress? =
        when {
            isStrictIpv4Literal() -> parseIpv4Literal()
            isStrictIpv6Literal() -> runCatching { InetAddress.getByName(this) }
                .getOrNull()
                ?.takeIf { it is Inet6Address }
            else -> null
        }

    private fun String.isStrictIpv4Literal(): Boolean {
        val parts = split(".")
        return parts.size == 4 &&
            parts.all { part ->
                part.isNotEmpty() &&
                    part.all(Char::isDigit) &&
                    part.toIntOrNull()?.let { it in 0..255 } == true
            }
    }

    private fun String.parseIpv4Literal(): Inet4Address? {
        val bytes = split(".").map { it.toInt().toByte() }.toByteArray()
        return InetAddress.getByAddress(bytes) as? Inet4Address
    }

    private fun String.isStrictIpv6Literal(): Boolean =
        contains(":") && all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }

    private fun InetAddress.isUniqueLocalIpv6Address(): Boolean =
        this is Inet6Address && (address.first().toInt() and 0xff and 0xfe) == 0xfc

    private fun resolveUserId(): String {
        val authentication = SecurityContextHolder.getContext().authentication
        return if (authentication.isUsableAuthentication()) {
            when (val principal = authentication?.principal) {
                is CustomUserDetails -> principal.memberDto.id.toString()
                is String -> principal
                else -> authentication?.name
            } ?: GUEST_USER_ID
        } else {
            GUEST_USER_ID
        }
    }

    private fun Authentication?.isUsableAuthentication(): Boolean =
        this != null && isAuthenticated && this !is AnonymousAuthenticationToken
}
