package com.example.api.security

import com.example.application.redis.RefreshTokenRepository
import com.example.application.security.OAuth2MemberPrincipal
import com.example.application.security.TokenProvider
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.annotation.Value
import org.springframework.security.core.Authentication
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler
import org.springframework.stereotype.Component
import org.springframework.http.ResponseCookie
import org.springframework.web.util.UriComponentsBuilder

@Component
class OAuth2LoginSuccessHandler(
    private val tokenProvider: TokenProvider,
    private val refreshTokenRepository: RefreshTokenRepository,
    @Value("\${app.url:http://localhost:3000}") private val appUrl: String
) : SimpleUrlAuthenticationSuccessHandler() {

    override fun onAuthenticationSuccess(
        request: HttpServletRequest,
        response: HttpServletResponse,
        authentication: Authentication
    ) {
        val principal = authentication.principal as OAuth2MemberPrincipal
        val tokenPair = tokenProvider.generateToken(principal.memberId, principal.role)

        refreshTokenRepository.save(
            principal.memberId,
            tokenPair.refreshToken,
            tokenProvider.getRefreshTokenValiditySeconds()
        )

        val refreshTokenCookie = ResponseCookie.from("refreshToken", tokenPair.refreshToken)
            .httpOnly(true)
            .secure(false)
            .path("/")
            .sameSite("Lax")
            .maxAge(tokenProvider.getRefreshTokenValiditySeconds())
            .build()
        response.addHeader("Set-Cookie", refreshTokenCookie.toString())

        val targetUrl = UriComponentsBuilder.fromUriString("$appUrl/oauth/callback")
            .queryParam("accessToken", tokenPair.accessToken)
            .build()
            .toUriString()

        redirectStrategy.sendRedirect(request, response, targetUrl)
    }
}
