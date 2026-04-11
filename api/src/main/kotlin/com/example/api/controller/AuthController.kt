package com.example.api.controller

import com.example.api.common.ApiResponse
import com.example.api.dto.auth.AuthRequests
import com.example.api.dto.auth.AuthResponses
import com.example.application.auth.AuthCommand
import com.example.application.auth.AuthService
import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

@RestController
@RequestMapping("/api/v1/auth")
class AuthController(
    private val authService: AuthService
) {

    @PostMapping("/email/send-code")
    fun sendVerificationCode(
        @Valid @RequestBody request: AuthRequests.SendVerificationCodeRequest
    ): ResponseEntity<ApiResponse<Unit>> {
        authService.sendVerificationCode(AuthCommand.SendVerificationCode(request.email))
        return ResponseEntity.ok(ApiResponse.empty(Unit))
    }

    @PostMapping("/email/verify-code")
    fun verifyEmailCode(
        @Valid @RequestBody request: AuthRequests.VerifyEmailCodeRequest
    ): ResponseEntity<ApiResponse<Unit>> {
        authService.verifyEmailCode(AuthCommand.VerifyEmailCode(request.email, request.code))
        return ResponseEntity.ok(ApiResponse.empty(Unit))
    }

    @PostMapping("/signup")
    fun signUp(
        @Valid @RequestBody request: AuthRequests.SignUpRequest
    ): ResponseEntity<ApiResponse<Unit>> {
        authService.signUp(AuthCommand.SignUp(request.email, request.password))
        return ResponseEntity
            .status(HttpStatus.CREATED)
            .body(ApiResponse.empty(Unit))
    }

    @PostMapping("/login")
    fun login(
        @Valid @RequestBody request: AuthRequests.LoginRequest
    ): ResponseEntity<ApiResponse<AuthResponses.TokenResponse>> {
        val result = authService.login(AuthCommand.Login(request.email, request.password))
        return ResponseEntity.ok(ApiResponse.ok(AuthResponses.TokenResponse.from(result)))
    }

    @PostMapping("/reissue")
    fun reissue(
        @Valid @RequestBody request: AuthRequests.ReissueRequest
    ): ResponseEntity<ApiResponse<AuthResponses.TokenResponse>> {
        val result = authService.reissue(AuthCommand.Reissue(request.refreshToken))
        return ResponseEntity.ok(ApiResponse.ok(AuthResponses.TokenResponse.from(result)))
    }

    @PostMapping("/logout")
    fun logout(
        @AuthenticationPrincipal userId: String
    ): ResponseEntity<ApiResponse<Unit>> {
        authService.logout(userId)
        return ResponseEntity.ok(ApiResponse.empty(Unit))
    }
}
