package com.accessshield.controller;

import com.accessshield.dto.AuthDtos.*;
import com.accessshield.dto.UserDto;
import com.accessshield.security.AuthUser;
import com.accessshield.security.ClientInfo;
import com.accessshield.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService auth;

    public AuthController(AuthService auth) {
        this.auth = auth;
    }

    @PostMapping("/register")
    public ResponseEntity<UserDto> register(@Valid @RequestBody RegisterRequest req, HttpServletRequest http) {
        return ResponseEntity.status(HttpStatus.CREATED).body(auth.register(req, ClientInfo.of(http)));
    }

    @PostMapping("/login")
    public AuthResponse login(@Valid @RequestBody LoginRequest req, HttpServletRequest http) {
        return auth.login(req, ClientInfo.of(http));
    }

    @PostMapping("/mfa/verify")
    public AuthResponse verifyMfa(@Valid @RequestBody MfaVerifyRequest req, HttpServletRequest http) {
        return auth.verifyMfa(req, ClientInfo.of(http));
    }

    @PostMapping("/logout")
    public Map<String, String> logout(@AuthenticationPrincipal AuthUser user, HttpServletRequest http) {
        auth.logout(user, ClientInfo.of(http));
        return Map.of("message", "Signed out.");
    }
}
