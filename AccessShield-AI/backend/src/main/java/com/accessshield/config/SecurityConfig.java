package com.accessshield.config;

import com.accessshield.detection.PayloadInspector;
import com.accessshield.detection.RuleService;
import com.accessshield.detection.SecurityMonitor;
import com.accessshield.repository.UserSessionRepository;
import com.accessshield.security.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.Arrays;
import java.util.List;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Value("${app.security.cors-allowed-origins}")
    private String corsOrigins;

    @Value("${app.security.trust-forwarded-headers:false}")
    private boolean trustForwardedHeaders;

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    // ---- custom filters (created as beans, but NOT auto-registered as plain servlet filters) ----

    @Bean
    public RequestMetadataFilter requestMetadataFilter(SimulationKeyHolder keyHolder) {
        return new RequestMetadataFilter(keyHolder, trustForwardedHeaders);
    }

    @Bean
    public RateLimitFilter rateLimitFilter(RuleService rules, SecurityMonitor monitor) {
        return new RateLimitFilter(rules, monitor);
    }

    @Bean
    public JwtAuthFilter jwtAuthFilter(JwtService jwt, UserSessionRepository sessions, SecurityMonitor monitor) {
        return new JwtAuthFilter(jwt, sessions, monitor);
    }

    @Bean
    public InputInspectionFilter inputInspectionFilter(PayloadInspector inspector, SecurityMonitor monitor, RuleService rules) {
        return new InputInspectionFilter(inspector, monitor, rules);
    }

    @Bean
    public FilterRegistrationBean<RequestMetadataFilter> disableMeta(RequestMetadataFilter f) { return disabled(f); }

    @Bean
    public FilterRegistrationBean<RateLimitFilter> disableRate(RateLimitFilter f) { return disabled(f); }

    @Bean
    public FilterRegistrationBean<JwtAuthFilter> disableJwt(JwtAuthFilter f) { return disabled(f); }

    @Bean
    public FilterRegistrationBean<InputInspectionFilter> disableInspect(InputInspectionFilter f) { return disabled(f); }

    private static <T extends jakarta.servlet.Filter> FilterRegistrationBean<T> disabled(T filter) {
        FilterRegistrationBean<T> reg = new FilterRegistrationBean<>(filter);
        reg.setEnabled(false);
        return reg;
    }

    @Bean
    public SecurityErrorHandlers securityErrorHandlers(SecurityMonitor monitor, RuleService rules) {
        return new SecurityErrorHandlers(monitor, rules);
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
                                           RequestMetadataFilter metadataFilter,
                                           RateLimitFilter rateLimitFilter,
                                           JwtAuthFilter jwtAuthFilter,
                                           InputInspectionFilter inspectionFilter,
                                           SecurityErrorHandlers errorHandlers) throws Exception {
        http
                // Stateless JWT in the Authorization header (no cookies), so CSRF protection is not needed.
                .csrf(csrf -> csrf.disable())
                .cors(c -> c.configurationSource(corsConfigurationSource()))
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .httpBasic(b -> b.disable())
                .formLogin(f -> f.disable())
                .headers(h -> h
                        .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'none'; frame-ancestors 'none'"))
                        .frameOptions(f -> f.deny())
                        .referrerPolicy(r -> r.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
                        .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31536000)))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                        .requestMatchers("/error").permitAll()
                        .requestMatchers("/api/public/**").permitAll()
                        .requestMatchers("/api/auth/register", "/api/auth/login", "/api/auth/mfa/verify").permitAll()
                        .requestMatchers("/api/admin/**", "/api/simulation/**", "/api/resources/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .exceptionHandling(e -> e
                        .authenticationEntryPoint(errorHandlers)
                        .accessDeniedHandler(errorHandlers))
                .addFilterBefore(metadataFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterAfter(rateLimitFilter, RequestMetadataFilter.class)
                .addFilterAfter(jwtAuthFilter, RateLimitFilter.class)
                .addFilterAfter(inspectionFilter, JwtAuthFilter.class);
        return http.build();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOrigins(Arrays.stream(corsOrigins.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList());
        cfg.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        cfg.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        cfg.setExposedHeaders(List.of("Retry-After", "Content-Disposition"));
        cfg.setAllowCredentials(false);
        cfg.setMaxAge(3600L);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/**", cfg);
        return source;
    }

    @Configuration
    static class Housekeeping {
        private final RateLimitFilter rateLimitFilter;

        Housekeeping(RateLimitFilter rateLimitFilter) {
            this.rateLimitFilter = rateLimitFilter;
        }

        @Scheduled(fixedDelay = 300_000)
        public void cleanRateLimiter() {
            rateLimitFilter.cleanup();
        }
    }
}
