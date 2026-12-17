package com.identity.auth.infrastructure.config;

import com.identity.auth.infrastructure.mail.SmtpPasswordResetCodeSender;
import com.identity.auth.domain.port.out.PasswordResetCodeSender;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.beans.factory.ObjectProvider;
import java.util.ArrayList;
import java.util.List;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import com.identity.auth.application.usecase.ChangePasswordUseCase;
import com.identity.auth.application.usecase.ChangePasswordUseCaseImpl;
import com.identity.auth.application.usecase.ConfirmPasswordResetUseCase;
import com.identity.auth.application.usecase.ConfirmPasswordResetUseCaseImpl;
import com.identity.auth.application.usecase.GetTenantsUseCase;
import com.identity.auth.application.usecase.GetTenantsUseCaseImpl;
import com.identity.auth.application.usecase.LoginUseCase;
import com.identity.auth.application.usecase.LoginUseCaseImpl;
import com.identity.auth.application.usecase.LogoutUseCase;
import com.identity.auth.application.usecase.LogoutUseCaseImpl;
import com.identity.auth.application.usecase.RefreshTokenUseCase;
import com.identity.auth.application.usecase.RefreshTokenUseCaseImpl;
import com.identity.auth.application.usecase.RequestPasswordResetUseCase;
import com.identity.auth.application.usecase.RequestPasswordResetUseCaseImpl;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.PasswordResetTokenRepository;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.TenantRepository;
import com.identity.auth.domain.port.out.TokenGenerator;
import com.identity.auth.domain.port.out.UserCredentialRepository;
import com.identity.auth.infrastructure.security.JwtAuthenticationFilter;
import com.identity.auth.infrastructure.security.JwtAuthenticationFilter.Kind;
import com.identity.auth.infrastructure.security.OriginCheckFilter;
import com.identity.auth.infrastructure.security.SpringPasswordEncoderAdapter;
import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;
import com.identity.auth.infrastructure.security.ratelimit.RateLimitFilter;
import com.identity.auth.infrastructure.security.ratelimit.RateLimiter;

import jakarta.servlet.http.HttpServletResponse;

/**
 * Five security chains, tried in order; the first whose matcher fits the request handles it.
 * <ol>
 *   <li><b>Token issuance</b> (login, refresh, logout, password reset, {@code /oauth2/token}): no bearer token is
 *       ever read, so a stale or forged one cannot break them. Per-IP rate limits; refresh and logout also need an
 *       allowed {@code Origin}.</li>
 *   <li><b>Public</b>: JWKS, OpenID metadata, {@code GET /api/tenants}, {@code /error}, and API docs if enabled.</li>
 *   <li><b>Internal</b> ({@code /internal/**}): only service tokens ({@code aud=auth-internal-api}).</li>
 *   <li><b>Admin API</b> ({@code /api/admin/**}, {@code /api/platform/**}, change-password): only user tokens for
 *       {@code aud=auth-api}. A business-API token ({@code core-platform-api}) is not accepted here.</li>
 *   <li><b>Default</b>: everything else is denied (403).</li>
 * </ol>
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

    static final String[] TOKEN_ISSUANCE_ENDPOINTS = {
            "/api/auth/login",
            "/api/auth/refresh",
            "/api/auth/logout",
            "/api/auth/reset-password/**",
            "/oauth2/token"
    };

    static final String[] PUBLIC_ENDPOINTS = {
            "/.well-known/jwks.json",
            "/.well-known/openid-configuration",
            "/api/tenants",
            "/error"
    };

    static final String[] API_DOC_ENDPOINTS = {
            "/swagger-ui/**",
            "/swagger-ui.html",
            "/v3/api-docs",
            "/v3/api-docs/**",
            "/swagger-resources/**",
            "/webjars/**"
    };

    static final String[] INTERNAL_ENDPOINTS = {"/internal/**"};

    static final String[] ADMIN_API_ENDPOINTS = {
            "/api/admin/**",
            "/api/platform/**",
            "/api/profile/**",
            "/api/auth/change-password"
    };

    private final String issuer;

    public SecurityConfig(@Value("${jwt.issuer:https://auth.company.com}") String issuer) {
        this.issuer = issuer;
    }

    @Bean
    @Order(1)
    public SecurityFilterChain tokenIssuanceChain(HttpSecurity http,
                                                  RateLimiter rateLimiter,
                                                  @Value("${cors.allowed-origin-patterns:http://localhost:*,http://127.0.0.1:*}")
                                                  List<String> allowedOriginPatterns) throws Exception {
        stateless(http.securityMatcher(TOKEN_ISSUANCE_ENDPOINTS))
                .cors(cors -> { })
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .addFilterBefore(new RateLimitFilter(rateLimiter), AnonymousAuthenticationFilter.class)
                .addFilterBefore(new OriginCheckFilter(allowedOriginPatterns), AnonymousAuthenticationFilter.class);
        return http.build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain publicChain(HttpSecurity http,
                                           @Value("${springdoc.api-docs.enabled:false}") boolean apiDocsEnabled) throws Exception {
        List<String> paths = new ArrayList<>(List.of(PUBLIC_ENDPOINTS));
        if (apiDocsEnabled) {
            // API docs are public only where they are switched on (local development); otherwise the default
            // chain denies them.
            paths.addAll(List.of(API_DOC_ENDPOINTS));
        }
        stateless(http.securityMatcher(paths.toArray(String[]::new)))
                .cors(cors -> { })
                .authorizeHttpRequests(auth -> {
                    auth.requestMatchers(HttpMethod.GET, "/api/tenants").permitAll();
                    auth.requestMatchers("/api/tenants").denyAll();
                    auth.anyRequest().permitAll();
                })
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint((req, res, e) -> writeError(res, 403, "Forbidden", "Access denied"))
                        .accessDeniedHandler(forbidden()));
        return http.build();
    }

    @Bean
    @Order(3)
    public SecurityFilterChain internalChain(HttpSecurity http,
                                             RsaKeyProvider rsaKeyProvider,
                                             @Value("${jwt.audiences.internal:auth-internal-api}") String audience) throws Exception {
        stateless(http.securityMatcher(INTERNAL_ENDPOINTS))
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .exceptionHandling(ex -> ex.authenticationEntryPoint(unauthorized()).accessDeniedHandler(forbidden()))
                .addFilterBefore(new JwtAuthenticationFilter(rsaKeyProvider, issuer, audience, Kind.SERVICE),
                        UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    @Bean
    @Order(4)
    public SecurityFilterChain adminApiChain(HttpSecurity http,
                                             RsaKeyProvider rsaKeyProvider,
                                             @Value("${jwt.audiences.admin:auth-api}") String audience) throws Exception {
        stateless(http.securityMatcher(ADMIN_API_ENDPOINTS))
                .cors(cors -> { })
                // Authentication only; the controllers check the caller's roles in the database
                // (@PreAuthorize("@access...")).
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .exceptionHandling(ex -> ex.authenticationEntryPoint(unauthorized()).accessDeniedHandler(forbidden()))
                .addFilterBefore(new JwtAuthenticationFilter(rsaKeyProvider, issuer, audience, Kind.USER),
                        UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    @Bean
    @Order(5)
    public SecurityFilterChain defaultDenyChain(HttpSecurity http) throws Exception {
        stateless(http)
                .authorizeHttpRequests(auth -> auth.anyRequest().denyAll())
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint((req, res, e) -> writeError(res, 403, "Forbidden", "Access denied"))
                        .accessDeniedHandler(forbidden()));
        return http.build();
    }

    private static HttpSecurity stateless(HttpSecurity http) throws Exception {
        return http
                // No cookies authenticate these chains except the refresh cookie, which is guarded by
                // SameSite=Strict and OriginCheckFilter; bearer tokens are not sent automatically by browsers.
                .csrf(csrf -> csrf.disable())
                .httpBasic(basic -> basic.disable())
                .formLogin(form -> form.disable())
                .logout(logout -> logout.disable())
                .requestCache(cache -> cache.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
    }

    /**
     * Unauthenticated requests to protected endpoints get 401 (not 403), so the client knows to refresh its access
     * token instead of treating it as a permission problem.
     */
    private static AuthenticationEntryPoint unauthorized() {
        return (request, response, authException) -> {
            boolean expired = Boolean.TRUE.equals(request.getAttribute(JwtAuthenticationFilter.EXPIRED_ATTRIBUTE));
            response.setHeader("WWW-Authenticate",
                    expired ? "Bearer error=\"invalid_token\", error_description=\"The access token expired\"" : "Bearer");
            writeError(response, 401, "Unauthorized", expired ? "Access token expired" : "Authentication required");
        };
    }

    private static AccessDeniedHandler forbidden() {
        return (request, response, e) -> writeError(response, 403, "Forbidden", "Access denied");
    }

    private static void writeError(HttpServletResponse response, int status, String error, String message)
            throws java.io.IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write("{\"status\":" + status + ",\"error\":\"" + error + "\",\"message\":\"" + message + "\"}");
    }

    /** Browsers may call only the user-facing API paths; service endpoints get no CORS headers. */
    @Bean
    public CorsConfigurationSource corsConfigurationSource(
            @Value("${cors.allowed-origin-patterns:http://localhost:*,http://127.0.0.1:*}") List<String> allowedOriginPatterns) {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOriginPatterns(allowedOriginPatterns);
        configuration.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        configuration.setAllowCredentials(true);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/**", configuration);
        return source;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public PasswordEncoderPort passwordEncoderPort(PasswordEncoder passwordEncoder) {
        return new SpringPasswordEncoderAdapter(passwordEncoder);
    }

    @Bean
    public GetTenantsUseCase getTenantsUseCase(TenantRepository tenantRepository) {
        return new GetTenantsUseCaseImpl(tenantRepository);
    }

    @Bean
    public LoginUseCase loginUseCase(UserCredentialRepository userCredentialRepository,
                                     PasswordEncoderPort passwordEncoderPort,
                                     TokenGenerator tokenGenerator,
                                     RefreshTokenRepository refreshTokenRepository) {
        return new LoginUseCaseImpl(userCredentialRepository, passwordEncoderPort, tokenGenerator, refreshTokenRepository);
    }

    @Bean
    public RefreshTokenUseCase refreshTokenUseCase(RefreshTokenRepository refreshTokenRepository,
                                                   UserCredentialRepository userCredentialRepository,
                                                   TokenGenerator tokenGenerator) {
        return new RefreshTokenUseCaseImpl(refreshTokenRepository, userCredentialRepository, tokenGenerator);
    }

    @Bean
    public LogoutUseCase logoutUseCase(RefreshTokenRepository refreshTokenRepository) {
        return new LogoutUseCaseImpl(refreshTokenRepository);
    }

    @Bean
    public ChangePasswordUseCase changePasswordUseCase(UserCredentialRepository userCredentialRepository,
                                                        PasswordEncoderPort passwordEncoderPort,
                                                        RefreshTokenRepository refreshTokenRepository) {
        return new ChangePasswordUseCaseImpl(userCredentialRepository, passwordEncoderPort, refreshTokenRepository);
    }

    @Bean
    public RequestPasswordResetUseCase requestPasswordResetUseCase(
            UserCredentialRepository userCredentialRepository,
            PasswordResetTokenRepository passwordResetTokenRepository,
            PasswordEncoderPort passwordEncoderPort,
            PasswordResetCodeSender passwordResetCodeSender,
            @Value("${auth.password-reset.expose-otp:false}") boolean exposeOtp) {
        return new RequestPasswordResetUseCaseImpl(userCredentialRepository, passwordResetTokenRepository,
                passwordEncoderPort, passwordResetCodeSender, exposeOtp);
    }

    /** Emails reset codes through spring.mail.* (MAIL_HOST ...); without a mail server it only logs a warning. */
    @Bean
    public PasswordResetCodeSender passwordResetCodeSender(
            ObjectProvider<JavaMailSender> mailSender,
            @Value("${spring.mail.host:}") String mailHost,
            @Value("${auth.mail.from:}") String from,
            @Value("${auth.mail.app-name:Timesheet}") String appName) {
        return new SmtpPasswordResetCodeSender(mailHost.isBlank() ? null : mailSender.getIfAvailable(), from, appName);
    }

    @Bean
    public ConfirmPasswordResetUseCase confirmPasswordResetUseCase(
            PasswordResetTokenRepository passwordResetTokenRepository,
            UserCredentialRepository userCredentialRepository,
            PasswordEncoderPort passwordEncoderPort,
            RefreshTokenRepository refreshTokenRepository) {
        return new ConfirmPasswordResetUseCaseImpl(passwordResetTokenRepository, userCredentialRepository,
                passwordEncoderPort, refreshTokenRepository);
    }
}
