package com.identity.auth.infrastructure.config;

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
import com.identity.auth.application.usecase.RegisterUseCase;
import com.identity.auth.application.usecase.RegisterUseCaseImpl;
import com.identity.auth.application.usecase.RequestPasswordResetUseCase;
import com.identity.auth.application.usecase.RequestPasswordResetUseCaseImpl;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.PasswordResetTokenRepository;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.TenantRepository;
import com.identity.auth.domain.port.out.TokenGenerator;
import com.identity.auth.domain.port.out.UserCredentialRepository;
import com.identity.auth.infrastructure.security.JwtAuthenticationFilter;
import com.identity.auth.infrastructure.security.SpringPasswordEncoderAdapter;
import com.identity.auth.infrastructure.security.TenantFilter;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

import java.util.List;

import static org.springframework.security.config.Customizer.withDefaults;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, TenantFilter tenantFilter, JwtAuthenticationFilter jwtAuthenticationFilter) throws Exception {
        http
                .csrf(csrf -> csrf.disable())
                .cors(withDefaults())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(
                                "/api/auth/login",
                                "/api/auth/register",
                                "/api/auth/refresh",
                                "/api/auth/logout",
                                "/api/auth/reset-password/**",
                                "/api/tenants",
                                "/api/platform/**",
                                "/.well-known/jwks.json",
                                "/.well-known/openid-configuration",
                                "/h2-console/**",
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/v3/api-docs",
                                "/v3/api-docs/**",
                                "/swagger-resources/**",
                                "/webjars/**"
                        ).permitAll()
                        .anyRequest().authenticated())
                // Unauthenticated requests to protected endpoints get 401 (not Spring's default 403), so the
                // client knows to refresh its access token instead of treating it as a permission problem.
                .exceptionHandling(ex -> ex.authenticationEntryPoint(unauthorizedEntryPoint()))
                .headers(headers -> headers.frameOptions(frame -> frame.disable()))
                .addFilterBefore(tenantFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    private AuthenticationEntryPoint unauthorizedEntryPoint() {
        return (request, response, authException) -> {
            boolean expired = Boolean.TRUE.equals(request.getAttribute(JwtAuthenticationFilter.EXPIRED_ATTRIBUTE));
            String message = expired ? "Access token expired" : "Authentication required";
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setHeader("WWW-Authenticate",
                    expired ? "Bearer error=\"invalid_token\", error_description=\"The access token expired\"" : "Bearer");
            response.setContentType("application/json");
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write("{\"status\":401,\"error\":\"Unauthorized\",\"message\":\"" + message + "\"}");
        };
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOriginPatterns(List.of("http://localhost:*", "http://127.0.0.1:*"));
        configuration.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(List.of("*"));
        configuration.setAllowCredentials(true);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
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
    public RegisterUseCase registerUseCase(UserCredentialRepository userCredentialRepository,
                                           PasswordEncoderPort passwordEncoderPort) {
        return new RegisterUseCaseImpl(userCredentialRepository, passwordEncoderPort);
    }

    @Bean
    public ChangePasswordUseCase changePasswordUseCase(UserCredentialRepository userCredentialRepository,
                                                        PasswordEncoderPort passwordEncoderPort) {
        return new ChangePasswordUseCaseImpl(userCredentialRepository, passwordEncoderPort);
    }

    @Bean
    public RequestPasswordResetUseCase requestPasswordResetUseCase(
            UserCredentialRepository userCredentialRepository,
            PasswordResetTokenRepository passwordResetTokenRepository,
            PasswordEncoderPort passwordEncoderPort) {
        return new RequestPasswordResetUseCaseImpl(userCredentialRepository, passwordResetTokenRepository, passwordEncoderPort);
    }

    @Bean
    public ConfirmPasswordResetUseCase confirmPasswordResetUseCase(
            PasswordResetTokenRepository passwordResetTokenRepository,
            UserCredentialRepository userCredentialRepository,
            PasswordEncoderPort passwordEncoderPort) {
        return new ConfirmPasswordResetUseCaseImpl(passwordResetTokenRepository, userCredentialRepository, passwordEncoderPort);
    }
}
