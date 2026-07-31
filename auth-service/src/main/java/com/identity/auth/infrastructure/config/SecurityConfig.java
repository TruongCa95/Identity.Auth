package com.identity.auth.infrastructure.config;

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
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.domain.port.out.RefreshTokenRepository;
import com.identity.auth.domain.port.out.TenantRepository;
import com.identity.auth.domain.port.out.TokenGenerator;
import com.identity.auth.domain.port.out.UserCredentialRepository;
import com.identity.auth.infrastructure.security.JwtAuthenticationFilter;
import com.identity.auth.infrastructure.security.SpringPasswordEncoderAdapter;
import com.identity.auth.infrastructure.security.TenantFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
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
                                "/api/auth/reset-password",
                                "/api/tenants",
                                "/api/platform/**",
                                "/.well-known/jwks.json",
                                "/h2-console/**",
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/v3/api-docs",
                                "/v3/api-docs/**",
                                "/swagger-resources/**",
                                "/webjars/**"
                        ).permitAll()
                        .anyRequest().authenticated())
                .headers(headers -> headers.frameOptions(frame -> frame.disable()))
                .addFilterBefore(tenantFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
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
}
