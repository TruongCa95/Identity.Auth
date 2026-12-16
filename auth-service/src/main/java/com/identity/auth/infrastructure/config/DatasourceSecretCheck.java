package com.identity.auth.infrastructure.config;

import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.ConfigurableEnvironment;

/**
 * Refuses to start when the database password was not given. application.yaml reads it from {@code DB_PASSWORD}; when
 * that variable is missing, Spring Boot's binder does not fail but sends the literal text {@code ${DB_PASSWORD}} as the
 * password, and MySQL answers with a misleading "Access denied (using password: YES)". This check runs before any bean
 * (Flyway, the data source) is created and says what is missing instead.
 */
@Configuration(proxyBeanMethods = false)
public class DatasourceSecretCheck {

    static final String PROPERTY = "spring.datasource.password";

    @Bean
    static BeanFactoryPostProcessor datasourcePasswordIsSet(ConfigurableEnvironment environment) {
        return beanFactory -> requirePassword(environment);
    }

    static void requirePassword(ConfigurableEnvironment environment) {
        String password;
        try {
            password = environment.getProperty(PROPERTY);
        } catch (IllegalArgumentException unresolved) {
            password = null;
        }
        if (password != null && !password.contains("${")) {
            return;
        }
        throw new IllegalStateException("""
                The database password is not set. Either:
                  - put it in %USERPROFILE%/.identity-auth/application-local.yaml (spring.datasource.password), read however
                    the service is started; or
                  - give the environment variable DB_PASSWORD (or SPRING_DATASOURCE_PASSWORD):
                  - VS Code: start "Run AuthServiceApplication" from the Run and Debug view (F5); it reads .vscode/launch.json.
                    The "Run" link above main() and the Spring Boot Dashboard do not use that file's env.
                  - PowerShell: $env:DB_PASSWORD = Read-Host "MySQL password"; then .\\mvnw spring-boot:run
                  - IntelliJ: Run > Edit Configurations > Environment variables.""");
    }
}
