package com.identity.auth.config;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.Method;

import org.junit.jupiter.api.Test;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.mock.env.MockEnvironment;

import com.identity.auth.infrastructure.config.DatasourceSecretCheck;

class DatasourceSecretCheckTest {

    private static void check(ConfigurableEnvironment environment) throws Throwable {
        Method m = DatasourceSecretCheck.class.getDeclaredMethod("requirePassword", ConfigurableEnvironment.class);
        m.setAccessible(true);
        try {
            m.invoke(null, environment);
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw e.getCause();
        }
    }

    @Test
    void aMissingDbPasswordStopsTheStartWithAClearMessage() {
        MockEnvironment env = new MockEnvironment().withProperty("spring.datasource.password", "${DB_PASSWORD}");
        assertThatThrownBy(() -> check(env)).isInstanceOf(IllegalStateException.class).hasMessageContaining("DB_PASSWORD");
    }

    @Test
    void aGivenPasswordPasses() {
        MockEnvironment env = new MockEnvironment()
                .withProperty("spring.datasource.password", "${DB_PASSWORD}")
                .withProperty("DB_PASSWORD", "from-the-environment");
        assertThatCode(() -> check(env)).doesNotThrowAnyException();
        // The in-memory test database has an empty password: that is a given password too.
        assertThatCode(() -> check(new MockEnvironment().withProperty("spring.datasource.password", ""))).doesNotThrowAnyException();
    }
}
