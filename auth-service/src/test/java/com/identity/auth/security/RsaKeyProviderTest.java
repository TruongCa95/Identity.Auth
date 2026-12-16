package com.identity.auth.security;

import com.identity.auth.infrastructure.security.jwt.RsaKeyProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Phase S key handling: T-S-K5 (compromised key refused) and T-S-K6 (no silent key generation). */
class RsaKeyProviderTest {

    @Test
    void refusesToStartWithACompromisedSigningKey(@TempDir Path dir) throws Exception {
        String kid = new RsaKeyProvider(dir.toString(), "", true).getKeyId();
        assertThat(Files.readString(dir.resolve("kid.txt")).trim()).isEqualTo(kid);

        // The same key files, restored after the key was declared compromised, must not be usable.
        assertThatThrownBy(() -> new RsaKeyProvider(dir.toString(), "other-kid, " + kid, false))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("compromised");
    }

    @Test
    void refusesToStartWithoutAKeyUnlessGenerationIsAllowed(@TempDir Path dir) {
        assertThatThrownBy(() -> new RsaKeyProvider(dir.toString(), "", false))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("not found");
        assertThat(dir.resolve("private.pem")).doesNotExist();
    }

    @Test
    void generatesAKeyOnlyWhenExplicitlyAllowed(@TempDir Path dir) {
        RsaKeyProvider provider = new RsaKeyProvider(dir.toString(), "", true);
        assertThat(provider.getKeyId()).isNotBlank();
        assertThat(dir.resolve("private.pem")).exists();
    }

    @Test
    void reportsCompromisedKeyIds(@TempDir Path dir) {
        RsaKeyProvider provider = new RsaKeyProvider(dir.toString(), " bad-1 ,bad-2", true);
        assertThat(provider.isCompromised("bad-1")).isTrue();
        assertThat(provider.isCompromised("bad-2")).isTrue();
        assertThat(provider.isCompromised(provider.getKeyId())).isFalse();
        assertThat(provider.isCompromised(null)).isFalse();
    }

    @Test
    void publishesOnlyTheCurrentKeyInJwks(@TempDir Path dir) {
        RsaKeyProvider provider = new RsaKeyProvider(dir.toString(), "bad-1", true);
        assertThat(provider.getJwks().toString()).contains(provider.getKeyId()).doesNotContain("bad-1");
    }
}
