package com.identity.auth.storage;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import javax.imageio.ImageIO;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.identity.auth.infrastructure.storage.AvatarStorage;

class AvatarStorageTest {

    @TempDir
    Path dir;

    private AvatarStorage storage;

    @BeforeEach
    void setUp() {
        storage = new AvatarStorage(dir.toString());
    }

    private static byte[] image(String format, int width, int height) throws Exception {
        BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(image, format, out);
        return out.toByteArray();
    }

    @Test
    void storesAnyAllowedImageAsASquarePng() throws Exception {
        for (String format : new String[] {"png", "jpg"}) {
            String name = storage.store("user-1", image(format, 600, 300));

            assertThat(name).startsWith("user-1-").endsWith(".png");
            BufferedImage stored = ImageIO.read(new ByteArrayInputStream(storage.read(name).orElseThrow()));
            assertThat(stored.getWidth()).isEqualTo(AvatarStorage.SIZE);
            assertThat(stored.getHeight()).isEqualTo(AvatarStorage.SIZE);
        }
    }

    @Test
    void refusesWhatIsNotAPngOrJpeg() throws Exception {
        assertThatThrownBy(() -> storage.store("u", image("gif", 20, 20))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> storage.store("u", "<svg onload=alert(1)/>".getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> storage.store("u", new byte[0])).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void refusesATruncatedImageThatOnlyStartsLikeAPng() {
        byte[] fake = {(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4};
        assertThatThrownBy(() -> storage.store("u", fake)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void refusesUploadsOverTheSizeLimit() {
        byte[] big = new byte[(int) AvatarStorage.MAX_UPLOAD_BYTES + 1];
        assertThatThrownBy(() -> storage.store("u", big)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void neverReadsOrDeletesOutsideItsDirectory() throws Exception {
        assertThatThrownBy(() -> storage.read("../outside.png")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> storage.read("..")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void deleteRemovesTheFileAndToleratesAMissingOne() throws Exception {
        String name = storage.store("u", image("png", 40, 40));
        storage.delete(name);
        storage.delete(name);
        storage.delete(null);

        assertThat(storage.read(name)).isEmpty();
    }
}
