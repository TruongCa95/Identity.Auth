package com.identity.auth.infrastructure.storage;

import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Iterator;
import java.util.Optional;
import java.util.UUID;

import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Profile pictures as files on disk. An upload is never stored as sent: it must be a real PNG or JPEG of sane size,
 * and it is decoded, cropped to a centred square, scaled to {@value #SIZE} px and written again as PNG. That removes
 * metadata and anything appended to the file, and means every stored file has a known type. File names are generated
 * here (never taken from the client), so a request cannot choose a path.
 */
@Component
public class AvatarStorage {

    /** Side of the stored square image, in pixels. */
    public static final int SIZE = 256;
    /** Largest upload accepted, in bytes (the controller's multipart limit is set to the same value). */
    public static final long MAX_UPLOAD_BYTES = 2L * 1024 * 1024;
    /** Largest width or height accepted, so a small file cannot decode into a huge bitmap. */
    private static final int MAX_SOURCE_SIDE = 4096;

    private final Path directory;

    public AvatarStorage(@Value("${profile.avatar-dir:./data/avatars}") String directory) {
        this.directory = Path.of(directory).toAbsolutePath().normalize();
    }

    /** Validates and stores a new picture for the user; returns the generated file name. Throws {@link IllegalArgumentException} for a bad upload. */
    public String store(String userId, byte[] upload) {
        if (upload == null || upload.length == 0) {
            throw new IllegalArgumentException("Chưa chọn ảnh.");
        }
        if (upload.length > MAX_UPLOAD_BYTES) {
            throw new IllegalArgumentException("Ảnh quá lớn (tối đa 2 MB).");
        }
        if (!isPng(upload) && !isJpeg(upload)) {
            throw new IllegalArgumentException("Chỉ chấp nhận ảnh PNG hoặc JPEG.");
        }
        byte[] png = toSquarePng(decode(upload));
        String fileName = userId + "-" + UUID.randomUUID() + ".png";
        try {
            Files.createDirectories(directory);
            Path target = resolve(fileName);
            Path temp = Files.createTempFile(directory, "upload-", ".tmp");
            try {
                Files.write(temp, png);
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(temp);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Could not store the avatar", e);
        }
        return fileName;
    }

    /** The stored picture, if the file exists. */
    public Optional<byte[]> read(String fileName) {
        if (fileName == null || fileName.isBlank()) {
            return Optional.empty();
        }
        try {
            Path file = resolve(fileName);
            return Files.isRegularFile(file) ? Optional.of(Files.readAllBytes(file)) : Optional.empty();
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read the avatar", e);
        }
    }

    /** Removes a stored picture; a missing file is not an error. */
    public void delete(String fileName) {
        if (fileName == null || fileName.isBlank()) {
            return;
        }
        try {
            Files.deleteIfExists(resolve(fileName));
        } catch (IOException e) {
            // An orphaned file is harmless (nothing references it); the user's change must not fail because of it.
        }
    }

    /** The file inside the avatar directory; anything that would leave it is refused. */
    private Path resolve(String fileName) {
        Path file = directory.resolve(fileName).normalize();
        if (!file.startsWith(directory) || file.equals(directory)) {
            throw new IllegalArgumentException("Invalid avatar file name");
        }
        return file;
    }

    private static BufferedImage decode(byte[] upload) {
        try (ImageInputStream input = ImageIO.createImageInputStream(new ByteArrayInputStream(upload))) {
            Iterator<ImageReader> readers = ImageIO.getImageReaders(input);
            if (!readers.hasNext()) {
                throw new IllegalArgumentException("Tệp không phải là ảnh hợp lệ.");
            }
            ImageReader reader = readers.next();
            try {
                reader.setInput(input, true, true);
                // The size is known from the header, before any pixel is decoded.
                if (reader.getWidth(0) > MAX_SOURCE_SIDE || reader.getHeight(0) > MAX_SOURCE_SIDE) {
                    throw new IllegalArgumentException("Kích thước ảnh quá lớn (tối đa 4096 px mỗi cạnh).");
                }
                return reader.read(0);
            } finally {
                reader.dispose();
            }
        } catch (IOException | RuntimeException e) {
            if (e instanceof IllegalArgumentException iae) {
                throw iae;
            }
            throw new IllegalArgumentException("Tệp không phải là ảnh hợp lệ.");
        }
    }

    /** Centre-crops to a square and scales to SIZE x SIZE; transparency is kept. */
    private static byte[] toSquarePng(BufferedImage source) {
        int side = Math.min(source.getWidth(), source.getHeight());
        int x = (source.getWidth() - side) / 2;
        int y = (source.getHeight() - side) / 2;
        BufferedImage target = new BufferedImage(SIZE, SIZE, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = target.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
            g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
            g.drawImage(source, 0, 0, SIZE, SIZE, x, y, x + side, y + side, null);
        } finally {
            g.dispose();
        }
        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            if (!ImageIO.write(target, "png", out)) {
                throw new IllegalStateException("No PNG writer available");
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static boolean isPng(byte[] b) {
        return b.length > 8 && (b[0] & 0xFF) == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G'
                && b[4] == 0x0D && b[5] == 0x0A && b[6] == 0x1A && b[7] == 0x0A;
    }

    private static boolean isJpeg(byte[] b) {
        return b.length > 3 && (b[0] & 0xFF) == 0xFF && (b[1] & 0xFF) == 0xD8 && (b[2] & 0xFF) == 0xFF;
    }
}
