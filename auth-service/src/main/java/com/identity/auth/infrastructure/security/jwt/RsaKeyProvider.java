package com.identity.auth.infrastructure.security.jwt;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Component
public class RsaKeyProvider {

    private static final Logger log = LoggerFactory.getLogger(RsaKeyProvider.class);

    private static final String PRIVATE_KEY_FILE = "private.pem";
    private static final String PUBLIC_KEY_FILE = "public.pem";
    private static final String KEY_ID_FILE = "kid.txt";

    private final String keyId;
    private final RSAPrivateKey privateKey;
    private final RSAPublicKey publicKey;
    private final Set<String> compromisedKeyIds;

    /**
     * @param keyDir            directory holding private.pem, public.pem and kid.txt
     * @param compromisedKids   key ids that must never be trusted again (emergency rotation); comma separated
     * @param allowGenerate     whether a missing key may be generated. Only for local development: in any other
     *                          environment a missing key is a deployment error, not something to paper over.
     */
    public RsaKeyProvider(@Value("${jwt.rsa.key-dir:./keys}") String keyDir,
                          @Value("${jwt.rsa.compromised-kids:}") String compromisedKids,
                          @Value("${jwt.rsa.allow-generate:false}") boolean allowGenerate) {
        this.compromisedKeyIds = parseKeyIds(compromisedKids);

        Path keyDirPath = Paths.get(keyDir);
        Path privateKeyPath = keyDirPath.resolve(PRIVATE_KEY_FILE);
        Path publicKeyPath = keyDirPath.resolve(PUBLIC_KEY_FILE);
        Path keyIdPath = keyDirPath.resolve(KEY_ID_FILE);

        try {
            if (Files.exists(privateKeyPath) && Files.exists(publicKeyPath) && Files.exists(keyIdPath)) {
                // Load existing keys from files
                log.info("Loading RSA keys from: {}", keyDirPath.toAbsolutePath());
                this.privateKey = loadPrivateKey(privateKeyPath);
                this.publicKey = loadPublicKey(publicKeyPath);
                this.keyId = Files.readString(keyIdPath).trim();
                log.info("RSA keys loaded successfully. Key ID: {}", this.keyId);
            } else if (!allowGenerate) {
                throw new IllegalStateException("RSA signing key not found in " + keyDirPath.toAbsolutePath()
                        + " and jwt.rsa.allow-generate is false. Provision the key before starting the service.");
            } else {
                // Generate new keys and save to files (local development only)
                log.warn("RSA key files not found. Generating new key pair in: {}", keyDirPath.toAbsolutePath());
                Files.createDirectories(keyDirPath);

                KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
                keyPairGenerator.initialize(2048);
                KeyPair keyPair = keyPairGenerator.generateKeyPair();

                this.privateKey = (RSAPrivateKey) keyPair.getPrivate();
                this.publicKey = (RSAPublicKey) keyPair.getPublic();
                this.keyId = UUID.randomUUID().toString();

                savePrivateKey(privateKeyPath, this.privateKey);
                savePublicKey(publicKeyPath, this.publicKey);
                Files.writeString(keyIdPath, this.keyId);

                log.info("RSA key pair generated and saved. Key ID: {}", this.keyId);
            }
        } catch (NoSuchAlgorithmException | IOException | InvalidKeySpecException e) {
            throw new IllegalStateException("Failed to initialize RSA key pair", e);
        }

        if (this.keyId.isBlank()) {
            throw new IllegalStateException("RSA key id (kid.txt) is empty.");
        }
        if (compromisedKeyIds.contains(this.keyId)) {
            // Never sign with, or trust, a key that is known to be exposed - even if its files are restored.
            throw new IllegalStateException("The configured RSA signing key (kid " + this.keyId
                    + ") is listed in jwt.rsa.compromised-kids. Provision a new key with a new key id.");
        }
    }

    public String getKeyId() {
        return keyId;
    }

    /** True when the key id belongs to a key that has been retired because it was exposed. */
    public boolean isCompromised(String kid) {
        return kid != null && compromisedKeyIds.contains(kid.trim());
    }

    private static Set<String> parseKeyIds(String value) {
        if (value == null || value.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(value.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    public RSAPrivateKey getPrivateKey() {
        return privateKey;
    }

    public RSAPublicKey getPublicKey() {
        return publicKey;
    }

    public Map<String, Object> getJwks() {
        String n = base64UrlEncode(publicKey.getModulus());
        String e = base64UrlEncode(publicKey.getPublicExponent());

        Map<String, Object> jwk = Map.of(
                "kty", "RSA",
                "use", "sig",
                "alg", "RS256",
                "kid", keyId,
                "n", n,
                "e", e
        );

        return Map.of("keys", List.of(jwk));
    }

    // --- PEM File I/O ---

    private RSAPrivateKey loadPrivateKey(Path path) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
        String pem = Files.readString(path);
        String base64 = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] keyBytes = Base64.getDecoder().decode(base64);
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
        return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(spec);
    }

    private RSAPublicKey loadPublicKey(Path path) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
        String pem = Files.readString(path);
        String base64 = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] keyBytes = Base64.getDecoder().decode(base64);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
        return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(spec);
    }

    private void savePrivateKey(Path path, RSAPrivateKey key) throws IOException {
        String base64 = Base64.getEncoder().encodeToString(key.getEncoded());
        String pem = "-----BEGIN PRIVATE KEY-----\n" + wrapBase64(base64) + "\n-----END PRIVATE KEY-----\n";
        Files.writeString(path, pem);
    }

    private void savePublicKey(Path path, RSAPublicKey key) throws IOException {
        String base64 = Base64.getEncoder().encodeToString(key.getEncoded());
        String pem = "-----BEGIN PUBLIC KEY-----\n" + wrapBase64(base64) + "\n-----END PUBLIC KEY-----\n";
        Files.writeString(path, pem);
    }

    private static String wrapBase64(String base64) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < base64.length(); i += 64) {
            sb.append(base64, i, Math.min(i + 64, base64.length()));
            if (i + 64 < base64.length()) {
                sb.append('\n');
            }
        }
        return sb.toString();
    }

    private static String base64UrlEncode(BigInteger value) {
        byte[] array = value.toByteArray();
        if (array[0] == 0) {
            byte[] tmp = new byte[array.length - 1];
            System.arraycopy(array, 1, tmp, 0, tmp.length);
            array = tmp;
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(array);
    }
}
