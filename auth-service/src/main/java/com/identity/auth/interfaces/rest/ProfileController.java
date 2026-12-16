package com.identity.auth.interfaces.rest;

import java.io.IOException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.concurrent.TimeUnit;

import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import com.identity.auth.application.dto.ApiResponse;
import com.identity.auth.domain.port.out.PasswordEncoderPort;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;
import com.identity.auth.infrastructure.persistence.repository.SpringDataUserCredentialRepository;
import com.identity.auth.infrastructure.security.CurrentUserAccess;
import com.identity.auth.infrastructure.storage.AvatarStorage;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;

/**
 * The signed-in user's own profile: personal details and profile picture, and the pictures of the user's tenant
 * colleagues (so every screen that shows a name can show the face with it). Needs an auth-api token.
 * <p>
 * Nothing here takes a user id for a write: it always acts on the token's own account. Username, tenant, roles and
 * status are not editable here; they stay with the administrators.
 */
@RestController
@RequestMapping("/api/profile")
@Tag(name = "Profile", description = "Own profile details and profile picture")
public class ProfileController {

    private static final String EMAIL_PATTERN = "^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$";
    private static final String PHONE_PATTERN = "^(0|\\+84)[0-9]{9,10}$";

    private final CurrentUserAccess access;
    private final SpringDataUserCredentialRepository userRepository;
    private final PasswordEncoderPort passwordEncoder;
    private final AvatarStorage avatars;

    public ProfileController(CurrentUserAccess access,
                             SpringDataUserCredentialRepository userRepository,
                             PasswordEncoderPort passwordEncoder,
                             AvatarStorage avatars) {
        this.access = access;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.avatars = avatars;
    }

    @GetMapping("/me")
    @PreAuthorize("@access.isTenantMember()")
    @Operation(summary = "The signed-in user's profile")
    public ResponseEntity<ApiResponse<Map<String, Object>>> me() {
        return ResponseEntity.ok(ApiResponse.success("Profile retrieved successfully", view(self())));
    }

    @PutMapping("/me")
    @PreAuthorize("@access.isTenantMember()")
    @Transactional
    @Operation(summary = "Update own details. Changing the e-mail also needs the current password.")
    public ResponseEntity<ApiResponse<Map<String, Object>>> update(@RequestBody Map<String, Object> request) {
        UserAccountEntity user = self();

        String firstName = text(request, "firstName", 100);
        String lastName = text(request, "lastName", 100);
        String phoneNumber = text(request, "phoneNumber", 50);
        String address = text(request, "address", 255);
        String email = text(request, "email", 255);

        if (phoneNumber != null && !phoneNumber.matches(PHONE_PATTERN)) {
            throw new IllegalArgumentException("Số điện thoại không đúng định dạng Việt Nam!");
        }
        if (email == null) {
            throw new IllegalArgumentException("Email không được để trống!");
        }
        if (!email.matches(EMAIL_PATTERN)) {
            throw new IllegalArgumentException("Email không đúng định dạng!");
        }
        if (!email.equalsIgnoreCase(user.getEmail())) {
            // The e-mail is what a password reset is checked against, so changing it needs the current password:
            // a stolen session alone must not be able to take the account over.
            String currentPassword = request.get("currentPassword") instanceof String s ? s : null;
            if (currentPassword == null || !passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
                throw new IllegalArgumentException("Cần nhập đúng mật khẩu hiện tại để đổi email.");
            }
            if (userRepository.existsByTenantIdAndEmailAndIdNot(user.getTenantId(), email, user.getId())) {
                throw new IllegalArgumentException("Email này đã được dùng bởi tài khoản khác.");
            }
            user.setEmail(email);
        }

        user.setFirstName(firstName);
        user.setLastName(lastName);
        user.setPhoneNumber(phoneNumber);
        user.setAddress(address);
        userRepository.save(user);
        return ResponseEntity.ok(ApiResponse.success("Profile updated successfully", view(user)));
    }

    @PostMapping(value = "/me/avatar", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize("@access.isTenantMember()")
    @Transactional
    @Operation(summary = "Upload a new profile picture (PNG or JPEG, up to 2 MB); it is cropped square and resized")
    public ResponseEntity<ApiResponse<Map<String, Object>>> uploadAvatar(@RequestParam("file") MultipartFile file)
            throws IOException {
        UserAccountEntity user = self();
        String previous = user.getAvatarFileName();
        String stored = avatars.store(user.getId(), file.getBytes());
        user.setAvatar(stored, Instant.now());
        userRepository.save(user);
        avatars.delete(previous);
        return ResponseEntity.ok(ApiResponse.success("Avatar updated successfully", view(user)));
    }

    @DeleteMapping("/me/avatar")
    @PreAuthorize("@access.isTenantMember()")
    @Transactional
    @Operation(summary = "Remove the profile picture")
    public ResponseEntity<ApiResponse<Map<String, Object>>> removeAvatar() {
        UserAccountEntity user = self();
        String previous = user.getAvatarFileName();
        user.setAvatar(null, null);
        userRepository.save(user);
        avatars.delete(previous);
        return ResponseEntity.ok(ApiResponse.success("Avatar removed successfully", view(user)));
    }

    @GetMapping("/users/{id}/avatar")
    @PreAuthorize("@access.isTenantMember()")
    @Operation(summary = "The profile picture of a user of the caller's own tenant (404 when there is none)")
    public ResponseEntity<byte[]> avatar(@PathVariable String id) {
        String tenantId = access.requireTenantId();
        // Same answer for "no such user", "other tenant" and "no picture": nothing is revealed about other tenants.
        byte[] image = userRepository.findById(id)
                .filter(u -> !u.isDeleted() && tenantId.equals(u.getTenantId()))
                .flatMap(u -> avatars.read(u.getAvatarFileName()))
                .orElseThrow(() -> new NoSuchElementException("Avatar not found"));
        return ResponseEntity.ok()
                .contentType(MediaType.IMAGE_PNG)
                // The client puts the avatar version in the URL, so a changed picture is a new URL; private because
                // the response depends on who is asking (tenant).
                .cacheControl(CacheControl.maxAge(1, TimeUnit.DAYS).cachePrivate())
                .body(image);
    }

    private UserAccountEntity self() {
        return access.currentUser().orElseThrow(() -> new AccessDeniedException("Authentication required"));
    }

    private static Map<String, Object> view(UserAccountEntity user) {
        Map<String, Object> profile = new LinkedHashMap<>();
        profile.put("id", user.getId());
        profile.put("tenantId", user.getTenantId());
        profile.put("username", user.getUsername());
        profile.put("email", user.getEmail());
        profile.put("firstName", user.getFirstName());
        profile.put("lastName", user.getLastName());
        profile.put("phoneNumber", user.getPhoneNumber());
        profile.put("address", user.getAddress());
        profile.put("avatarVersion", user.avatarVersion());
        return profile;
    }

    /** A trimmed string field: absent, not a string or blank gives null; longer than the column is refused. */
    private static String text(Map<String, Object> request, String key, int maxLength) {
        if (!(request.get(key) instanceof String raw) || raw.isBlank()) {
            return null;
        }
        String value = raw.trim();
        if (value.length() > maxLength) {
            throw new IllegalArgumentException("Giá trị '" + key + "' quá dài (tối đa " + maxLength + " ký tự).");
        }
        return value;
    }
}
