package com.identity.auth.interfaces.rest.dto;

import java.util.Comparator;
import java.util.List;

import com.identity.auth.infrastructure.persistence.entity.RoleEntity;
import com.identity.auth.infrastructure.persistence.entity.UserAccountEntity;

/**
 * What the admin API returns about users. Entities are never serialized directly: that would expose whatever a field
 * added to the entity holds (flags, every permission of every role) to whoever may call the endpoint.
 */
public final class UserViews {

    private UserViews() {
    }

    /** A role as a user carries it: identity only, never its permissions. */
    public record RoleRef(String id, String code, String name) {
        static RoleRef of(RoleEntity role) {
            return new RoleRef(role.getId(), role.getCode(), role.getName());
        }
    }

    /**
     * A member as the user administration screen shows it (needs USER_ADMIN.VIEW): contact details and status
     * included.
     */
    public record MemberView(String id, String username, String email, String firstName, String lastName,
                             String phoneNumber, String address, boolean enabled, boolean locked, Long avatarVersion,
                             List<RoleRef> roles) {
        public static MemberView of(UserAccountEntity u) {
            return new MemberView(u.getId(), u.getUsername(), u.getEmail(), u.getFirstName(), u.getLastName(),
                    u.getPhoneNumber(), u.getAddress(), u.isEnabled(), u.isLocked(), u.avatarVersion(), rolesOf(u));
        }
    }

    /**
     * A colleague as every member of the tenant may see them (teacher pickers, names in lists and logs): who they
     * are and which roles they hold. No e-mail, phone number, address or account flags.
     */
    public record DirectoryView(String id, String username, String firstName, String lastName, boolean enabled,
                                Long avatarVersion, List<RoleRef> roles) {
        public static DirectoryView of(UserAccountEntity u) {
            return new DirectoryView(u.getId(), u.getUsername(), u.getFirstName(), u.getLastName(), u.isEnabled(),
                    u.avatarVersion(), rolesOf(u));
        }
    }

    private static List<RoleRef> rolesOf(UserAccountEntity u) {
        return u.getRoles().stream()
                .filter(r -> !r.isDeleted())
                .sorted(Comparator.comparing(RoleEntity::getCode))
                .map(RoleRef::of)
                .toList();
    }
}
