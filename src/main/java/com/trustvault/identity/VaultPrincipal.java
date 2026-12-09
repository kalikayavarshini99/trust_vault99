package com.trustvault.identity;

import java.io.Serial;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.CredentialsContainer;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

/**
 * Authenticated principal stored inside the server-side Spring Session.
 * Contains only identity attributes, never document permissions or grants.
 */
public final class VaultPrincipal implements UserDetails, CredentialsContainer {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String publicId;
    private final String email;
    private @Nullable String passwordHash;
    private final String displayName;
    private final UserRole role;

    public VaultPrincipal(User user) {
        Objects.requireNonNull(user, "user must not be null");
        this.publicId = Objects.requireNonNull(user.getPublicId(), "publicId must not be null");
        this.email = Objects.requireNonNull(user.getEmail(), "email must not be null");
        this.passwordHash = user.getPasswordHash();
        this.displayName = Objects.requireNonNull(user.getDisplayName(), "displayName must not be null");
        this.role = Objects.requireNonNull(user.getRole(), "role must not be null");
    }

    public String publicId() {
        return publicId;
    }

    public String email() {
        return email;
    }

    public String displayName() {
        return displayName;
    }

    public UserRole role() {
        return role;
    }

    public boolean isAdmin() {
        return role == UserRole.ADMIN;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return List.of(new SimpleGrantedAuthority("ROLE_" + role.name()));
    }

    @Override
    public @Nullable String getPassword() {
        return passwordHash;
    }

    @Override
    public String getUsername() {
        return email;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return true;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return true;
    }

    @Override
    public void eraseCredentials() {
        this.passwordHash = null;
    }

    @Override
    public boolean equals(@Nullable Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof VaultPrincipal that)) {
            return false;
        }
        return Objects.equals(publicId, that.publicId);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(publicId);
    }

    @Override
    public String toString() {
        return "VaultPrincipal{publicId='" + publicId + "', role=" + role + "}";
    }
}
