package com.carland.carland_auth.entity;

import com.carland.carland_auth.model.enums.BusinessUserStatus;
import com.carland.carland_auth.model.enums.UserRoles;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.SequenceGenerator;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.experimental.FieldDefaults;

import java.time.LocalDateTime;

@Entity
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@FieldDefaults(level = AccessLevel.PRIVATE)
@Table(name = "business_users")
public class BusinessUserEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE, generator = "business_users_seq_generator")
    @SequenceGenerator(name = "business_users_seq_generator", sequenceName = "business_users_seq", allocationSize = 1)
    Long id;

    @Column(name = "phone_number", nullable = false, unique = true, length = 32)
    String phoneNumber;

    @Column(length = 32)
    String taxNumber;

    String name;

    @Column(name = "password_hash", length = 255)
    String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    BusinessUserStatus status;

    @Column(nullable = false, length = 32)
    String role;

    @Column(name = "terms_accepted_at")
    LocalDateTime termsAcceptedAt;

    @Builder.Default
    Integer failedAttempts = 0;

    LocalDateTime lastFailedAt;

    LocalDateTime lockedUntil;

    LocalDateTime createdAt;

    LocalDateTime updatedAt;

    @PrePersist
    void onCreate() {
        LocalDateTime now = LocalDateTime.now();
        if (createdAt == null) {
            createdAt = now;
        }
        updatedAt = now;
        if (failedAttempts == null) {
            failedAttempts = 0;
        }
        if (role == null || role.isBlank()) {
            role = UserRoles.BUSINESS.name();
        }
        if (status == null) {
            status = BusinessUserStatus.PENDING_VERIFICATION;
        }
    }

    @PreUpdate
    void onUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
