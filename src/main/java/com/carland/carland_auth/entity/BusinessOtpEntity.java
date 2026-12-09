package com.carland.carland_auth.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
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
@Table(name = "business_otps")
public class BusinessOtpEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    Long id;

    @Column(name = "business_user_id", nullable = false)
    Long businessUserId;

    @Column(name = "code_hash", nullable = false, length = 64)
    String codeHash;

    @Column(nullable = false, length = 16)
    String status;

    @Builder.Default
    Integer verifyFailCount = 0;

    LocalDateTime lockedUntil;

    LocalDateTime createdAt;
}
