package com.carland.carland_auth.repository;

import com.carland.carland_auth.entity.BusinessRefreshTokenEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;

public interface BusinessRefreshTokenRepository extends JpaRepository<BusinessRefreshTokenEntity, Long> {

    BusinessRefreshTokenEntity findByBusinessUserIdAndTokenAndRevokedAtIsNull(Long businessUserId, String token);

    @Modifying
    @Query("update BusinessRefreshTokenEntity t set t.revokedAt = :now "
            + "where t.businessUserId = :businessUserId and t.revokedAt is null")
    int revokeActive(@Param("businessUserId") Long businessUserId, @Param("now") LocalDateTime now);
}
