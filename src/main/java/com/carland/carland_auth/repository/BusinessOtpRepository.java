package com.carland.carland_auth.repository;

import com.carland.carland_auth.entity.BusinessOtpEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.LocalDateTime;
import java.util.List;

public interface BusinessOtpRepository extends JpaRepository<BusinessOtpEntity, Long> {

    BusinessOtpEntity findTopByBusinessUserIdOrderByCreatedAtDesc(Long businessUserId);

    BusinessOtpEntity findTopByBusinessUserIdAndStatusOrderByCreatedAtDesc(Long businessUserId, String status);

    List<BusinessOtpEntity> findAllByBusinessUserIdAndStatus(Long businessUserId, String status);

    BusinessOtpEntity findTopByBusinessUserIdAndLockedUntilAfterOrderByLockedUntilDesc(
            Long businessUserId, LocalDateTime lockedUntil);
}
