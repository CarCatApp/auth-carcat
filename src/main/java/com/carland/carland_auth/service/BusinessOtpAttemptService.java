package com.carland.carland_auth.service;

import com.carland.carland_auth.entity.BusinessOtpEntity;
import com.carland.carland_auth.model.enums.OtpStatus;
import com.carland.carland_auth.exceptions.BusinessError;
import com.carland.carland_auth.repository.BusinessOtpRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class BusinessOtpAttemptService {

    private final BusinessOtpRepository businessOtpRepository;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordWrongCode(Long otpId, int maxVerifyAttempts, int verifyLockMinutes) {
        BusinessOtpEntity otp = businessOtpRepository.findById(otpId)
                .orElseThrow(BusinessError.OTP_INCORRECT::raise);
        int fails = otp.getVerifyFailCount() == null ? 0 : otp.getVerifyFailCount();
        fails = fails + 1;
        otp.setVerifyFailCount(fails);
        if (fails >= maxVerifyAttempts) {
            LocalDateTime until = LocalDateTime.now().plusMinutes(verifyLockMinutes);
            otp.setStatus(OtpStatus.FAIL.name());
            otp.setLockedUntil(until);
            businessOtpRepository.save(otp);
            long remaining = Math.max(1, Duration.between(LocalDateTime.now(), until).getSeconds());
            throw BusinessError.OTP_VERIFY_LOCKED.raise(until, remaining);
        }
        businessOtpRepository.save(otp);
        throw BusinessError.OTP_INCORRECT.raise();
    }
}
