package com.carland.carland_auth.service;

import com.carland.carland_auth.entity.BusinessUserEntity;
import com.carland.carland_auth.exceptions.BusinessError;
import com.carland.carland_auth.repository.BusinessUserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class BusinessLoginAttemptService {

    @Value("${business.login.max-attempts:3}")
    private int maxAttempts;

    @Value("${business.login.attempt-window-minutes:10}")
    private int attemptWindowMinutes;

    @Value("${business.login.lock-duration-minutes:5}")
    private int lockDurationMinutes;

    private final BusinessUserRepository businessUserRepository;

    public record Result(boolean locked, LocalDateTime lockedUntil, long remainingSeconds) {
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Result recordWrongPassword(Long businessUserId) {
        BusinessUserEntity user = businessUserRepository.findById(businessUserId)
                .orElseThrow(BusinessError.ACCOUNT_NOT_FOUND::raise);
        LocalDateTime now = LocalDateTime.now();

        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(now)) {
            long remaining = Math.max(1, Duration.between(now, user.getLockedUntil()).getSeconds());
            return new Result(true, user.getLockedUntil(), remaining);
        }

        int attempts;
        if (user.getLastFailedAt() == null
                || user.getLastFailedAt().isBefore(now.minusMinutes(attemptWindowMinutes))) {
            attempts = 1;
        } else {
            int current = user.getFailedAttempts() == null ? 0 : user.getFailedAttempts();
            attempts = current + 1;
        }

        user.setFailedAttempts(attempts);
        user.setLastFailedAt(now);

        if (attempts >= maxAttempts) {
            LocalDateTime until = now.plusMinutes(lockDurationMinutes);
            user.setLockedUntil(until);
            user.setFailedAttempts(0);
            businessUserRepository.save(user);
            long remaining = Math.max(1, Duration.between(now, until).getSeconds());
            return new Result(true, until, remaining);
        }

        businessUserRepository.save(user);
        return new Result(false, null, 0);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void clearFailureState(Long businessUserId) {
        BusinessUserEntity user = businessUserRepository.findById(businessUserId)
                .orElseThrow(BusinessError.ACCOUNT_NOT_FOUND::raise);
        user.setFailedAttempts(0);
        user.setLastFailedAt(null);
        user.setLockedUntil(null);
        businessUserRepository.save(user);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void clearExpiredLock(Long businessUserId) {
        BusinessUserEntity user = businessUserRepository.findById(businessUserId)
                .orElseThrow(BusinessError.ACCOUNT_NOT_FOUND::raise);
        if (user.getLockedUntil() != null && !user.getLockedUntil().isAfter(LocalDateTime.now())) {
            user.setLockedUntil(null);
            businessUserRepository.save(user);
        }
    }
}
