package com.carland.carland_auth.service;

import static com.carland.carland_auth.model.constant.HeaderConstants.BEARER_PREFIX;
import com.carland.carland_auth.model.dto.request.BusinessLoginRequest;
import com.carland.carland_auth.model.dto.request.BusinessOtpVerifyRequest;
import com.carland.carland_auth.model.dto.request.BusinessPasswordResetRequest;
import com.carland.carland_auth.model.dto.request.BusinessPhoneRequest;
import com.carland.carland_auth.model.dto.response.BusinessOtpResponse;
import com.carland.carland_auth.model.dto.response.BusinessResetTokenResponse;
import com.carland.carland_auth.model.dto.response.UserResponse;
import com.carland.carland_auth.entity.BusinessOtpEntity;
import com.carland.carland_auth.entity.BusinessRefreshTokenEntity;
import com.carland.carland_auth.entity.BusinessUserEntity;
import com.carland.carland_auth.model.enums.BusinessUserStatus;
import com.carland.carland_auth.model.enums.EnumMessagesLangValues;
import com.carland.carland_auth.model.enums.OtpStatus;
import com.carland.carland_auth.exceptions.BusinessError;
import com.carland.carland_auth.jwt.JWTService;
import com.carland.carland_auth.messaging.BusinessCustomerEnsurePublisher;
import com.carland.carland_auth.util.AfterCommit;
import com.carland.carland_auth.repository.BusinessOtpRepository;
import com.carland.carland_auth.repository.BusinessRefreshTokenRepository;
import com.carland.carland_auth.repository.BusinessUserRepository;
import com.carland.carland_auth.service.interfaces.SMSService;
import com.carland.carland_auth.staff.StaffOtpHasher;
import com.carland.carland_auth.util.PhoneNumbers;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

@Service
@RequiredArgsConstructor
@Slf4j
public class BusinessAuthService {

    public static final String NEXT_VERIFY_OTP = "VERIFY_OTP";
    public static final String NEXT_RESET_PASSWORD = "RESET_PASSWORD";
    public static final String PURPOSE_RESET_PASSWORD = "BUSINESS_PASSWORD_RESET";

    private final BusinessUserRepository businessUserRepository;
    private final BusinessOtpRepository businessOtpRepository;
    private final BusinessOtpAttemptService businessOtpAttemptService;
    private final BusinessLoginAttemptService businessLoginAttemptService;
    private final BusinessRefreshTokenRepository businessRefreshTokenRepository;
    private final BusinessRefreshTokenService businessRefreshTokenService;
    private final StaffOtpHasher staffOtpHasher;
    private final SMSService smsService;
    private final JWTService jwtService;
    private final BCryptPasswordEncoder passwordEncoder;
    private final BusinessCustomerEnsurePublisher businessCustomerEnsurePublisher;

    @Value("${otp.expiration-minutes:3}")
    private long otpExpirationMinutes;

    @Value("${business.otp.resend-cooldown-seconds:30}")
    private long resendCooldownSeconds;

    @Value("${business.otp.max-verify-attempts:3}")
    private int maxVerifyAttempts;

    @Value("${business.otp.verify-lock-minutes:10}")
    private int verifyLockMinutes;

    @Value("${authentication.token.expiration}")
    private Long resetTokenExpiration;

    @Value("${access.token.expiration}")
    private Long accessTokenExpiration;

    @Transactional
    public UserResponse login(BusinessLoginRequest request, String acceptLanguage) {
        String phone = requirePhone(request.getPhoneNumber());
        BusinessUserEntity user = businessUserRepository.findByPhoneNumber(phone);
        if (user == null) {
            log.warn("Business login failed phone={} reason=ACCOUNT_NOT_FOUND", phone);
            throw BusinessError.INVALID_CREDENTIALS.raise();
        }
        if (user.getStatus() != BusinessUserStatus.ACTIVE) {
            log.warn("Business login failed phone={} userId={} reason=ACCOUNT_NOT_ACTIVE status={}",
                    phone, user.getId(), user.getStatus());
            throw BusinessError.INVALID_CREDENTIALS.raise();
        }

        businessLoginAttemptService.clearExpiredLock(user.getId());
        user = businessUserRepository.findById(user.getId()).orElseThrow(BusinessError.INVALID_CREDENTIALS::raise);
        boolean passwordMatches = user.getPasswordHash() != null && !user.getPasswordHash().isBlank()
                && passwordEncoder.matches(request.getPassword(), user.getPasswordHash());
        if (!passwordMatches) {
            BusinessLoginAttemptService.Result result = businessLoginAttemptService.recordWrongPassword(user.getId());
            if (result.locked()) {
                log.warn("Business login failed phone={} userId={} reason=LOGIN_LOCKED remainingSeconds={}",
                        phone, user.getId(), result.remainingSeconds());
            } else {
                log.warn("Business login failed phone={} userId={} reason=WRONG_PASSWORD", phone, user.getId());
            }
            throw BusinessError.INVALID_CREDENTIALS.raise();
        }

        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(LocalDateTime.now())) {
            long remaining = Math.max(1, Duration.between(LocalDateTime.now(), user.getLockedUntil()).getSeconds());
            log.warn("Business login failed phone={} userId={} reason=LOGIN_LOCKED remainingSeconds={}",
                    phone, user.getId(), remaining);
            throw BusinessError.LOGIN_LOCKED.raise(user.getLockedUntil(), remaining);
        }

        businessLoginAttemptService.clearFailureState(user.getId());
        return session(user, EnumMessagesLangValues.LOGIN_SUCCESS.getMessageByLang(acceptLanguage), acceptLanguage);
    }

    @Transactional
    public BusinessOtpResponse forgot(BusinessPhoneRequest request, String acceptLanguage) {
        BusinessUserEntity user = requireActive(requirePhone(request.getPhoneNumber()));
        sendCode(user, acceptLanguage);
        return otpSent(acceptLanguage);
    }

    @Transactional
    public BusinessOtpResponse resend(BusinessPhoneRequest request, String acceptLanguage) {
        BusinessUserEntity user = requireActive(requirePhone(request.getPhoneNumber()));
        sendCode(user, acceptLanguage);
        return otpSent(acceptLanguage);
    }

    @Transactional
    public BusinessResetTokenResponse verify(BusinessOtpVerifyRequest request, String acceptLanguage) {
        String code = request.getOtp().trim();
        BusinessUserEntity user = requireActive(requirePhone(request.getPhoneNumber()));
        assertNotVerifyLocked(user.getId());

        BusinessOtpEntity otp = businessOtpRepository.findTopByBusinessUserIdAndStatusOrderByCreatedAtDesc(
                user.getId(), OtpStatus.PENDING.name());
        if (otp == null || otp.getCodeHash() == null) {
            throw BusinessError.OTP_INCORRECT.raise();
        }
        if (!staffOtpHasher.matches(code, otp.getCodeHash())) {
            businessOtpAttemptService.recordWrongCode(otp.getId(), maxVerifyAttempts, verifyLockMinutes);
        }
        if (LocalDateTime.now().isAfter(otp.getCreatedAt().plusMinutes(otpExpirationMinutes))) {
            otp.setStatus(OtpStatus.FAIL.name());
            businessOtpRepository.save(otp);
            throw BusinessError.OTP_EXPIRED.raise();
        }

        otp.setStatus(OtpStatus.SUCCESS.name());
        businessOtpRepository.save(otp);
        String token = jwtService.generateBusinessFlowToken(
                user.getId(), user.getPhoneNumber(), PURPOSE_RESET_PASSWORD, resetTokenExpiration);
        return BusinessResetTokenResponse.builder()
                .resetToken(token)
                .next(NEXT_RESET_PASSWORD)
                .message(EnumMessagesLangValues.OTP_VERIFIED_SUCCESS.getMessageByLang(acceptLanguage))
                .build();
    }

    @Transactional
    public UserResponse resetPassword(BusinessPasswordResetRequest request, String acceptLanguage) {
        jwtService.assertBusinessFlowToken(request.getResetToken(), PURPOSE_RESET_PASSWORD);
        Long userId = jwtService.extractUserIdFromAuthenticationToken(request.getResetToken());
        String phone = jwtService.extractPhoneFromAuthToken(request.getResetToken());
        if (userId == null || phone == null) {
            throw BusinessError.INVALID_TOKEN.raise();
        }
        BusinessUserEntity user = businessUserRepository.findById(userId)
                .orElseThrow(BusinessError.INVALID_TOKEN::raise);
        if (!phone.equals(user.getPhoneNumber()) || user.getStatus() != BusinessUserStatus.ACTIVE) {
            throw BusinessError.INVALID_TOKEN.raise();
        }
        user.setPasswordHash(passwordEncoder.encode(request.getPassword()));
        user.setFailedAttempts(0);
        user.setLastFailedAt(null);
        user.setLockedUntil(null);
        businessUserRepository.save(user);
        return session(user, "Password updated", acceptLanguage);
    }

    @Transactional(readOnly = true)
    public UserResponse refresh(String refreshToken, String acceptLanguage) {
        jwtService.assertBusinessRefreshToken(refreshToken);
        String raw = refreshToken.trim();
        if (raw.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
            raw = raw.substring(BEARER_PREFIX.length()).trim();
        }
        Long userId = jwtService.extractUserIdFromRefreshToken(raw);
        if (userId == null) {
            throw BusinessError.REFRESH_TOKEN_NOT_FOUND.raise();
        }
        BusinessUserEntity user = businessUserRepository.findById(userId)
                .orElseThrow(BusinessError.REFRESH_TOKEN_NOT_FOUND::raise);
        if (user.getStatus() != BusinessUserStatus.ACTIVE) {
            throw BusinessError.REFRESH_TOKEN_NOT_FOUND.raise();
        }
        BusinessRefreshTokenEntity stored = businessRefreshTokenRepository
                .findByBusinessUserIdAndTokenAndRevokedAtIsNull(userId, raw);
        if (stored == null) {
            throw BusinessError.REFRESH_TOKEN_NOT_FOUND.raise();
        }
        String accessToken = jwtService.generateStaffAccessToken(
                user.getId(), user.getPhoneNumber(), user.getRole(),
                user.getName(), null, accessTokenExpiration, false);
        return UserResponse.builder()
                .accessToken(accessToken)
                .refreshToken(stored.getToken())
                .role(user.getRole())
                .userId(user.getId())
                .name(user.getName())
                .phoneNumber(user.getPhoneNumber())
                .mustChangePassword(false)
                .message(EnumMessagesLangValues.REFRESH_TOKEN_SUCCESS.getMessageByLang(acceptLanguage))
                .build();
    }

    private UserResponse session(BusinessUserEntity user, String message, String acceptLanguage) {
        publishBusinessCustomer(user, acceptLanguage);
        String accessToken = jwtService.generateStaffAccessToken(
                user.getId(), user.getPhoneNumber(), user.getRole(),
                user.getName(), null, accessTokenExpiration, false);
        String refreshToken = businessRefreshTokenService.issue(user);
        return UserResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .role(user.getRole())
                .userId(user.getId())
                .name(user.getName())
                .phoneNumber(user.getPhoneNumber())
                .mustChangePassword(false)
                .message(message)
                .build();
    }

    private void sendCode(BusinessUserEntity user, String acceptLanguage) {
        assertNotVerifyLocked(user.getId());
        LocalDateTime now = LocalDateTime.now();
        BusinessOtpEntity latestPending = businessOtpRepository
                .findTopByBusinessUserIdAndStatusOrderByCreatedAtDesc(user.getId(), OtpStatus.PENDING.name());
        if (latestPending != null && latestPending.getCreatedAt() != null) {
            long elapsed = Duration.between(latestPending.getCreatedAt(), now).getSeconds();
            if (elapsed < resendCooldownSeconds) {
                long remaining = Math.max(1, resendCooldownSeconds - elapsed);
                throw BusinessError.OTP_RESEND_COOLDOWN.raise(
                        latestPending.getCreatedAt().plusSeconds(resendCooldownSeconds), remaining);
            }
        }
        List<BusinessOtpEntity> pending = businessOtpRepository.findAllByBusinessUserIdAndStatus(
                user.getId(), OtpStatus.PENDING.name());
        for (BusinessOtpEntity otp : pending) {
            otp.setStatus(OtpStatus.FAIL.name());
        }
        businessOtpRepository.saveAll(pending);

        String code = String.valueOf(100000 + ThreadLocalRandom.current().nextInt(900000));
        businessOtpRepository.save(BusinessOtpEntity.builder()
                .businessUserId(user.getId())
                .codeHash(staffOtpHasher.hash(code))
                .status(OtpStatus.PENDING.name())
                .verifyFailCount(0)
                .createdAt(now)
                .build());
        businessOtpRepository.flush();
        smsService.sendOtpToPhone(user.getPhoneNumber(), code, acceptLanguage);
    }

    private void assertNotLoginLocked(BusinessUserEntity user) {
        if (user.getLockedUntil() == null || !user.getLockedUntil().isAfter(LocalDateTime.now())) {
            return;
        }
        long remaining = Math.max(1, Duration.between(LocalDateTime.now(), user.getLockedUntil()).getSeconds());
        throw BusinessError.LOGIN_LOCKED.raise(user.getLockedUntil(), remaining);
    }

    private void assertNotVerifyLocked(Long businessUserId) {
        BusinessOtpEntity locked = businessOtpRepository
                .findTopByBusinessUserIdAndLockedUntilAfterOrderByLockedUntilDesc(
                        businessUserId, LocalDateTime.now());
        if (locked == null || locked.getLockedUntil() == null) {
            return;
        }
        long remaining = Math.max(1, Duration.between(LocalDateTime.now(), locked.getLockedUntil()).getSeconds());
        throw BusinessError.OTP_VERIFY_LOCKED.raise(locked.getLockedUntil(), remaining);
    }

    private BusinessUserEntity requireActive(String phone) {
        BusinessUserEntity user = businessUserRepository.findByPhoneNumber(phone);
        if (user == null) {
            throw BusinessError.ACCOUNT_NOT_FOUND.raise();
        }
        if (user.getStatus() != BusinessUserStatus.ACTIVE) {
            throw BusinessError.ACCOUNT_NOT_ACTIVE.raise();
        }
        return user;
    }

    private void publishBusinessCustomer(BusinessUserEntity user, String acceptLanguage) {
        Long id = user.getId();
        String phone = user.getPhoneNumber();
        String name = user.getName();
        String taxNumber = user.getTaxNumber();
        AfterCommit.run(() -> businessCustomerEnsurePublisher.publish(id, phone, name, taxNumber, acceptLanguage));
    }

    private static String requirePhone(String raw) {
        String phone = PhoneNumbers.normalize(raw);
        if (phone == null) {
            throw BusinessError.INVALID_PHONE.raise();
        }
        return phone;
    }

    private BusinessOtpResponse otpSent(String acceptLanguage) {
        return BusinessOtpResponse.builder()
                .message(EnumMessagesLangValues.OTP_SENT.getMessageByLang(acceptLanguage))
                .next(NEXT_VERIFY_OTP)
                .resendAfterSeconds(resendCooldownSeconds)
                .build();
    }
}
