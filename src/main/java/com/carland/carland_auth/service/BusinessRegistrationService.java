package com.carland.carland_auth.service;

import com.carland.carland_auth.model.dto.request.BusinessOtpVerifyRequest;
import com.carland.carland_auth.model.dto.request.BusinessPasswordRequest;
import com.carland.carland_auth.model.dto.request.BusinessPhoneRequest;
import com.carland.carland_auth.model.dto.request.BusinessRegisterRequest;
import com.carland.carland_auth.model.dto.response.BusinessOtpResponse;
import com.carland.carland_auth.model.dto.response.BusinessOtpVerifyResponse;
import com.carland.carland_auth.model.dto.response.UserResponse;
import com.carland.carland_auth.entity.BusinessOtpEntity;
import com.carland.carland_auth.entity.BusinessUserEntity;
import com.carland.carland_auth.model.enums.BusinessUserStatus;
import com.carland.carland_auth.model.enums.EnumMessagesLangValues;
import com.carland.carland_auth.model.enums.OtpStatus;
import com.carland.carland_auth.model.enums.UserRoles;
import com.carland.carland_auth.exceptions.BusinessError;
import com.carland.carland_auth.jwt.JWTService;
import com.carland.carland_auth.messaging.BusinessCustomerEnsurePublisher;
import com.carland.carland_auth.util.AfterCommit;
import com.carland.carland_auth.repository.BusinessOtpRepository;
import com.carland.carland_auth.repository.BusinessUserRepository;
import com.carland.carland_auth.service.interfaces.SMSService;
import com.carland.carland_auth.staff.StaffOtpHasher;
import com.carland.carland_auth.util.PhoneNumbers;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

@Service
@RequiredArgsConstructor
public class BusinessRegistrationService {

    public static final String NEXT_VERIFY_OTP = "VERIFY_OTP";
    public static final String NEXT_SET_PASSWORD = "SET_PASSWORD";
    public static final String PURPOSE_SET_PASSWORD = "BUSINESS_PASSWORD";

    private final BusinessUserRepository businessUserRepository;
    private final BusinessOtpRepository businessOtpRepository;
    private final BusinessOtpAttemptService businessOtpAttemptService;
    private final StaffOtpHasher staffOtpHasher;
    private final SMSService smsService;
    private final JWTService jwtService;
    private final BCryptPasswordEncoder passwordEncoder;
    private final BusinessRefreshTokenService businessRefreshTokenService;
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
    private Long setupTokenExpiration;

    @Value("${access.token.expiration}")
    private Long accessTokenExpiration;

    @Transactional
    public BusinessOtpResponse register(BusinessRegisterRequest request, String acceptLanguage) {
        String phone = requirePhone(request.getPhoneNumber());
        BusinessUserEntity user = businessUserRepository.findByPhoneNumber(phone);
        if (user != null && user.getStatus() == BusinessUserStatus.ACTIVE) {
            throw BusinessError.ACCOUNT_EXISTS.raise();
        }
        LocalDateTime now = LocalDateTime.now();
        if (user == null) {
            user = BusinessUserEntity.builder()
                    .phoneNumber(phone)
                    .name(trimToNull(request.getName()))
                    .taxNumber(trimToNull(request.getTaxNumber()))
                    .termsAcceptedAt(now)
                    .status(BusinessUserStatus.PENDING_VERIFICATION)
                    .role(UserRoles.BUSINESS.name())
                    .build();
        } else {
            user.setStatus(BusinessUserStatus.PENDING_VERIFICATION);
            user.setTermsAcceptedAt(now);
            if (StringUtils.hasText(request.getName())) {
                user.setName(request.getName().trim());
            }
            if (StringUtils.hasText(request.getTaxNumber())) {
                user.setTaxNumber(request.getTaxNumber().trim());
            }
        }
        user = businessUserRepository.save(user);
        sendCode(user, acceptLanguage);
        return otpSent(acceptLanguage);
    }

    @Transactional
    public BusinessOtpResponse resend(BusinessPhoneRequest request, String acceptLanguage) {
        BusinessUserEntity user = requireOpenRegistration(requirePhone(request.getPhoneNumber()));
        sendCode(user, acceptLanguage);
        return otpSent(acceptLanguage);
    }

    @Transactional
    public BusinessOtpVerifyResponse verify(BusinessOtpVerifyRequest request, String acceptLanguage) {
        String code = request.getOtp().trim();
        BusinessUserEntity user = requireOpenRegistration(requirePhone(request.getPhoneNumber()));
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
        user.setStatus(BusinessUserStatus.PENDING_PASSWORD);
        businessUserRepository.save(user);

        String token = jwtService.generateBusinessFlowToken(
                user.getId(), user.getPhoneNumber(), PURPOSE_SET_PASSWORD, setupTokenExpiration);
        return BusinessOtpVerifyResponse.builder()
                .passwordSetupToken(token)
                .next(NEXT_SET_PASSWORD)
                .message(EnumMessagesLangValues.OTP_VERIFIED_SUCCESS.getMessageByLang(acceptLanguage))
                .build();
    }

    @Transactional
    public UserResponse setPassword(BusinessPasswordRequest request, String acceptLanguage) {
        jwtService.assertBusinessFlowToken(request.getPasswordSetupToken(), PURPOSE_SET_PASSWORD);
        Long userId = jwtService.extractUserIdFromAuthenticationToken(request.getPasswordSetupToken());
        String phone = jwtService.extractPhoneFromAuthToken(request.getPasswordSetupToken());
        if (userId == null || phone == null) {
            throw BusinessError.INVALID_TOKEN.raise();
        }
        BusinessUserEntity user = businessUserRepository.findById(userId)
                .orElseThrow(BusinessError.INVALID_TOKEN::raise);
        if (!phone.equals(user.getPhoneNumber()) || user.getStatus() != BusinessUserStatus.PENDING_PASSWORD) {
            throw BusinessError.INVALID_TOKEN.raise();
        }
        user.setPasswordHash(passwordEncoder.encode(request.getPassword()));
        user.setStatus(BusinessUserStatus.ACTIVE);
        user.setFailedAttempts(0);
        user.setLastFailedAt(null);
        user.setLockedUntil(null);
        businessUserRepository.save(user);
        publishBusinessCustomer(user, acceptLanguage);

        String accessToken = jwtService.generateStaffAccessToken(
                user.getId(), user.getPhoneNumber(), user.getRole(),
                user.getName(), null, accessTokenExpiration, false);
        return UserResponse.builder()
                .accessToken(accessToken)
                .refreshToken(businessRefreshTokenService.issue(user))
                .role(user.getRole())
                .userId(user.getId())
                .name(user.getName())
                .phoneNumber(user.getPhoneNumber())
                .mustChangePassword(false)
                .message("Account created")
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

    private BusinessUserEntity requireOpenRegistration(String phone) {
        BusinessUserEntity user = businessUserRepository.findByPhoneNumber(phone);
        if (user == null) {
            throw BusinessError.OTP_INCORRECT.raise();
        }
        if (user.getStatus() == BusinessUserStatus.ACTIVE) {
            throw BusinessError.ACCOUNT_EXISTS.raise();
        }
        return user;
    }

    private String requirePhone(String raw) {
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

    private void publishBusinessCustomer(BusinessUserEntity user, String acceptLanguage) {
        Long id = user.getId();
        String phone = user.getPhoneNumber();
        String name = user.getName();
        String taxNumber = user.getTaxNumber();
        AfterCommit.run(() -> businessCustomerEnsurePublisher.publish(id, phone, name, taxNumber, acceptLanguage));
    }

    private static String trimToNull(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        return value.trim();
    }
}
