package com.carland.carland_auth.controller;

import static com.carland.carland_auth.model.constant.HeaderConstants.ACCEPT_LANGUAGE;
import static com.carland.carland_auth.model.constant.HeaderConstants.AUTHORIZATION;
import static com.carland.carland_auth.model.constant.HeaderConstants.DEFAULT_LANGUAGE;
import com.carland.carland_auth.model.dto.request.BusinessLoginRequest;
import com.carland.carland_auth.model.dto.request.BusinessOtpVerifyRequest;
import com.carland.carland_auth.model.dto.request.BusinessPasswordResetRequest;
import com.carland.carland_auth.model.dto.request.BusinessPhoneRequest;
import com.carland.carland_auth.model.dto.response.BusinessOtpResponse;
import com.carland.carland_auth.model.dto.response.BusinessResetTokenResponse;
import com.carland.carland_auth.model.dto.response.UserResponse;
import com.carland.carland_auth.service.BusinessAuthService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/business")
@RequiredArgsConstructor
public class BusinessAuthController {

    private final BusinessAuthService businessAuthService;

    @PostMapping("/login")
    public UserResponse login(@Valid @RequestBody BusinessLoginRequest request,
                              @RequestHeader(value = ACCEPT_LANGUAGE, defaultValue = DEFAULT_LANGUAGE) String acceptLanguage) {
        return businessAuthService.login(request, acceptLanguage);
    }

    @PostMapping("/password/forgot")
    public BusinessOtpResponse forgot(@Valid @RequestBody BusinessPhoneRequest request,
                                      @RequestHeader(value = ACCEPT_LANGUAGE, defaultValue = DEFAULT_LANGUAGE) String acceptLanguage) {
        return businessAuthService.forgot(request, acceptLanguage);
    }

    @PostMapping("/password/otp/resend")
    public BusinessOtpResponse resend(@Valid @RequestBody BusinessPhoneRequest request,
                                      @RequestHeader(value = ACCEPT_LANGUAGE, defaultValue = DEFAULT_LANGUAGE) String acceptLanguage) {
        return businessAuthService.resend(request, acceptLanguage);
    }

    @PostMapping("/password/otp/verify")
    public BusinessResetTokenResponse verify(@Valid @RequestBody BusinessOtpVerifyRequest request,
                                             @RequestHeader(value = ACCEPT_LANGUAGE, defaultValue = DEFAULT_LANGUAGE) String acceptLanguage) {
        return businessAuthService.verify(request, acceptLanguage);
    }

    @PostMapping("/password/reset")
    public UserResponse reset(@Valid @RequestBody BusinessPasswordResetRequest request,
                              @RequestHeader(value = ACCEPT_LANGUAGE, defaultValue = DEFAULT_LANGUAGE) String acceptLanguage) {
        return businessAuthService.resetPassword(request, acceptLanguage);
    }

    @PostMapping("/refresh")
    public UserResponse refresh(@RequestHeader(value = AUTHORIZATION, required = false) String refreshToken,
                                @RequestHeader(value = ACCEPT_LANGUAGE, defaultValue = DEFAULT_LANGUAGE) String acceptLanguage) {
        return businessAuthService.refresh(refreshToken, acceptLanguage);
    }
}
