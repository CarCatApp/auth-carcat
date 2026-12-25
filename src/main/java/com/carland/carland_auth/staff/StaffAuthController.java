package com.carland.carland_auth.staff;

import static com.carland.carland_auth.model.constant.HeaderConstants.ACCEPT_LANGUAGE;
import com.carland.carland_auth.model.dto.request.UserRequest;
import com.carland.carland_auth.model.dto.response.UserResponse;
import com.carland.carland_auth.exceptions.AuthApiException;
import com.carland.carland_auth.security.InternalTokenValidator;
import com.carland.carland_auth.staff.dto.StaffDisableRequest;
import com.carland.carland_auth.staff.dto.StaffManualRequest;
import com.carland.carland_auth.staff.dto.StaffNotifySmsRequest;
import com.carland.carland_auth.staff.dto.StaffPasswordChangeRequest;
import com.carland.carland_auth.staff.dto.StaffPasswordForgotRequest;
import com.carland.carland_auth.staff.dto.StaffPasswordResetRequest;
import com.carland.carland_auth.staff.dto.StaffPasswordVerifyRequest;
import com.carland.carland_auth.staff.dto.StaffPasswordVerifyResponse;
import com.carland.carland_auth.staff.dto.StaffProvisionRequest;
import com.carland.carland_auth.staff.dto.StaffProvisionResponse;
import com.carland.carland_auth.staff.dto.StaffRoleRequest;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
@RequiredArgsConstructor
public class StaffAuthController {

    private final StaffAuthService staffAuthService;
    private final StaffPasswordResetService staffPasswordResetService;
    private final InternalTokenValidator internalTokenValidator;

    @PostMapping("/api/v1/internal/staff/provision")
    public StaffProvisionResponse provision(@RequestBody StaffProvisionRequest request,
                                            HttpServletRequest httpRequest,
                                            @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        assertInternalToken(httpRequest);
        return staffAuthService.provision(request, lang(acceptLanguage));
    }

    @PostMapping("/api/v1/internal/staff/disable")
    public void disable(@RequestBody StaffDisableRequest request,
                        HttpServletRequest httpRequest) {
        assertInternalToken(httpRequest);
        staffAuthService.disable(request);
    }

    @PostMapping("/api/v1/internal/staff/manual")
    public void setManual(@RequestBody StaffManualRequest request, HttpServletRequest httpRequest) {
        assertInternalToken(httpRequest);
        staffAuthService.setManual(request);
    }

    @PostMapping("/api/v1/internal/staff/role")
    public void setRole(@RequestBody StaffRoleRequest request, HttpServletRequest httpRequest) {
        assertInternalToken(httpRequest);
        staffAuthService.setRole(request);
    }

    @PostMapping("/api/v1/internal/staff/notify-sms")
    public void notifySms(@RequestBody StaffNotifySmsRequest request,
                          HttpServletRequest httpRequest) {
        assertInternalToken(httpRequest);
        staffPasswordResetService.notifySms(
                request == null ? null : request.getPhoneNumber(),
                request == null ? null : request.getText());
    }

    @PostMapping("/api/v1/staff/login")
    public UserResponse login(@RequestBody UserRequest request,
                              @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return staffAuthService.login(request, lang(acceptLanguage));
    }

    @PutMapping("/api/v1/staff/me/own-password")
    public UserResponse setOwnPassword(@RequestBody StaffPasswordChangeRequest request,
                                       @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return staffAuthService.changePassword(request, lang(acceptLanguage));
    }

    @PostMapping("/api/v1/staff/password/forgot")
    public UserResponse forgotPassword(@RequestBody StaffPasswordForgotRequest request,
                                       @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return staffPasswordResetService.forgot(request, lang(acceptLanguage));
    }

    @PostMapping("/api/v1/staff/password/verify-otp")
    public StaffPasswordVerifyResponse verifyOtp(@RequestBody StaffPasswordVerifyRequest request,
                                                 @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return staffPasswordResetService.verify(request, lang(acceptLanguage));
    }

    @PostMapping("/api/v1/staff/password/reset")
    public UserResponse resetPassword(@RequestBody StaffPasswordResetRequest request,
                                      @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return staffPasswordResetService.reset(request, lang(acceptLanguage));
    }

    private void assertInternalToken(HttpServletRequest request) {
        if (!internalTokenValidator.isConfigured()) {
            throw new AuthApiException("INTERNAL_TOKEN_NOT_CONFIGURED",
                    "CARLAND_INTERNAL_TOKEN is not set", HttpStatus.SERVICE_UNAVAILABLE);
        }
        if (!internalTokenValidator.matches(request)) {
            throw new AuthApiException("INVALID_INTERNAL_TOKEN",
                    "X-Internal-Token is missing or invalid", HttpStatus.UNAUTHORIZED);
        }
    }

    private static String lang(String acceptLanguage) {
        return acceptLanguage == null || acceptLanguage.isBlank() ? "az" : acceptLanguage;
    }
}
