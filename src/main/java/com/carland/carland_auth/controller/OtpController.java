package com.carland.carland_auth.controller;

import static com.carland.carland_auth.model.constant.HeaderConstants.ACCEPT_LANGUAGE;
import static com.carland.carland_auth.model.constant.HeaderConstants.AUTHORIZATION;
import com.carland.carland_auth.model.dto.request.OtpRequest;
import com.carland.carland_auth.model.dto.response.OtpResponse;
import com.carland.carland_auth.jwt.JWTService;
import com.carland.carland_auth.service.interfaces.OtpService;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/otp")
@RequiredArgsConstructor

public class OtpController {
    private final OtpService otpService;
    private final JWTService jwtService;

    @PostMapping("/createAndSend")
    public OtpResponse createOtp(@RequestHeader(AUTHORIZATION) String authenticationToken,
                                 @RequestHeader(name = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        Long userId = jwtService.extractUserIdFromAuthenticationToken(authenticationToken);
        return otpService.createOtp(userId, acceptLanguage);
    }


    @PostMapping("/verify")
    public OtpResponse verifyOtp(@RequestBody OtpRequest otpVerifyRequest,
                                 @RequestHeader(AUTHORIZATION) String authenticationToken,
                                 @RequestHeader(name = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {

        Long userId = jwtService.extractUserIdFromAuthenticationToken(authenticationToken);
        return otpService.verifyOtp(otpVerifyRequest, userId, acceptLanguage);
    }

}
