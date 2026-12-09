package com.carland.carland_auth.controller;

import static com.carland.carland_auth.model.constant.HeaderConstants.ACCEPT_LANGUAGE;
import static com.carland.carland_auth.model.constant.HeaderConstants.DEFAULT_LANGUAGE;
import com.carland.carland_auth.model.dto.request.BusinessOtpVerifyRequest;
import com.carland.carland_auth.model.dto.request.BusinessPasswordRequest;
import com.carland.carland_auth.model.dto.request.BusinessPhoneRequest;
import com.carland.carland_auth.model.dto.request.BusinessRegisterRequest;
import com.carland.carland_auth.model.dto.response.BusinessOtpResponse;
import com.carland.carland_auth.model.dto.response.BusinessOtpVerifyResponse;
import com.carland.carland_auth.model.dto.response.TaxpayerNameResponse;
import com.carland.carland_auth.model.dto.response.UserResponse;
import com.carland.carland_auth.service.BusinessRegistrationService;
import com.carland.carland_auth.service.TaxpayerLookupService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/business")
@RequiredArgsConstructor
@Validated
public class BusinessRegistrationController {

    private final BusinessRegistrationService businessRegistrationService;
    private final TaxpayerLookupService taxpayerLookupService;

    @GetMapping("/taxpayer")
    public TaxpayerNameResponse findTaxpayer(
            @RequestParam
            @NotBlank(message = "Tax number is required.")
            @Pattern(regexp = "\\d+[12]", message = "Tax number must end with 1 or 2.")
            String taxNumber) {
        return taxpayerLookupService.findName(taxNumber);
    }

    @PostMapping("/register")
    public BusinessOtpResponse register(@Valid @RequestBody BusinessRegisterRequest request,
                                        @RequestHeader(value = ACCEPT_LANGUAGE, defaultValue = DEFAULT_LANGUAGE) String acceptLanguage) {
        return businessRegistrationService.register(request, acceptLanguage);
    }

    @PostMapping("/otp/resend")
    public BusinessOtpResponse resend(@Valid @RequestBody BusinessPhoneRequest request,
                                      @RequestHeader(value = ACCEPT_LANGUAGE, defaultValue = DEFAULT_LANGUAGE) String acceptLanguage) {
        return businessRegistrationService.resend(request, acceptLanguage);
    }

    @PostMapping("/otp/verify")
    public BusinessOtpVerifyResponse verify(@Valid @RequestBody BusinessOtpVerifyRequest request,
                                            @RequestHeader(value = ACCEPT_LANGUAGE, defaultValue = DEFAULT_LANGUAGE) String acceptLanguage) {
        return businessRegistrationService.verify(request, acceptLanguage);
    }

    @PostMapping("/password")
    public UserResponse setPassword(@Valid @RequestBody BusinessPasswordRequest request,
                                    @RequestHeader(value = ACCEPT_LANGUAGE, defaultValue = DEFAULT_LANGUAGE) String acceptLanguage) {
        return businessRegistrationService.setPassword(request, acceptLanguage);
    }
}
