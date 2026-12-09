package com.carland.carland_auth.new_users_version.controller;

import static com.carland.carland_auth.model.constant.HeaderConstants.ACCEPT_LANGUAGE;
import com.carland.carland_auth.model.dto.request.UserRequest;
import com.carland.carland_auth.model.dto.response.UserResponse;
import com.carland.carland_auth.new_users_version.dto.AuthFlowResponse;
import com.carland.carland_auth.new_users_version.dto.NewOtpRequest;
import com.carland.carland_auth.new_users_version.dto.PinSetResponse;
import com.carland.carland_auth.new_users_version.dto.PromoCheckRequest;
import com.carland.carland_auth.new_users_version.dto.PromoCheckResponse;
import com.carland.carland_auth.new_users_version.service.NewUsersService;
import com.carland.carland_auth.new_users_version.service.PromoCheckService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

/**
 * Parallel new auth API (PO). Base: {@code /api/v1/newUsers}.
 */
@RestController
@RequestMapping("/api/v1/newUsers")
@RequiredArgsConstructor
public class NewUsersController {

    private final NewUsersService newUsersService;
    private final PromoCheckService promoCheckService;

    /**
     * tr: Token yok. Telefon + promo kod. result mobil toast'un türüdür. OK ise mesaj yok, akış sürer.
     * en: No token. Phone plus promo code. result is the mobile toast kind. OK has no message and the flow continues.
     */
    @PostMapping("/promo-check")
    public PromoCheckResponse promoCheck(@RequestBody PromoCheckRequest request,
                                         HttpServletRequest httpRequest,
                                         @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return promoCheckService.check(request, httpRequest, acceptLanguage == null ? "az" : acceptLanguage);
    }

    @PostMapping("/auth")
    public AuthFlowResponse auth(@RequestBody UserRequest request,
                                 HttpServletRequest httpRequest,
                                 @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return newUsersService.auth(request, httpRequest, acceptLanguage == null ? "az" : acceptLanguage);
    }

    @PostMapping("/otp/createAndSend")
    public AuthFlowResponse createAndSend(@RequestBody NewOtpRequest request,
                                          HttpServletRequest httpRequest,
                                          @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return newUsersService.createAndSend(request, httpRequest, acceptLanguage == null ? "az" : acceptLanguage);
    }

    @PostMapping("/otp/verify")
    public AuthFlowResponse verify(@RequestBody NewOtpRequest request,
                                   @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return newUsersService.verify(request, acceptLanguage == null ? "az" : acceptLanguage);
    }

    @PutMapping("/setPinCode")
    public PinSetResponse setPinCode(@RequestBody UserRequest request,
                                     @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return newUsersService.setPinCode(request, acceptLanguage == null ? "az" : acceptLanguage);
    }

    @PostMapping("/login")
    public UserResponse login(@RequestBody UserRequest request,
                              @RequestHeader(value = ACCEPT_LANGUAGE, required = false) String acceptLanguage) {
        return newUsersService.login(request, acceptLanguage == null ? "az" : acceptLanguage);
    }
}
