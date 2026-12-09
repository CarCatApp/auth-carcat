package com.carland.carland_auth.new_users_version.service;

import com.carland.carland_auth.entity.User;
import com.carland.carland_auth.model.enums.EnumMessagesLangValues;
import com.carland.carland_auth.model.enums.UserStatus;
import com.carland.carland_auth.exceptions.AuthApiException;
import com.carland.carland_auth.feign.CarlandPromoFeign;
import com.carland.carland_auth.feign.dto.PromoPreviewResponse;
import com.carland.carland_auth.new_users_version.dto.PromoCheckRequest;
import com.carland.carland_auth.new_users_version.dto.PromoCheckResponse;
import com.carland.carland_auth.repository.UserRepository;
import com.carland.carland_auth.service.AuthEndpointRateLimiter;
import com.carland.carland_auth.util.PhoneNumbers;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

/**
 * tr: Giriş öncesi promo. Eski hesap auth'ta, kod durumu carland'de. Feign susarsa UNAVAILABLE.
 * en: Pre-login promo. An old account is known in auth, the code state is in carland. A silent Feign call is UNAVAILABLE.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class PromoCheckService {

    public static final String OK = "OK";
    public static final String ONLY_NEW = "ONLY_NEW";
    public static final String ALREADY_THIS = "ALREADY_THIS";
    public static final String ALREADY_OTHER = "ALREADY_OTHER";
    public static final String DEACTIVATED = "DEACTIVATED";
    public static final String EXPIRED = "EXPIRED";
    public static final String NOT_STARTED = "NOT_STARTED";
    public static final String NOT_FOUND = "NOT_FOUND";
    public static final String UNAVAILABLE = "UNAVAILABLE";

    private final UserRepository userRepository;
    private final CarlandPromoFeign carlandPromoFeign;
    private final AuthEndpointRateLimiter authEndpointRateLimiter;

    @Value("${carland.internal-token:}")
    private String internalToken;

    public PromoCheckResponse check(PromoCheckRequest request, HttpServletRequest httpRequest, String acceptLanguage) {
        String lang = acceptLanguage == null ? "az" : acceptLanguage;
        if (request == null) {
            throw new AuthApiException("MISSING_BODY",
                    EnumMessagesLangValues.MISSING_BODY.getMessageByLang(lang), HttpStatus.BAD_REQUEST);
        }
        String phone = PhoneNumbers.normalize(request.getPhoneNumber());
        if (phone == null) {
            throw new AuthApiException("INVALID_PHONE", "Invalid phone number.", HttpStatus.BAD_REQUEST);
        }
        String promoCode = request.getPromoCode() == null ? "" : request.getPromoCode().trim();
        if (promoCode.isEmpty()) {
            throw new AuthApiException("MISSING_FIELD",
                    EnumMessagesLangValues.MISSING_BODY.getMessageByLang(lang), HttpStatus.BAD_REQUEST);
        }
        authEndpointRateLimiter.check(phone, clientIp(httpRequest));

        PromoPreviewResponse facts;
        try {
            facts = carlandPromoFeign.preview(internalToken, phone, promoCode);
        } catch (RuntimeException ex) {
            log.warn("promo preview failed phone={} error={}", phone, ex.getClass().getSimpleName());
            return reply(UNAVAILABLE, EnumMessagesLangValues.CARLAND_SERVICE_ERROR, lang);
        }
        if (facts == null) {
            return reply(UNAVAILABLE, EnumMessagesLangValues.CARLAND_SERVICE_ERROR, lang);
        }
        String result = decide(existingAccount(phone), facts);
        log.info("promo preview phone={} result={}", phone, result);
        if (OK.equals(result)) {
            return PromoCheckResponse.builder().result(OK).build();
        }
        return reply(result, messageFor(result), lang);
    }

    static String decide(boolean existingAccount, PromoPreviewResponse facts) {
        if (existingAccount) {
            if (facts.isHasPromo() && facts.isSameCode()) {
                return ALREADY_THIS;
            }
            if (facts.isHasPromo()) {
                return ALREADY_OTHER;
            }
            return ONLY_NEW;
        }
        String state = facts.getCodeState();
        if (DEACTIVATED.equals(state)) {
            return DEACTIVATED;
        }
        if (EXPIRED.equals(state)) {
            return EXPIRED;
        }
        if (NOT_STARTED.equals(state)) {
            return NOT_STARTED;
        }
        if ("USABLE".equals(state)) {
            return OK;
        }
        return NOT_FOUND;
    }

    private boolean existingAccount(String phone) {
        User user = userRepository.findByPhoneNumber(phone);
        if (user == null) {
            return false;
        }
        boolean hasPin = user.getPinHash() != null && !user.getPinHash().isBlank();
        boolean active = UserStatus.ACTIVE.name().equalsIgnoreCase(user.getStatus());
        boolean deleted = UserStatus.DELETED.name().equalsIgnoreCase(user.getStatus());
        return hasPin && active && !deleted;
    }

    private static PromoCheckResponse reply(String result, EnumMessagesLangValues message, String lang) {
        return PromoCheckResponse.builder()
                .result(result)
                .message(message.getMessageByLang(lang))
                .build();
    }

    private static EnumMessagesLangValues messageFor(String result) {
        return switch (result) {
            case ONLY_NEW -> EnumMessagesLangValues.PROMO_ONLY_NEW;
            case ALREADY_THIS -> EnumMessagesLangValues.PROMO_ALREADY_THIS;
            case ALREADY_OTHER -> EnumMessagesLangValues.PROMO_ALREADY_OTHER;
            case DEACTIVATED -> EnumMessagesLangValues.PROMO_DEACTIVATED;
            case EXPIRED -> EnumMessagesLangValues.PROMO_EXPIRED;
            case NOT_STARTED -> EnumMessagesLangValues.PROMO_NOT_STARTED;
            default -> EnumMessagesLangValues.PROMO_NOT_FOUND;
        };
    }

    private static String clientIp(HttpServletRequest request) {
        if (request == null) {
            return "unknown";
        }
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        String realIp = request.getHeader("X-Real-IP");
        if (realIp != null && !realIp.isBlank()) {
            return realIp.trim();
        }
        return request.getRemoteAddr() == null ? "unknown" : request.getRemoteAddr();
    }
}
