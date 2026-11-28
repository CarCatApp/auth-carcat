package com.carland.carland_auth.feign;

import com.carland.carland_auth.feign.dto.PromoPreviewResponse;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;

@FeignClient(name = "carlandPromoClient", url = "${carland.api.url}", configuration = PromoCheckFeignConfig.class)
public interface CarlandPromoFeign {

    @GetMapping("/api/v1/internal/promo/preview")
    PromoPreviewResponse preview(@RequestHeader("X-Internal-Token") String internalToken,
                                 @RequestParam("phoneNumber") String phoneNumber,
                                 @RequestParam("promoCode") String promoCode);
}
