package com.carland.carland_auth.feign;

import feign.Request;
import org.springframework.context.annotation.Bean;

import java.time.Duration;

/**
 * tr: Yalnız promo ön bakışı. Carland yanıt vermezse çağrı kısa kesilir.
 * en: Promo preview only. The call stops quickly when carland does not answer.
 */
public class PromoCheckFeignConfig {

    @Bean
    public Request.Options promoCheckRequestOptions() {
        return new Request.Options(Duration.ofMillis(400), Duration.ofMillis(800), true);
    }
}
