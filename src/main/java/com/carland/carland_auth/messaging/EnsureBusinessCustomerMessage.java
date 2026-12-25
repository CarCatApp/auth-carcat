package com.carland.carland_auth.messaging;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

@JsonIgnoreProperties(ignoreUnknown = true)
public record EnsureBusinessCustomerMessage(
        Long businessUserId,
        String phoneNumber,
        String name,
        String taxNumber,
        String acceptLanguage,
        int attempt
) {
}
