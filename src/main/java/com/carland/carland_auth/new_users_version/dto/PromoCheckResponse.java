package com.carland.carland_auth.new_users_version.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.experimental.FieldDefaults;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@FieldDefaults(level = AccessLevel.PRIVATE)
@JsonInclude(JsonInclude.Include.NON_NULL)
public class PromoCheckResponse {
    /** OK, ONLY_NEW, ALREADY_THIS, ALREADY_OTHER, DEACTIVATED, EXPIRED, NOT_STARTED, NOT_FOUND, UNAVAILABLE */
    String result;
    String message;
}
