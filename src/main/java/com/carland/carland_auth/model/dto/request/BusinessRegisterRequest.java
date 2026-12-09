package com.carland.carland_auth.model.dto.request;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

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
public class BusinessRegisterRequest {
    @NotBlank(message = "Phone number is required.")
    String phoneNumber;
    String name;
    String taxNumber;
    @NotNull(message = "Please agree to the Terms of Service and Privacy Policy.")
    @AssertTrue(message = "Please agree to the Terms of Service and Privacy Policy.")
    Boolean termsAccepted;
}
