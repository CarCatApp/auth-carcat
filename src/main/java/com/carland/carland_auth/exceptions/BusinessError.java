package com.carland.carland_auth.exceptions;

import org.springframework.http.HttpStatus;

import java.time.LocalDateTime;

public enum BusinessError {

    INVALID_PHONE(HttpStatus.BAD_REQUEST, "INVALID_PHONE", "Invalid phone number."),
    TAXPAYER_NOT_FOUND(HttpStatus.NOT_FOUND, "TAXPAYER_NOT_FOUND", "No taxpayer was found for this tax number."),
    TAXPAYER_LOOKUP_FAILED(HttpStatus.BAD_GATEWAY, "TAXPAYER_LOOKUP_FAILED", "Taxpayer lookup is unavailable."),
    ACCOUNT_EXISTS(HttpStatus.CONFLICT, "ACCOUNT_EXISTS", "Already have an account? Log in."),
    OTP_INCORRECT(HttpStatus.UNAUTHORIZED, "OTP_INCORRECT", "Incorrect verification code. Please try again."),
    OTP_EXPIRED(HttpStatus.BAD_REQUEST, "OTP_EXPIRED", "This code has expired. Please request a new one."),
    OTP_VERIFY_LOCKED(HttpStatus.TOO_MANY_REQUESTS, "OTP_VERIFY_LOCKED", "You've reached the maximum number of verification attempts. Please try again when the restriction ends."),
    OTP_RESEND_COOLDOWN(HttpStatus.TOO_MANY_REQUESTS, "OTP_RESEND_COOLDOWN", "Please wait before requesting a new code."),
    INVALID_TOKEN(HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", "Your session expired. Please start again."),
    AUTH_TOKEN_EXPIRED(HttpStatus.UNAUTHORIZED, "AUTH_TOKEN_EXPIRED", "Your session expired. Please start again.");

    private final HttpStatus httpStatus;
    private final String code;
    private final String message;

    BusinessError(HttpStatus httpStatus, String code, String message) {
        this.httpStatus = httpStatus;
        this.code = code;
        this.message = message;
    }

    public AuthApiException raise() {
        return new AuthApiException(code, message, httpStatus);
    }

    public AuthApiException raise(LocalDateTime lockedUntil, long remainingSeconds) {
        return new AuthApiException(code, message, httpStatus, lockedUntil, remainingSeconds);
    }
}
