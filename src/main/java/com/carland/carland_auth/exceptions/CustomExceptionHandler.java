package com.carland.carland_auth.exceptions;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import feign.FeignException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageConversionException;
import jakarta.validation.ConstraintViolationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.io.IOException;
import java.net.UnknownHostException;
import java.time.LocalDateTime;
import java.util.stream.Collectors;

@RestControllerAdvice
@RequiredArgsConstructor
@Slf4j
public class CustomExceptionHandler {

private final ObjectMapper objectMapper;



    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ResponseException> handleValidationException(MethodArgumentNotValidException ex) {
        String errorMessage = ex.getBindingResult().getFieldErrors().stream()
                .map(fieldError -> fieldError.getField() + ": " + fieldError.getDefaultMessage())
                .collect(Collectors.joining(", "));

        return validationError(errorMessage);
    }

    @ExceptionHandler(ConstraintViolationException.class)
    public ResponseEntity<ResponseException> handleConstraintViolation(ConstraintViolationException ex) {
        String errorMessage = ex.getConstraintViolations().stream()
                .map(violation -> {
                    String path = violation.getPropertyPath().toString();
                    int dot = path.lastIndexOf('.');
                    String field = dot >= 0 ? path.substring(dot + 1) : path;
                    return field + ": " + violation.getMessage();
                })
                .collect(Collectors.joining(", "));
        return validationError(errorMessage);
    }

    @ExceptionHandler(MissingServletRequestParameterException.class)
    public ResponseEntity<ResponseException> handleMissingRequestParam(MissingServletRequestParameterException ex) {
        return validationError(ex.getParameterName() + " is required.");
    }

    private ResponseEntity<ResponseException> validationError(String errorMessage) {
        ResponseException responseException = ResponseException.builder()
                .error("VALIDATION_ERROR")
                .message(errorMessage)
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.BAD_REQUEST.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.BAD_REQUEST);
    }


    @ExceptionHandler(HttpMessageConversionException.class)
    public ResponseEntity<ResponseException> handleMissingBodyException(HttpMessageConversionException ex) {
        ResponseException responseException=ResponseException.builder()
                .error("Body is required")
                .message("Məlumatlar əksikdir!")
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.BAD_REQUEST.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(MsmTransactionException.class)
    public ResponseEntity<ResponseException> handleMsmTransactionException(MsmTransactionException ex) {
        ResponseException responseException=ResponseException.builder()
                .error("Otp message error")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.BAD_REQUEST.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.BAD_REQUEST);
    }
    @ExceptionHandler(InvalidStatusException .class)
    public ResponseEntity<ResponseException> handleUserStatusException(InvalidStatusException  ex) {
        ResponseException responseException=ResponseException.builder()
                .error("Invalid user status")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.BAD_REQUEST.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.BAD_REQUEST);
    }


    @ExceptionHandler(ResourceNotFoundException .class)
    public ResponseEntity<ResponseException> handleResourceNotFoundException(ResourceNotFoundException  ex) {
        ResponseException responseException=ResponseException.builder()
                .error("Resource not found error")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.NOT_FOUND.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.NOT_FOUND);
    }

    @ExceptionHandler(InvalidOtpCodeException .class)
    public ResponseEntity<ResponseException> handleInvalidOtpCodeException(InvalidOtpCodeException  ex) {
        ResponseException responseException=ResponseException.builder()
                .error("Invalid Otp error")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.BAD_REQUEST.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(ExpiredOtpException.class)
    public ResponseEntity<ResponseException> handleExpiredOtpException(ExpiredOtpException ex) {
        ResponseException responseException=ResponseException.builder()
                .error("Expired Otp error")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.BAD_REQUEST.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(UsernameAlreadyExistException.class)
    public ResponseEntity<ResponseException> handleUsernameAlreadyExistException(UsernameAlreadyExistException ex) {
        ResponseException responseException=ResponseException.builder()
                .error("User already exists")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.CONFLICT.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.CONFLICT);
    }

    @ExceptionHandler(MissingFieldException.class)
    public ResponseEntity<ResponseException> handleMissingFieldException(MissingFieldException ex) {
        ResponseException responseException=ResponseException.builder()
                .error("Missed required fields")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.BAD_REQUEST.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(UserNotFoundException.class)
    public ResponseEntity<ResponseException> handleUserNotFoundException(UserNotFoundException ex) {
        ResponseException responseException=ResponseException.builder()
                .error("User not found")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.NOT_FOUND.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.NOT_FOUND);
    }

    @ExceptionHandler(WrongPasswordException.class)
    public ResponseEntity<ResponseException> handleWrongPasswordException(WrongPasswordException ex) {
        ResponseException responseException=ResponseException.builder()
                .error("Wrong password")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.UNAUTHORIZED.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.UNAUTHORIZED);
    }

    @ExceptionHandler(WeakPinException.class)
    public ResponseEntity<ResponseException> handleWeakPinException(WeakPinException ex) {
        ResponseException responseException = ResponseException.builder()
                .error("Weak PIN")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.BAD_REQUEST.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(PinLockedException.class)
    public ResponseEntity<ResponseException> handlePinLockedException(PinLockedException ex) {
        ResponseException responseException = ResponseException.builder()
                .error("LOGIN_LOCKED")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.TOO_MANY_REQUESTS.value())
                .lockedUntil(ex.getLockedUntil())
                .remainingSeconds(ex.getRemainingSeconds())
                .retryAfter(ex.getRemainingSeconds())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.TOO_MANY_REQUESTS);
    }

    @ExceptionHandler(AuthApiException.class)
    public ResponseEntity<ResponseException> handleAuthApiException(AuthApiException ex) {
        ResponseException.ResponseExceptionBuilder builder = ResponseException.builder()
                .error(ex.getError())
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(ex.getStatus().value());
        if (ex.getLockedUntil() != null) {
            builder.lockedUntil(ex.getLockedUntil())
                    .remainingSeconds(ex.getRemainingSeconds())
                    .retryAfter(ex.getRemainingSeconds());
        }
        return new ResponseEntity<>(builder.build(), ex.getStatus());
    }

    @ExceptionHandler(RefreshTokenNotSetException.class)
    public ResponseEntity<ResponseException> handleRefreshTokenNotSetException(RefreshTokenNotSetException ex) {
        ResponseException responseException=ResponseException.builder()
                .error("Refresh token not found")
                .message(ex.getMessage())
                .timeStamp(LocalDateTime.now())
                .status(HttpStatus.UNAUTHORIZED.value())
                .build();
        return new ResponseEntity<>(responseException, HttpStatus.UNAUTHORIZED);
    }

    @ExceptionHandler(FeignException.class)
    public ResponseEntity<ResponseException> handleFeignException(FeignException ex) {
        String feignError = ex.contentUTF8();
        String error = "Unexpected error";
        String message = "Bilinməyən daxili xəta";

        if (feignError != null && !feignError.isBlank()) {
            try {
                JsonNode jsonNode = objectMapper.readTree(feignError);
                if (jsonNode.hasNonNull("error")) {
                    error = jsonNode.get("error").asText();
                }
                if (jsonNode.hasNonNull("message")) {
                    message = jsonNode.get("message").asText();
                }
            } catch (IOException e) {
                log.error("IO  error message : {}", e.getMessage());
            }
        }

        int status = ex.status();
        HttpStatus httpStatus = HttpStatus.resolve(status);
        if (httpStatus == null) {
            httpStatus = HttpStatus.BAD_GATEWAY;
            Throwable cause = rootCause(ex);
            if (cause instanceof UnknownHostException) {
                error = "SMS_DNS";
                message = "SMS xidmətinə qoşulmaq mümkün olmadı";
                log.error("FEIGN_DNS_FAIL host={}", cause.getMessage());
            } else {
                log.error("FEIGN_FAIL status={} cause={}", status, cause.getClass().getSimpleName());
            }
        } else {
            log.error("error message is : {} ", message);
        }

        ResponseException responseException = ResponseException.builder()
                .error(error)
                .message(message)
                .timeStamp(LocalDateTime.now())
                .status(httpStatus.value())
                .build();
        return new ResponseEntity<>(responseException, httpStatus);
    }

    private static Throwable rootCause(Throwable ex) {
        Throwable cause = ex;
        while (cause.getCause() != null && cause.getCause() != cause) {
            cause = cause.getCause();
        }
        return cause;
    }


}
