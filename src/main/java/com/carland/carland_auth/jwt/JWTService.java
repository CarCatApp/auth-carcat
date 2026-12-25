package com.carland.carland_auth.jwt;

import static com.carland.carland_auth.model.constant.HeaderConstants.BEARER_PREFIX;
import com.carland.carland_auth.exceptions.BusinessError;
import com.carland.carland_auth.entity.User;
import com.carland.carland_auth.exceptions.AuthApiException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.util.Date;
import java.util.function.Function;

@Service
@Slf4j
public class JWTService {

    @Value("${access.token.secret-key}")
    private String accessTokenSecretKey;

    @Value("${authentication.token.secret-key}")
    private String authenticationTokenSecretKey;

    @Value("${refresh.token.secret-key}")
    private String refreshTokenSecretKey;

    @Value("${carland.issuer.key}")
    private String issuerKey;

    @Value("${carland.admin.panel-phone:}")
    private String panelAdminPhone;

    @Value("${carland.admin.panel-token-seconds:21600}")
    private Long panelAdminTokenSeconds;


    public String generateAccessToken(User user, Long expirationTime) {
        boolean mustChange = user.getStatus() != null
                && "INVITED".equalsIgnoreCase(user.getStatus());
        return generateAccessToken(user, resolveAccessExpiration(user, expirationTime), mustChange);
    }

    /**
     * tr: Panel admin telefonu ise panel süresi, değilse verilen süre.
     * en: Panel admin phone gets the panel lifetime; everyone else keeps the given one.
     */
    private Long resolveAccessExpiration(User user, Long expirationTime) {
        if (panelAdminPhone != null && !panelAdminPhone.isBlank()
                && panelAdminPhone.equals(user.getPhoneNumber())
                && panelAdminTokenSeconds != null) {
            return panelAdminTokenSeconds;
        }
        return expirationTime;
    }

    public String generateAccessToken(User user, Long expirationTime, boolean mustChangePassword) {
        return Jwts.builder()
                .subject(user.getPhoneNumber())
                .claim("userId", user.getId())
                .claim("role", user.getRole())
                .claim("name", user.getName())
                .claim("surname", user.getSurname())
                .claim("mustChangePassword", mustChangePassword)
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(expirationTime)))
                .signWith(getSignKey(accessTokenSecretKey))
                .issuer(issuerKey)
                .compact();
    }

    public String generateRefreshToken(User user, Long expirationTime) {
        return Jwts.builder()
                .subject(user.getPhoneNumber())
                .claim("userId", user.getId())
                .claim("role", user.getRole())
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(expirationTime)))
                .signWith(getSignKey(refreshTokenSecretKey))
                .issuer(issuerKey)
                .compact();
    }

    public String generateBusinessRefreshToken(Long businessUserId, String phoneNumber, String role, Long expirationTime) {
        return Jwts.builder()
                .subject(phoneNumber)
                .claim("userId", businessUserId)
                .claim("role", role)
                .claim("type", "BUSINESS_REFRESH")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(expirationTime)))
                .signWith(getSignKey(refreshTokenSecretKey))
                .issuer(issuerKey)
                .compact();
    }

    public void assertBusinessRefreshToken(String token) {
        if (token == null || token.isBlank()) {
            throw BusinessError.REFRESH_TOKEN_NOT_FOUND.raise();
        }
        String raw = stripBearer(token);
        try {
            Claims claims = Jwts.parser()
                    .verifyWith(getSignKey(refreshTokenSecretKey))
                    .build()
                    .parseSignedClaims(raw)
                    .getPayload();
            if (!"BUSINESS_REFRESH".equals(claims.get("type", String.class))) {
                throw BusinessError.REFRESH_TOKEN_NOT_FOUND.raise();
            }
            if (claims.getExpiration() != null && claims.getExpiration().before(new Date())) {
                throw BusinessError.AUTH_TOKEN_EXPIRED.raise();
            }
        } catch (AuthApiException ex) {
            throw ex;
        } catch (ExpiredJwtException ex) {
            throw BusinessError.AUTH_TOKEN_EXPIRED.raise();
        } catch (Exception ex) {
            throw BusinessError.REFRESH_TOKEN_NOT_FOUND.raise();
        }
    }

    public String generateAuthenticationToken(User user, Long expirationTime) {
        return Jwts.builder()
                .claim("userId", user.getId())
                .claim("type", "AUTHENTICATION")
                .subject("user-authentication")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(expirationTime)))
                .signWith(getSignKey(authenticationTokenSecretKey))
                .compact();
    }

    /**
     * New-users flow authToken (user may not exist yet). Carries phone + purpose.
     */
    public String generatePhoneAuthToken(String phoneNumber, String purpose, Long expirationTime) {
        return Jwts.builder()
                .claim("phoneNumber", phoneNumber)
                .claim("purpose", purpose == null ? "REGISTER" : purpose.toUpperCase())
                .claim("type", "AUTH_FLOW")
                .subject("auth-flow")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(expirationTime)))
                .signWith(getSignKey(authenticationTokenSecretKey))
                .compact();
    }

    /**
     * Staff access token. Same claims as a customer access token, own lifetime.
     * Does not use {@code access.token.expiration}.
     */
    public String generateStaffAccessToken(Long staffId, String phoneNumber, String role,
                                           String name, String surname,
                                           long expirationSeconds, boolean mustChangePassword) {
        var builder = Jwts.builder()
                .subject(phoneNumber)
                .claim("userId", staffId)
                .claim("role", role)
                .claim("name", name)
                .claim("surname", surname)
                .claim("mustChangePassword", mustChangePassword);
        if ("BUSINESS".equals(role)) {
            builder.claim("X-Business-User-Id", staffId);
        }
        return builder
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(expirationSeconds)))
                .signWith(getSignKey(accessTokenSecretKey))
                .issuer(issuerKey)
                .compact();
    }

    public String generateStaffResetToken(Long staffId, String phoneNumber, Long expirationTime) {
        return Jwts.builder()
                .claim("userId", staffId)
                .claim("phoneNumber", phoneNumber)
                .claim("purpose", "STAFF_PASSWORD_RESET")
                .claim("type", "AUTH_FLOW")
                .subject("staff-password-reset")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(expirationTime)))
                .signWith(getSignKey(authenticationTokenSecretKey))
                .compact();
    }

    public String generateBusinessFlowToken(Long businessUserId, String phoneNumber, String purpose, Long expirationTime) {
        return Jwts.builder()
                .claim("userId", businessUserId)
                .claim("phoneNumber", phoneNumber)
                .claim("purpose", purpose)
                .claim("type", "BUSINESS_AUTH")
                .subject("business-registration")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(expirationTime)))
                .signWith(getSignKey(authenticationTokenSecretKey))
                .compact();
    }

    public void assertBusinessFlowToken(String token, String purpose) {
        if (token == null || token.isBlank()) {
            throw BusinessError.INVALID_TOKEN.raise();
        }
        String raw = stripBearer(token);
        try {
            Claims claims = Jwts.parser()
                    .verifyWith(getSignKey(authenticationTokenSecretKey))
                    .build()
                    .parseSignedClaims(raw)
                    .getPayload();
            if (!"BUSINESS_AUTH".equals(claims.get("type", String.class))) {
                throw BusinessError.INVALID_TOKEN.raise();
            }
            String tokenPurpose = claims.get("purpose", String.class);
            if (purpose != null && !purpose.equalsIgnoreCase(tokenPurpose)) {
                throw BusinessError.INVALID_TOKEN.raise();
            }
            if (claims.getExpiration() != null && claims.getExpiration().before(new Date())) {
                throw BusinessError.AUTH_TOKEN_EXPIRED.raise();
            }
        } catch (AuthApiException ex) {
            throw ex;
        } catch (ExpiredJwtException ex) {
            throw BusinessError.AUTH_TOKEN_EXPIRED.raise();
        } catch (Exception ex) {
            throw BusinessError.INVALID_TOKEN.raise();
        }
    }

    public void assertStaffResetToken(String token) {
        assertPhoneAuthToken(token);
        String purpose = extractPurposeFromAuthToken(token);
        if (!"STAFF_PASSWORD_RESET".equalsIgnoreCase(purpose)) {
            throw new AuthApiException("INVALID_TOKEN", "Your session expired. Please start again.", HttpStatus.UNAUTHORIZED);
        }
    }

    public String extractPhoneFromAuthToken(String token) {
        return extractClaim(stripBearer(token), claims -> claims.get("phoneNumber", String.class), authenticationTokenSecretKey);
    }

    public String extractPurposeFromAuthToken(String token) {
        return extractClaim(stripBearer(token), claims -> claims.get("purpose", String.class), authenticationTokenSecretKey);
    }

    public boolean isPhoneAuthTokenValid(String token) {
        try {
            assertPhoneAuthToken(token);
            return true;
        } catch (AuthApiException ex) {
            return false;
        }
    }

    /**
     * Validates NewUsers authToken. Throws AUTH_TOKEN_EXPIRED or INVALID_TOKEN (401).
     */
    public void assertPhoneAuthToken(String token) {
        if (token == null || token.isBlank()) {
            throw new AuthApiException("INVALID_TOKEN", "Your session expired. Please start again.", HttpStatus.UNAUTHORIZED);
        }
        String raw = stripBearer(token);
        try {
            Claims claims = Jwts.parser()
                    .verifyWith(getSignKey(authenticationTokenSecretKey))
                    .build()
                    .parseSignedClaims(raw)
                    .getPayload();
            if (!"AUTH_FLOW".equals(claims.get("type", String.class))) {
                throw new AuthApiException("INVALID_TOKEN", "Your session expired. Please start again.", HttpStatus.UNAUTHORIZED);
            }
            if (claims.getExpiration() != null && claims.getExpiration().before(new Date())) {
                throw new AuthApiException("AUTH_TOKEN_EXPIRED", "Your session expired. Please start again.", HttpStatus.UNAUTHORIZED);
            }
        } catch (AuthApiException ex) {
            throw ex;
        } catch (ExpiredJwtException ex) {
            throw new AuthApiException("AUTH_TOKEN_EXPIRED", "Your session expired. Please start again.", HttpStatus.UNAUTHORIZED);
        } catch (Exception ex) {
            throw new AuthApiException("INVALID_TOKEN", "Your session expired. Please start again.", HttpStatus.UNAUTHORIZED);
        }
    }

    /**
     * Extracts purpose claim and logs it (PO/debug). Returns raw claim (may include |SET_PIN).
     */
    public String extractAndLogPurposeFromAuthToken(String token) {
        String purpose = extractPurposeFromAuthToken(token);
        log.info("purpose extracted from JWT: {}", purpose);
        return purpose;
    }

    private String stripBearer(String token) {
        if (token == null) {
            return null;
        }
        String t = token.trim();
        return t.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())
                ? t.substring(BEARER_PREFIX.length()).trim() : t;
    }


    public Long extractUserId(String token) {
        return extractClaim(token, claims -> claims.get("userId", Long.class), accessTokenSecretKey);
    }

    public Long extractUserIdFromRefreshToken(String token) {
        return extractClaim(stripBearer(token), claims -> claims.get("userId", Long.class), refreshTokenSecretKey);
    }

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject, accessTokenSecretKey);
    }


    public Long extractUserIdFromAuthenticationToken(String token) {
        return extractClaim(stripBearer(token), claims -> {
            Object value = claims.get("userId");
            if (value instanceof Number number) {
                return number.longValue();
            }
            return null;
        }, authenticationTokenSecretKey);
    }


    public boolean isAccessTokenValid(String token) {
        return !isTokenExpired(token, accessTokenSecretKey);
    }

    public boolean isAuthenticationTokenValid(String token) {
        return !isTokenExpired(stripBearer(token), authenticationTokenSecretKey);
    }

    public boolean isRefreshTokenValid(String token) {
        return !isTokenExpired(stripBearer(token), refreshTokenSecretKey);
    }


    private boolean isTokenExpired(String token, String key) {
        try {
            Date exp = extractClaim(token, Claims::getExpiration, key);
            return exp.before(new Date());
        } catch (ExpiredJwtException e) {
            return true;
        }
    }


    private <T> T extractClaim(String token, Function<Claims, T> claimsResolver, String key) {
        Claims claims = Jwts.parser()
                .verifyWith(getSignKey(key))
                .build()
                .parseSignedClaims(token)
                .getPayload();

        return claimsResolver.apply(claims);
    }

    private SecretKey getSignKey(String key) {
        return Keys.hmacShaKeyFor(key.getBytes());
    }

    public String extractUserRoleFromAuthenticationToken(String token) {
        return extractClaim(stripBearer(token), claims -> claims.get("role", String.class), authenticationTokenSecretKey);
    }

    public String extractUserRoleFromAccessToken(String token) {
        return extractClaim(stripBearer(token), claims -> claims.get("role", String.class), accessTokenSecretKey);
    }

    public Boolean extractMustChangePassword(String token) {
        String raw = stripBearer(token);
        Boolean value = extractClaim(raw, claims -> claims.get("mustChangePassword", Boolean.class), accessTokenSecretKey);
        return Boolean.TRUE.equals(value);
    }
}
