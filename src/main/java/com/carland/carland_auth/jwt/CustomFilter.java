package com.carland.carland_auth.jwt;

import static com.carland.carland_auth.model.constant.HeaderConstants.ACCEPT_LANGUAGE;
import static com.carland.carland_auth.model.constant.HeaderConstants.AUTHORIZATION;
import static com.carland.carland_auth.model.constant.HeaderConstants.BEARER_PREFIX;
import static com.carland.carland_auth.model.constant.HeaderConstants.DEFAULT_LANGUAGE;
import com.carland.carland_auth.model.enums.EnumMessagesLangValues;
import io.jsonwebtoken.ExpiredJwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Set;

@Component
@RequiredArgsConstructor
public class CustomFilter extends OncePerRequestFilter {

    private final JWTService jwtService;

    private static final Set<String> PUBLIC_PATHS = Set.of(
            "/api/v1/users/register",
            "/api/v1/users/authentication",
            "/api/v1/users/login",
            "/api/v1/users/update/password",
            "/api/v1/users/update/pin",
            "/api/v1/users/updatePassword",
            "/api/v1/newUsers/auth",
            "/api/v1/newUsers/promo-check",
            "/api/v1/newUsers/login",
            "/api/v1/newUsers/otp/createAndSend",
            "/api/v1/newUsers/otp/verify",
            "/api/v1/newUsers/setPinCode",
            "/api/v1/staff/login",
            "/api/v1/staff/password/forgot",
            "/api/v1/staff/password/verify-otp",
            "/api/v1/staff/password/reset",
            "/api/v1/business/taxpayer",
            "/api/v1/business/register",
            "/api/v1/business/otp/resend",
            "/api/v1/business/otp/verify",
            "/api/v1/business/password",
            "/api/v1/business/login",
            "/api/v1/business/password/forgot",
            "/api/v1/business/password/otp/resend",
            "/api/v1/business/password/otp/verify",
            "/api/v1/business/password/reset",
            "/api/v1/internal/staff/provision",
            "/api/v1/internal/staff/disable",
            "/api/v1/internal/staff/manual",
            "/api/v1/internal/staff/role",
            "/api/v1/internal/staff/notify-sms",
            "/api/v1/users/getNameSurname",
            "/api/v1/users/list"
    );

    private static final Set<String> AUTH_TOKEN_PATHS = Set.of(
            "/api/v1/otp/createAndSend",
            "/api/v1/otp/verify",
            "/api/v1/users/set/password",
            "/api/v1/users/set/pin",
            "/api/v1/users/setPassword"
    );

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        String lang = request.getHeader(ACCEPT_LANGUAGE);
        if (lang == null) lang = DEFAULT_LANGUAGE;

        String path = request.getRequestURI();
        if (PUBLIC_PATHS.contains(path)
                || path.contains("/swagger-ui")
                || path.contains("/v3/api-docs")
                || path.contains("/swagger-resources")
                || path.contains("/webjars/")
                || path.equals("/swagger-custom.js")
                || path.equals("/swagger-auth-config")) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = getTokenFromRequest(request);
        if (token == null) {
            writeErrorResponse(response, EnumMessagesLangValues.TOKEN_MISSING.getMessageByLang(lang));
            return;
        }

        try {
            if (AUTH_TOKEN_PATHS.contains(path)) {
                if (!jwtService.isAuthenticationTokenValid(token)) {
                    writeErrorResponse(response, EnumMessagesLangValues.AUTHENTICATION_TOKEN_EXPIRED.getMessageByLang(lang));
                    return;
                }
                UsernamePasswordAuthenticationToken auth =
                        new UsernamePasswordAuthenticationToken("authentication-flow", null, List.of());
                SecurityContextHolder.getContext().setAuthentication(auth);

                filterChain.doFilter(request, response);

                return;
            }
            if (path.equals("/api/v1/users/refresh") || path.equals("/api/v1/business/refresh")) {

                if (!jwtService.isRefreshTokenValid(token)) {
                    writeErrorResponse(response, EnumMessagesLangValues.AUTHENTICATION_TOKEN_EXPIRED.getMessageByLang(lang));
                    return;
                }
                UsernamePasswordAuthenticationToken auth =
                        new UsernamePasswordAuthenticationToken("refresh-flow", null, List.of());
                SecurityContextHolder.getContext().setAuthentication(auth);

                filterChain.doFilter(request, response);

                return;
            }
            if (!jwtService.isAccessTokenValid(token)) {

                writeErrorResponse(response, EnumMessagesLangValues.TOKEN_INVALID.getMessageByLang(lang));
                return;
            }

            Long userId = jwtService.extractUserId(token);
            String username = jwtService.extractUsername(token);

            CarlandPrincipal principal = new CarlandPrincipal(userId, username);
            UsernamePasswordAuthenticationToken auth =
                    new UsernamePasswordAuthenticationToken(principal, null, List.of());
            SecurityContextHolder.getContext().setAuthentication(auth);

            filterChain.doFilter(request, response);

        } catch (ExpiredJwtException ex) {
            writeErrorResponse(response, EnumMessagesLangValues.TOKEN_EXPIRED.getMessageByLang(lang));
        } catch (Exception ex) {
            System.err.println(ex.getMessage());
            writeErrorResponse(response, "Token yoxlanışı zamanı xəta baş verdi");
        }
    }


    private String getTokenFromRequest(HttpServletRequest request) {
        String header = request.getHeader(AUTHORIZATION);
        return (header != null && header.startsWith(BEARER_PREFIX))
                ? header.substring(BEARER_PREFIX.length()) : null;
    }

    private void writeErrorResponse(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("""
                    {"error":"JWT error","message":"%s","timeStamp":"%s","status":401}
                """.formatted(message, java.time.LocalDateTime.now()));
    }
}
