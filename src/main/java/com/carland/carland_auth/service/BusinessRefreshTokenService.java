package com.carland.carland_auth.service;

import com.carland.carland_auth.entity.BusinessRefreshTokenEntity;
import com.carland.carland_auth.entity.BusinessUserEntity;
import com.carland.carland_auth.jwt.JWTService;
import com.carland.carland_auth.repository.BusinessRefreshTokenRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class BusinessRefreshTokenService {

    private final BusinessRefreshTokenRepository businessRefreshTokenRepository;
    private final JWTService jwtService;

    @Value("${refresh.token.expiration}")
    private Long refreshTokenExpiration;

    @Transactional
    public String issue(BusinessUserEntity user) {
        businessRefreshTokenRepository.revokeActive(user.getId(), LocalDateTime.now());
        String token = jwtService.generateBusinessRefreshToken(
                user.getId(), user.getPhoneNumber(), user.getRole(), refreshTokenExpiration);
        businessRefreshTokenRepository.save(BusinessRefreshTokenEntity.builder()
                .token(token)
                .businessUserId(user.getId())
                .createdAt(LocalDateTime.now())
                .build());
        return token;
    }
}
