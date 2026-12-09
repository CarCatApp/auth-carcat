package com.carland.carland_auth.repository;

import com.carland.carland_auth.entity.BusinessUserEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface BusinessUserRepository extends JpaRepository<BusinessUserEntity, Long> {

    BusinessUserEntity findByPhoneNumber(String phoneNumber);

    boolean existsByPhoneNumber(String phoneNumber);
}
