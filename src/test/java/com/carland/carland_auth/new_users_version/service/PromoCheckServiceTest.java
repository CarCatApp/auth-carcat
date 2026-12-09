package com.carland.carland_auth.new_users_version.service;

import com.carland.carland_auth.entity.User;
import com.carland.carland_auth.model.enums.UserStatus;
import com.carland.carland_auth.feign.CarlandPromoFeign;
import com.carland.carland_auth.feign.dto.PromoPreviewResponse;
import com.carland.carland_auth.new_users_version.dto.PromoCheckRequest;
import com.carland.carland_auth.new_users_version.dto.PromoCheckResponse;
import com.carland.carland_auth.repository.UserRepository;
import com.carland.carland_auth.service.AuthEndpointRateLimiter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PromoCheckServiceTest {

    @Mock UserRepository userRepository;
    @Mock CarlandPromoFeign carlandPromoFeign;
    @Mock AuthEndpointRateLimiter authEndpointRateLimiter;
    @InjectMocks PromoCheckService service;

    @BeforeEach
    void token() {
        ReflectionTestUtils.setField(service, "internalToken", "tok");
    }

    @Test
    void existingAccountWithoutPromoIsOnlyForNewCustomers() {
        when(userRepository.findByPhoneNumber("+994501112233")).thenReturn(active());
        when(carlandPromoFeign.preview(eq("tok"), eq("+994501112233"), eq("carcat2026")))
                .thenReturn(facts(false, false, "USABLE"));

        PromoCheckResponse response = service.check(body(), null, "az");

        assertEquals(PromoCheckService.ONLY_NEW, response.getResult());
        assertEquals("Promo yalnız yeni qeydiyyat üçündür", response.getMessage());
    }

    @Test
    void existingAccountWithTheSameCode() {
        when(userRepository.findByPhoneNumber("+994501112233")).thenReturn(active());
        when(carlandPromoFeign.preview(anyString(), anyString(), anyString()))
                .thenReturn(facts(true, true, "EXPIRED"));

        PromoCheckResponse response = service.check(body(), null, "az");

        assertEquals(PromoCheckService.ALREADY_THIS, response.getResult());
        assertEquals("Siz artıq bu promonu istifadə edirsiniz", response.getMessage());
    }

    @Test
    void existingAccountWithAnotherCode() {
        when(userRepository.findByPhoneNumber("+994501112233")).thenReturn(active());
        when(carlandPromoFeign.preview(anyString(), anyString(), anyString()))
                .thenReturn(facts(true, false, "USABLE"));

        assertEquals(PromoCheckService.ALREADY_OTHER, service.check(body(), null, "az").getResult());
    }

    @Test
    void newAccountReadsTheCodeState() {
        when(userRepository.findByPhoneNumber("+994501112233")).thenReturn(null);
        when(carlandPromoFeign.preview(anyString(), anyString(), anyString()))
                .thenReturn(facts(false, false, "DEACTIVATED"));
        assertEquals(PromoCheckService.DEACTIVATED, service.check(body(), null, "en").getResult());

        when(carlandPromoFeign.preview(anyString(), anyString(), anyString()))
                .thenReturn(facts(false, false, "EXPIRED"));
        assertEquals(PromoCheckService.EXPIRED, service.check(body(), null, "az").getResult());

        when(carlandPromoFeign.preview(anyString(), anyString(), anyString()))
                .thenReturn(facts(false, false, "NOT_STARTED"));
        assertEquals(PromoCheckService.NOT_STARTED, service.check(body(), null, "az").getResult());

        when(carlandPromoFeign.preview(anyString(), anyString(), anyString()))
                .thenReturn(facts(false, false, "NOT_FOUND"));
        assertEquals(PromoCheckService.NOT_FOUND, service.check(body(), null, "az").getResult());

        when(carlandPromoFeign.preview(anyString(), anyString(), anyString()))
                .thenReturn(facts(false, false, "USABLE"));
        PromoCheckResponse ok = service.check(body(), null, "az");
        assertEquals(PromoCheckService.OK, ok.getResult());
        assertNull(ok.getMessage());
    }

    @Test
    void aSilentCarlandCallIsUnavailable() {
        when(carlandPromoFeign.preview(anyString(), anyString(), anyString()))
                .thenThrow(new RuntimeException("down"));

        PromoCheckResponse response = service.check(body(), null, "az");

        assertEquals(PromoCheckService.UNAVAILABLE, response.getResult());
        assertEquals("Xəta baş verdi. Bir az sonra yenidən cəhd edin", response.getMessage());
    }

    private static PromoCheckRequest body() {
        return PromoCheckRequest.builder()
                .phoneNumber("0501112233")
                .promoCode(" carcat2026 ")
                .build();
    }

    private static User active() {
        return User.builder()
                .id(5L)
                .phoneNumber("+994501112233")
                .pinHash("hash")
                .status(UserStatus.ACTIVE.name())
                .build();
    }

    private static PromoPreviewResponse facts(boolean hasPromo, boolean sameCode, String codeState) {
        return PromoPreviewResponse.builder()
                .hasPromo(hasPromo)
                .sameCode(sameCode)
                .codeState(codeState)
                .build();
    }
}
