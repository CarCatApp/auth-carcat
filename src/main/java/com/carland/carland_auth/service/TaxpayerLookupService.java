package com.carland.carland_auth.service;

import com.carland.carland_auth.model.dto.response.TaxpayerNameResponse;
import com.carland.carland_auth.exceptions.BusinessError;
import com.carland.carland_auth.feign.ETaxesFeign;
import com.carland.carland_auth.feign.dto.FindTaxpayerRequest;
import com.carland.carland_auth.feign.dto.FindTaxpayerResponse;
import feign.FeignException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

@Service
@RequiredArgsConstructor
@Slf4j
public class TaxpayerLookupService {

    static final String SERVICE_CODE = "findTaxpayerByTinAndName";
    static final String NATURAL_PERSON = "naturalPerson";
    static final String LEGAL_ENTITY = "legalEntity";

    private final ETaxesFeign eTaxesFeign;

    public TaxpayerNameResponse findName(String taxNumber) {
        taxNumber = taxNumber.trim();
        String type = taxNumber.endsWith("2") ? NATURAL_PERSON : LEGAL_ENTITY;
        FindTaxpayerResponse response;
        try {
            response = eTaxesFeign.findTaxpayer(FindTaxpayerRequest.builder()
                    .tin(taxNumber)
                    .type(type)
                    .serviceCode(SERVICE_CODE)
                    .build());
        } catch (FeignException ex) {
            log.warn("Taxpayer lookup failed status={} type={}", ex.status(), ex.getClass().getSimpleName());
            throw BusinessError.TAXPAYER_LOOKUP_FAILED.raise();
        }
        String name = firstName(response);
        if (!StringUtils.hasText(name)) {
            throw BusinessError.TAXPAYER_NOT_FOUND.raise();
        }
        return TaxpayerNameResponse.builder()
                .taxNumber(taxNumber)
                .name(name)
                .build();
    }

    private static String firstName(FindTaxpayerResponse response) {
        if (response == null || response.getTaxpayers() == null) {
            return null;
        }
        for (FindTaxpayerResponse.Taxpayer taxpayer : response.getTaxpayers()) {
            if (taxpayer != null && StringUtils.hasText(taxpayer.getName())) {
                return taxpayer.getName().trim();
            }
        }
        return null;
    }
}
