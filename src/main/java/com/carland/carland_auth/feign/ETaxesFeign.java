package com.carland.carland_auth.feign;

import com.carland.carland_auth.feign.dto.FindTaxpayerRequest;
import com.carland.carland_auth.feign.dto.FindTaxpayerResponse;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;

@FeignClient(name = "eTaxesClient", url = "${etaxes.api.url}")
public interface ETaxesFeign {

    @PostMapping("/api/po/authless/public/v1/authless/findTaxpayer")
    FindTaxpayerResponse findTaxpayer(@RequestBody FindTaxpayerRequest request);
}
