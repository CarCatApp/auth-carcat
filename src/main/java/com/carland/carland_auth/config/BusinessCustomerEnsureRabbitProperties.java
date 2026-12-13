package com.carland.carland_auth.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;

@Data
@ConfigurationProperties(prefix = "carland.business-customer-ensure")
public class BusinessCustomerEnsureRabbitProperties {
    private String exchange = "business.customer.ensure";
    private String routingKey = "ensure";
}
