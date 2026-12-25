package com.carland.carland_auth.config;

import org.springframework.amqp.core.DirectExchange;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties(BusinessCustomerEnsureRabbitProperties.class)
public class BusinessCustomerEnsureRabbitConfig {

    @Bean
    DirectExchange businessCustomerEnsureExchange(BusinessCustomerEnsureRabbitProperties props) {
        return new DirectExchange(props.getExchange(), true, false);
    }
}
