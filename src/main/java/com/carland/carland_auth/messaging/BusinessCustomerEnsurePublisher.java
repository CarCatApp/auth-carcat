package com.carland.carland_auth.messaging;

import com.carland.carland_auth.config.BusinessCustomerEnsureRabbitProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.MessageBuilder;
import org.springframework.amqp.core.MessageProperties;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
@Slf4j
public class BusinessCustomerEnsurePublisher {

    private final RabbitTemplate rabbitTemplate;
    private final BusinessCustomerEnsureRabbitProperties props;
    private final ObjectMapper objectMapper;

    public void publish(Long businessUserId, String phoneNumber, String name, String taxNumber, String acceptLanguage) {
        if (businessUserId == null || phoneNumber == null || phoneNumber.isBlank()) {
            return;
        }
        try {
            EnsureBusinessCustomerMessage payload = new EnsureBusinessCustomerMessage(
                    businessUserId,
                    phoneNumber.trim(),
                    blankToNull(name),
                    blankToNull(taxNumber),
                    acceptLanguage == null || acceptLanguage.isBlank() ? "az" : acceptLanguage,
                    0);
            byte[] body = objectMapper.writeValueAsBytes(payload);
            Message message = MessageBuilder.withBody(body)
                    .setContentType(MessageProperties.CONTENT_TYPE_JSON)
                    .build();
            rabbitTemplate.send(props.getExchange(), props.getRoutingKey(), message);
            log.info("[business-customer-ensure] published businessUserId={} phone={}", businessUserId, phoneNumber);
        } catch (Exception e) {
            log.warn("[business-customer-ensure] publish failed businessUserId={}: {}", businessUserId, e.toString());
        }
    }

    private static String blankToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }
}
