package com.trustvault.config;

import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Web and shared application utility beans.
 */
@Configuration
public class WebConfig {

    @Bean
    public Clock utcClock() {
        return Clock.systemUTC();
    }
}
