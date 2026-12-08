package com.trustvault.common.util;

import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Resolves the client IP from the active HTTP request when available.
 */
public final class ClientIpResolver {

    private ClientIpResolver() {
    }

    public static String currentIp() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
            String addr = attrs.getRequest().getRemoteAddr();
            if (addr != null && !addr.isBlank()) {
                return addr;
            }
        }
        return "internal";
    }
}
