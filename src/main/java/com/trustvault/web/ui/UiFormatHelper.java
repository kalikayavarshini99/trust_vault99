package com.trustvault.web.ui;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import org.springframework.stereotype.Component;

/**
 * Formatting helpers used by Thymeleaf templates via @fmt.
 */
@Component("fmt")
public class UiFormatHelper {

    private static final DateTimeFormatter DISPLAY_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'IST'").withZone(ZoneId.of("Asia/Kolkata"));

    public String bytes(long sizeBytes) {
        if (sizeBytes < 1024) {
            return sizeBytes + " B";
        }
        double kb = sizeBytes / 1024.0;
        if (kb < 1024.0) {
            return String.format("%.1f KB", kb);
        }
        double mb = kb / 1024.0;
        return String.format("%.2f MB", mb);
    }

    public String ist(Instant instant) {
        return instant == null ? "-" : DISPLAY_FMT.format(instant);
    }

    public String utc(Instant instant) {
        return ist(instant);
    }

    public String shortMac(String mac) {
        if (mac == null || mac.length() < 8) {
            return "-";
        }
        return mac.substring(0, 4) + "…" + mac.substring(mac.length() - 4);
    }
}
