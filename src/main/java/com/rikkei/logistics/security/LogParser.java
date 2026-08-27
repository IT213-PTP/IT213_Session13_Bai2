package com.rikkei.logistics.security;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * LogParser - Parses raw unstructured log text into structured LogIncidentDTO with PII masking.
 */
public class LogParser {

    // Example log line:
    // [2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)
    private static final Pattern LOG_PATTERN = Pattern.compile(
            "\\[(?<timestamp>[^\\]]+)\\]\\s+ERROR\\s+\\[(?<service>[^\\]]+)\\]\\s+-\\s+(?<msg>[^!]+!)\\s+Tracking:\\s+(?<tracking>RK-\\d{4}-\\d{3}),\\s+Hub:\\s+(?<hub>[^,]+)(?:,\\s+Reason:\\s+[^,]+)?,\\s+Customer:\\s+(?<customer>[^(]+)\\(Phone:\\s*(?<phone>[^)]+)\\)"
    );

    public static LogIncidentDTO parseLogLine(String rawLog) {
        Matcher matcher = LOG_PATTERN.matcher(rawLog.trim());
        if (matcher.find()) {
            String timestamp = matcher.group("timestamp");
            String serviceName = matcher.group("service");
            String errorMessage = matcher.group("msg").trim();
            String trackingCode = matcher.group("tracking");
            String hubCode = matcher.group("hub");
            String customerName = matcher.group("customer").trim();
            String phone = matcher.group("phone").trim();

            String maskedCustomer = LogIncidentDTO.maskPii(customerName, phone);

            return new LogIncidentDTO(
                    timestamp,
                    serviceName,
                    hubCode,
                    trackingCode,
                    maskedCustomer,
                    errorMessage
            );
        } else {
            throw new IllegalArgumentException("Unable to parse log line: " + rawLog);
        }
    }
}
