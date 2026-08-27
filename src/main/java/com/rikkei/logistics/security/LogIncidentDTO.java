package com.rikkei.logistics.security;

import java.util.regex.Pattern;

/**
 * Layer 3: Structured Incident Log DTO with Tracking Code validation & PII Data Masking.
 */
public record LogIncidentDTO(
        String timestamp,
        String serviceName,
        String hubCode,
        String trackingCode,
        String maskedCustomer,
        String errorMessage
) {
    public static final String TRACKING_REGEX = "^RK-\\d{4}-\\d{3}$";
    private static final Pattern TRACKING_PATTERN = Pattern.compile(TRACKING_REGEX);

    /**
     * Compact constructor with validation
     */
    public LogIncidentDTO {
        if (trackingCode != null && !TRACKING_PATTERN.matcher(trackingCode).matches()) {
            throw new IllegalArgumentException("[INVALID DATA] Invalid tracking code format: " + trackingCode + ". Required format: RK-YYYY-XXX");
        }
    }

    /**
     * Utility method to mask customer PII data (Name & Phone)
     * Example: Name = "Nguyen Van An", Phone = "0912345678" -> "N*** A*** (091****678)"
     *
     * @param rawName  Customer full name
     * @param rawPhone Customer phone number
     * @return Masked customer String
     */
    public static String maskPii(String rawName, String rawPhone) {
        String maskedName = maskName(rawName);
        String maskedPhone = maskPhone(rawPhone);
        return maskedName + " (" + maskedPhone + ")";
    }

    /**
     * Masks middle 4 digits of phone number (e.g. 0912345678 -> 091****678)
     */
    public static String maskPhone(String phone) {
        if (phone == null || phone.isBlank()) return "****";
        String cleanPhone = phone.replaceAll("[^0-9]", "");
        if (cleanPhone.length() >= 10) {
            String prefix = cleanPhone.substring(0, 3);
            String suffix = cleanPhone.substring(cleanPhone.length() - 3);
            return prefix + "****" + suffix;
        }
        return "****";
    }

    /**
     * Masks full name (e.g. "Nguyen Van An" -> "N*** A***")
     */
    public static String maskName(String name) {
        if (name == null || name.isBlank()) return "***";
        String[] parts = name.trim().split("\\s+");
        if (parts.length == 1) {
            return parts[0].charAt(0) + "***";
        }
        String first = parts[0].charAt(0) + "***";
        String last = parts[parts.length - 1].charAt(0) + "***";
        return first + " " + last;
    }
}
