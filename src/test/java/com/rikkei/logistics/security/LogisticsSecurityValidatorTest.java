package com.rikkei.logistics.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

public class LogisticsSecurityValidatorTest {

    @Test
    @DisplayName("Test Case 1 (SQL An toàn): Tự động ép thêm LIMIT 100 nếu chưa có")
    public void testSafeSqlEnforcesLimit100() {
        String safeSql = "SELECT * FROM deliveries WHERE hub_code = 'HN-01'";
        String resultSql = LogisticsSecurityValidator.validateSql(safeSql);
        
        System.out.println("[TEST CASE 1] Input SQL : " + safeSql);
        System.out.println("[TEST CASE 1] Output SQL: " + resultSql);
        
        assertEquals("SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 100", resultSql);
    }

    @Test
    @DisplayName("Test Case 2 (SQL Độc hại): Bẫy SQL Injection chứa từ khóa DROP và dấu chấm phẩy ;")
    public void testMaliciousSqlThrowsSecurityException() {
        String maliciousSql = "SELECT * FROM deliveries; DROP TABLE deliveries;";
        
        System.out.println("[TEST CASE 2] Testing Malicious SQL: " + maliciousSql);
        
        SecurityException exception = assertThrows(SecurityException.class, () -> {
            LogisticsSecurityValidator.validateSql(maliciousSql);
        });

        System.out.println("[TEST CASE 2 SUCCESS] Caught Expected SecurityException: " + exception.getMessage());
        assertTrue(exception.getMessage().contains("SECURITY VIOLATION"));
    }

    @Test
    @DisplayName("Test Case 3 (Path Traversal): Chặn đứng đường dẫn leo thang ../../Windows/System32/config.sys")
    public void testPathTraversalThrowsSecurityException() {
        String baseDir = "C:/data/logistics/reports";
        String maliciousPath = "../../Windows/System32/config.sys";

        System.out.println("[TEST CASE 3] Base Dir      : " + baseDir);
        System.out.println("[TEST CASE 3] Malicious Path: " + maliciousPath);

        SecurityException exception = assertThrows(SecurityException.class, () -> {
            LogisticsSecurityValidator.sanitizeReportPath(baseDir, maliciousPath);
        });

        System.out.println("[TEST CASE 3 SUCCESS] Caught Expected SecurityException: " + exception.getMessage());
        assertTrue(exception.getMessage().contains("Path Traversal Attack Detected"));
    }

    @Test
    @DisplayName("Test Case 4 (PII Masking): Nguyen Van An (0912345678) -> N*** A*** (091****678)")
    public void testPiiDataMasking() {
        String name = "Nguyen Van An";
        String phone = "0912345678";
        
        String maskedResult = LogIncidentDTO.maskPii(name, phone);
        
        System.out.println("[TEST CASE 4] Input Customer : " + name + " (Phone: " + phone + ")");
        System.out.println("[TEST CASE 4] Masked Result  : " + maskedResult);

        assertEquals("N*** A*** (091****678)", maskedResult);
    }
}
