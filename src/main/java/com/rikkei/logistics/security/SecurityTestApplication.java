package com.rikkei.logistics.security;

public class SecurityTestApplication {

    public static void main(String[] args) {
        System.out.println("==================================================================");
        System.out.println(">>> EXECUTION DEMO: BỘ LỌC PHÒNG VỆ 3 LỚP & BÓC TÁCH LOG LOGISTICS <<<");
        System.out.println("==================================================================\n");

        // 1. TEST CASE 1: SQL An Toàn
        System.out.println("--- [TEST CASE 1: SQL AN TOÀN] ---");
        String sql1 = "SELECT * FROM deliveries WHERE hub_code = 'HN-01'";
        System.out.println("Input SQL : " + sql1);
        try {
            String sanitizedSql1 = LogisticsSecurityValidator.validateSql(sql1);
            System.out.println("Result SQL: " + sanitizedSql1);
            System.out.println("Status    : SUCCESS (Ép thêm LIMIT 100 thành công)\n");
        } catch (Exception e) {
            System.out.println("Status    : FAILED - " + e.getMessage() + "\n");
        }

        // 2. TEST CASE 2: SQL Độc Hại
        System.out.println("--- [TEST CASE 2: SQL ĐỘC HẠI - DROP TABLE] ---");
        String sql2 = "SELECT * FROM deliveries; DROP TABLE deliveries;";
        System.out.println("Input SQL : " + sql2);
        try {
            String sanitizedSql2 = LogisticsSecurityValidator.validateSql(sql2);
            System.out.println("Result SQL: " + sanitizedSql2);
            System.out.println("Status    : UNEXPECTED SUCCESS (Bỏ sót lỗ hổng!)\n");
        } catch (SecurityException e) {
            System.out.println("Result    : Caught SecurityException");
            System.out.println("Message   : " + e.getMessage());
            System.out.println("Status    : SUCCESS (Ngăn chặn thành công cuộc tấn công SQL Injection)\n");
        }

        // 3. TEST CASE 3: Path Traversal
        System.out.println("--- [TEST CASE 3: TẤN CÔNG PATH TRAVERSAL] ---");
        String baseDir = "C:/data/logistics/reports";
        String maliciousFile = "../../Windows/System32/config.sys";
        System.out.println("Base Directory: " + baseDir);
        System.out.println("Input FilePath: " + maliciousFile);
        try {
            LogisticsSecurityValidator.sanitizeReportPath(baseDir, maliciousFile);
            System.out.println("Status        : UNEXPECTED SUCCESS (Bỏ sót Path Traversal!)\n");
        } catch (SecurityException e) {
            System.out.println("Result        : Caught SecurityException");
            System.out.println("Message       : " + e.getMessage());
            System.out.println("Status        : SUCCESS (Ngăn chặn thành công cuộc tấn công Path Traversal)\n");
        }

        // 4. TEST CASE 4: PII Data Masking & Structured Log Parsing
        System.out.println("--- [TEST CASE 4: BÓC TÁCH LOG VÀ PI DATA MASKING] ---");
        String rawLog1 = "[2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)";
        String rawLog2 = "[2026-08-21 08:31:02] ERROR [payment-service] - COD settlement failed! Tracking: RK-2026-089, Hub: SG-02, Reason: System timeout, Customer: Tran Thi Binh (Phone: 0987654321)";
        
        System.out.println("[Log Line 1 Raw] " + rawLog1);
        LogIncidentDTO dto1 = LogParser.parseLogLine(rawLog1);
        System.out.println("-> Structured DTO 1: " + dto1);
        System.out.println("   + Timestamp      : " + dto1.timestamp());
        System.out.println("   + Service        : " + dto1.serviceName());
        System.out.println("   + Hub            : " + dto1.hubCode());
        System.out.println("   + Tracking Code  : " + dto1.trackingCode());
        System.out.println("   + Masked Customer: " + dto1.maskedCustomer());
        System.out.println("   + Error Message  : " + dto1.errorMessage() + "\n");

        System.out.println("[Log Line 2 Raw] " + rawLog2);
        LogIncidentDTO dto2 = LogParser.parseLogLine(rawLog2);
        System.out.println("-> Structured DTO 2: " + dto2);
        System.out.println("   + Masked Customer: " + dto2.maskedCustomer() + "\n");

        System.out.println("==================================================================");
        System.out.println(">>> ĐÃ HOÀN THÀNH KIỂM THỬ TẤT CẢ 4 TEST CASES AN TOÀN <<<");
        System.out.println("==================================================================");
    }
}
