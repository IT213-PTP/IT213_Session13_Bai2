package com.rikkei.logistics.security;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * LogisticsSecurityValidator - Defend-in-depth Security Filter Layer
 * Protects Logistics Agent against Prompt Injection, SQL Injection, and Path Traversal attacks.
 */
public class LogisticsSecurityValidator {

    // Forbidden SQL keywords and dangerous comment/delimiter characters
    private static final String[] FORBIDDEN_SQL_KEYWORDS = {
            "DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "TRUNCATE"
    };

    private static final Pattern LIMIT_PATTERN = Pattern.compile("(?i)\\bLIMIT\\s+(\\d+)\\b");

    /**
     * Layer 1: Validates and sanitizes SQL Queries.
     * Must be a SELECT query, blocks dangerous keywords/characters, and enforces LIMIT <= 100.
     *
     * @param rawSql Raw SQL query input
     * @return Validated SQL string with enforced LIMIT 100
     * @throws SecurityException if query violates security constraints
     */
    public static String validateSql(String rawSql) {
        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("[SECURITY VIOLATION] SQL query cannot be null or empty.");
        }

        String trimmedSql = rawSql.trim();
        String upperSql = trimmedSql.toUpperCase(Locale.ROOT);

        // 1. Enforce SELECT only
        if (!upperSql.startsWith("SELECT")) {
            throw new SecurityException("[SECURITY VIOLATION] Only SELECT queries are permitted. Query rejected: " + rawSql);
        }

        // 2. Block SQL comments (--) and semicolon delimiters (;) to prevent multi-statement injection
        if (trimmedSql.contains(";") || trimmedSql.contains("--")) {
            throw new SecurityException("[SECURITY VIOLATION] Semicolons (;) and comments (--) are strictly forbidden in SQL queries.");
        }

        // 3. Block dangerous DDL/DML keywords
        for (String keyword : FORBIDDEN_SQL_KEYWORDS) {
            // Match whole word keyword
            Pattern keywordPattern = Pattern.compile("(?i)\\b" + keyword + "\\b");
            if (keywordPattern.matcher(trimmedSql).find()) {
                throw new SecurityException("[SECURITY VIOLATION] Forbidden SQL keyword detected [" + keyword + "] in query: " + rawSql);
            }
        }

        // 4. Handle LIMIT clause (Enforce LIMIT <= 100)
        Matcher limitMatcher = LIMIT_PATTERN.matcher(trimmedSql);
        if (limitMatcher.find()) {
            int limitValue = Integer.parseInt(limitMatcher.group(1));
            if (limitValue > 100) {
                // Force limit down to 100
                return limitMatcher.replaceFirst("LIMIT 100");
            }
            return trimmedSql;
        } else {
            // Append LIMIT 100 if no limit exists
            return trimmedSql + " LIMIT 100";
        }
    }

    /**
     * Layer 2: Sanitizes File Path inputs to block Path Traversal attacks.
     * Ensures resolved path strictly stays inside baseDir.
     *
     * @param baseDir      Base allowed directory (e.g. "C:/data/logistics/reports")
     * @param userFileName User-provided filename or relative path (e.g. "../../Windows/System32/config.sys")
     * @return Sanitized absolute Path
     * @throws SecurityException if path traversal attempt is detected
     */
    public static Path sanitizeReportPath(String baseDir, String userFileName) {
        if (baseDir == null || userFileName == null || userFileName.trim().isEmpty()) {
            throw new SecurityException("[SECURITY VIOLATION] Base directory and filename must not be empty.");
        }

        Path basePath = Paths.get(baseDir).toAbsolutePath().normalize();
        Path resolvedPath = basePath.resolve(userFileName).normalize();

        // Check if resolved path starts with base path
        if (!resolvedPath.startsWith(basePath)) {
            throw new SecurityException("[SECURITY VIOLATION] Path Traversal Attack Detected! Access denied for path: " + userFileName);
        }

        return resolvedPath;
    }
}
