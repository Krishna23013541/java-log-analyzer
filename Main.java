import java.io.IOException;
import java.util.List;
import java.util.Map;

public class Main {
    public static void main(String[] args) {
        String inputFile = "sample_server.log";
        String outputFile = "analysis_report.txt";
        int bruteForceThreshold = 3;

        LogAnalyzer analyzer = new LogAnalyzer();

        try {
            List<LogEntry> entries = analyzer.parseLogFile(inputFile);
            Map<String, Long> severityCounts = analyzer.countBySeverity(entries);
            Map<String, Long> suspiciousIPs = analyzer.detectSuspiciousIPs(entries, bruteForceThreshold);

            System.out.println("=== SERVER LOG ANALYSIS SUMMARY ===");
            System.out.println("Total Parsed Entries: " + entries.size());
            System.out.println("\nEvents by Severity:");
            severityCounts.forEach((level, count) -> System.out.println("  " + level + ": " + count));

            System.out.println("\nSuspicious IPs (>= " + bruteForceThreshold + " failed logins):");
            if (suspiciousIPs.isEmpty()) {
                System.out.println("  None detected.");
            } else {
                suspiciousIPs.forEach((ip, count) ->
                    System.out.println("  [ALERT] " + ip + " -> " + count + " failed attempts"));
            }

            analyzer.exportReport(outputFile, entries.size(), severityCounts, suspiciousIPs);
            System.out.println("\nReport successfully exported to: " + outputFile);

        } catch (IOException e) {
            System.err.println("Error processing log file: " + e.getMessage());
        }
    }
}