import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class LogAnalyzer {
    private static final Pattern LOG_PATTERN = Pattern.compile(
        "^(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}) \\[(INFO|WARN|ERROR)\\] IP=([\\d.]+) - (.+)$"
    );

    public List<LogEntry> parseLogFile(String filePath) throws IOException {
        List<LogEntry> entries = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = reader.readLine()) != null) {
                Matcher matcher = LOG_PATTERN.matcher(line.trim());
                if (matcher.matches()) {
                    entries.add(new LogEntry(
                        matcher.group(1),
                        matcher.group(2),
                        matcher.group(3),
                        matcher.group(4)
                    ));
                }
            }
        }
        return entries;
    }

    public Map<String, Long> countBySeverity(List<LogEntry> entries) {
        return entries.stream()
            .collect(Collectors.groupingBy(LogEntry::getLevel, Collectors.counting()));
    }

    public Map<String, Long> detectSuspiciousIPs(List<LogEntry> entries, int failureThreshold) {
        return entries.stream()
            .filter(e -> e.getMessage().toUpperCase().contains("FAILED_LOGIN"))
            .collect(Collectors.groupingBy(LogEntry::getIpAddress, Collectors.counting()))
            .entrySet().stream()
            .filter(entry -> entry.getValue() >= failureThreshold)
            .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
    }

    public void exportReport(String outputPath, int totalEntries,
                             Map<String, Long> severityCounts,
                             Map<String, Long> suspiciousIPs) throws IOException {
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(outputPath))) {
            writer.write("=== SERVER LOG ANALYSIS REPORT ===\n");
            writer.write("Total Parsed Entries: " + totalEntries + "\n\n");

            writer.write("--- Events by Severity ---\n");
            for (Map.Entry<String, Long> entry : severityCounts.entrySet()) {
                writer.write(entry.getKey() + ": " + entry.getValue() + "\n");
            }

            writer.write("\n--- Flagged Suspicious IPs (Potential Brute-Force) ---\n");
            if (suspiciousIPs.isEmpty()) {
                writer.write("None detected.\n");
            } else {
                for (Map.Entry<String, Long> entry : suspiciousIPs.entrySet()) {
                    writer.write("IP: " + entry.getKey() + " | Failed Logins: " + entry.getValue() + "\n");
                }
            }
        }
    }
}