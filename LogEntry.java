public class LogEntry {
    private final String timestamp;
    private final String level;
    private final String ipAddress;
    private final String message;

    public LogEntry(String timestamp, String level, String ipAddress, String message) {
        this.timestamp = timestamp;
        this.level = level;
        this.ipAddress = ipAddress;
        this.message = message;
    }

    public String getTimestamp() { return timestamp; }
    public String getLevel() { return level; }
    public String getIpAddress() { return ipAddress; }
    public String getMessage() { return message; }

    @Override
    public String toString() {
        return String.format("[%s] %-5s | IP: %-15s | %s", timestamp, level, ipAddress, message);
    }
}