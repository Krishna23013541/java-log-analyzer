# java-log-analyzer
# Java Server Log Analyzer & Anomaly Detector

A lightweight Core Java utility that parses server log files, summarizes events by severity level, detects potential brute-force login attempts, and exports an analysis report.

## Features
- Regex-based structured log parsing with graceful handling of malformed lines
- Severity aggregation (`INFO`, `WARN`, `ERROR`) using Java Streams
- Automated detection of suspicious IP addresses exceeding failed login thresholds
- Report export to `analysis_report.txt`

## How to Run
```bash
javac LogEntry.java LogAnalyzer.java Main.java
java Main
