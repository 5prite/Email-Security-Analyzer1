
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Scanner;

public class EmailSecurityAnalyzer {

    private static int riskScore = 0;
    private static final List<String> findings = new ArrayList<>();

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        System.out.println("=== Email Security Analyzer ===");
        System.out.print("Enter path to .eml file: ");
        String filePath = scanner.nextLine().trim();

        System.out.print("Enter expected trusted domain (optional): ");
        String trustedDomain = scanner.nextLine().trim().toLowerCase();

        try {
            String email = Files.readString(
                Path.of(filePath), StandardCharsets.UTF_8
            );

            String from = getHeader(email, "From");
            String replyTo = getHeader(email, "Reply-To");
            String subject = getHeader(email, "Subject");
            String authentication = getHeader(
                email, "Authentication-Results"
            );

            String senderAddress = extractAddress(from);
            String replyAddress = extractAddress(replyTo);
            String senderDomain = extractDomain(senderAddress);
            String replyDomain = extractDomain(replyAddress);

            if (senderDomain.isEmpty()) {
                System.out.println(
                    "[ERROR] Could not identify a valid sender domain."
                );
                scanner.close();
                return;
            }

            riskScore = 0;
            findings.clear();

            System.out.println("\n=== Email Information ===");
            System.out.println("From: " + from);
            System.out.println("Reply-To: " +
                (replyTo.isEmpty() ? "Not specified" : replyTo));
            System.out.println("Subject: " + subject);
            System.out.println("Sender Domain: " + senderDomain);

            // Rule 1: Known deceptive domain pattern
            if (senderDomain.contains("paypa1")) {
                addFinding(30, "Possible deceptive sender domain.");
            }

            // Rule 2: Reply-To domain mismatch
            if (!replyDomain.isEmpty()
                    && !senderDomain.equals(replyDomain)) {
                addFinding(25, "Reply-To domain differs from sender domain.");
            }

            // Rule 3: Expected trusted domain mismatch
            if (!trustedDomain.isEmpty()
                && !senderDomain.isEmpty()
                && !senderDomain.equals(trustedDomain)) {
                addFinding(25, "Sender does not match expected trusted domain.");
            }

            // Rule 4: Suspicious subject
            String lowerSubject = subject.toLowerCase();

            if (lowerSubject.contains("urgent")
                    || lowerSubject.contains("verify")
                    || lowerSubject.contains("password")) {
                addFinding(20, "Suspicious subject language.");
            }

            // Rule 5: Display name impersonation
            String lowerFrom = from.toLowerCase();

            if (!trustedDomain.isEmpty()
                    && !senderDomain.equals(trustedDomain)
                    && (lowerFrom.contains("support")
                    || lowerFrom.contains("security")
                    || lowerFrom.contains("admin"))) {
                addFinding(20, "Possible authority impersonation.");
            }

            // Rule 6: Authentication header inspection
            String lowerAuth = authentication.toLowerCase();

            if (lowerAuth.contains("spf=fail")) {
                addFinding(20, "SPF failure reported in email headers.");
            }

            if (lowerAuth.contains("dkim=fail")) {
                addFinding(20, "DKIM failure reported in email headers.");
            }

            if (lowerAuth.contains("dmarc=fail")) {
                addFinding(20, "DMARC failure reported in email headers.");
            }

            riskScore = Math.min(riskScore, 100);

            System.out.println("\n=== Analysis Results ===");

            if (findings.isEmpty()) {
                System.out.println("No suspicious indicators detected.");
            } else {
                for (String finding : findings) {
                    System.out.println("[WARNING] " + finding);
                }
            }

            System.out.println("\nRisk Score: " + riskScore + "/100");

            if (riskScore >= 70) {
                System.out.println("Risk Level: HIGH");
            } else if (riskScore >= 40) {
                System.out.println("Risk Level: MEDIUM");
            } else {
                System.out.println("Risk Level: LOW");
            }

            System.out.println(
                "\nNote: This is a rule-based assessment, not proof of malicious activity."
            );

        } catch (IOException e) {
            System.out.println("Error reading email file: " + e.getMessage());
        } catch (IllegalArgumentException e) {
            System.out.println("Invalid file path: " + e.getMessage());
        }

        scanner.close();
    }

    
        private static void addFinding(int points, String message) {
            riskScore += points;
            findings.add(message + " +" + points + " Points");
        }


    private static String getHeader(String email, String headerName) {
        String[] lines = email.split("\\r?\\n");
        StringBuilder value = new StringBuilder();

            boolean collecting = false;
            boolean headersStarted = false;

            for (String line : lines) {

            // Ignore blank lines before the first header
            if (!headersStarted && line.trim().isEmpty()) {
               continue;
            }

            // Stop when the header section ends
            if (headersStarted && line.trim().isEmpty()) {
               break;
            }

            headersStarted = true;

            // Handle multi-line email headers
            if (collecting) {
                if (line.startsWith(" ") || line.startsWith("\t")) {
                 value.append(" ").append(line.trim());
                  continue;
                }
                break;
            }

            // Find the requested header
            if (line.regionMatches(
                true, 0, headerName + ":", 0,
                headerName.length() + 1)) {

                value.append(
                  line.substring(headerName.length() + 1).trim()
                );

                collecting = true;
            }
        }

        return value.toString();
    }

    private static String extractAddress(String header) {
        int start = header.indexOf('<');
        int end = header.indexOf('>');

        if (start >= 0 && end > start) {
            return header.substring(start + 1, end).trim().toLowerCase();
        }

        return header.trim().toLowerCase();
    }

    private static String extractDomain(String address) {
        int at = address.lastIndexOf('@');

        if (at < 0 || at == address.length() - 1) {
            return "";
        }

        return address.substring(at + 1).trim();
    }
}
