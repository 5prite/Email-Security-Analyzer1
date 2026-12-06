# Email Security Analyzer

## Project Overview

The Email Security Analyzer is a standalone Java application
designed to identify potentially malicious emails, particularly
those involving phishing, spoofing, and sender impersonation.

The application analyzes exported .eml files using a rule-based
detection system and provides a risk score, risk classification,
and explanation of suspicious findings.

## Features

- Automatic .eml file parsing
- Sender and domain analysis
- Display-name impersonation detection
- Reply-To mismatch detection
- SPF, DKIM, and DMARC authentication result analysis
- Suspicious language detection
- Weighted risk scoring (0-100)
- LOW, MEDIUM, and HIGH risk classifications

## Requirements

- Java Development Kit (JDK)
- Command-line terminal

Developed using Java 24 and Visual Studio Code.
No external libraries or dependencies are required.

## Compilation

Open a terminal in the project directory and run:

```bash
javac EmailSecurityAnalyzer.java
```

## Running the Application

```bash
java EmailSecurityAnalyzer
```

## Sample Email Files

The repository includes five controlled test emails:

| File | Purpose |
|---|---|
| legitimate.eml | Legitimate email baseline |
| medium.eml | Moderate-risk email |
| phishing.eml | Simulated phishing attempt |
| authentication_failure.eml | Authentication failure testing |
| suspicious.eml | Additional suspicious email scenario |

These files contain synthetic email data created for testing
and educational purposes.

## Limitations

The application uses predefined detection rules and does not
independently verify SPF, DKIM, or DMARC authentication.
It is intended as an educational security tool rather than
a replacement for enterprise email security solutions.
