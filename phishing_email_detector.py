import re
import ipaddress
from abc import ABC, abstractmethod
from urllib.parse import urlparse


# ABSTRACT CLASS
class EmailAnalyzer(ABC):

    @abstractmethod
    def analyze(self, email_text: str) -> dict:
        """Analyze email content and return a security report."""
        pass


# CHILD CLASS
class PhishingEmailDetector(EmailAnalyzer):

    # Suspicious phrases
    URGENCY_PHRASES = [
        "urgent",
        "act now",
        "immediately",
        "final warning",
        "within 24 hours",
        "account will be suspended"
    ]

    CREDENTIAL_PHRASES = [
        "enter your password",
        "confirm your password",
        "verify your account",
        "share your otp",
        "provide your otp",
        "one-time password",
        "login to restore"
    ]

    FINANCIAL_PHRASES = [
        "bank details",
        "credit card details",
        "gift card",
        "wire transfer",
        "payment required",
        "send money now"
    ]

    SHORTENER_DOMAINS = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd"
    }

    def extract_urls(self, email_text):

        pattern = r"https?://[^\s<>\"']+"

        matches = re.findall(
            pattern,
            email_text,
            flags=re.IGNORECASE
        )

        urls = []

        for url in matches:
            url = url.rstrip(".,;:!?)]}")

            if url and url not in urls:
                urls.append(url)

        return urls

    def analyze_urls(self, urls):

        score = 0
        findings = []
        detected_signals = set()

        for url in urls:

            try:
                parsed_url = urlparse(url)
                hostname = parsed_url.hostname

            except ValueError:
                continue

            if not hostname:
                continue

            hostname = hostname.lower()

            # Check URL shorteners
            if any(
                hostname == domain or hostname.endswith("." + domain)
                for domain in self.SHORTENER_DOMAINS
            ):
                if "shortener" not in detected_signals:
                    score += 2
                    findings.append(
                        "A shortened URL was detected."
                    )
                    detected_signals.add("shortener")

            # Check IP address in URL
            try:
                ipaddress.ip_address(hostname)

                if "ip_address" not in detected_signals:
                    score += 3
                    findings.append(
                        "A URL uses an IP address instead of a domain name."
                    )
                    detected_signals.add("ip_address")

            except ValueError:
                pass

            # Check punycode domains
            if any(
                label.startswith("xn--")
                for label in hostname.split(".")
            ):
                if "punycode" not in detected_signals:
                    score += 2
                    findings.append(
                        "A potentially deceptive internationalized domain was detected."
                    )
                    detected_signals.add("punycode")

            # Check unencrypted HTTP URLs
            if parsed_url.scheme.lower() == "http":
                if "http" not in detected_signals:
                    score += 1
                    findings.append(
                        "A link uses HTTP instead of HTTPS."
                    )
                    detected_signals.add("http")

        return score, findings

    def analyze(self, email_text: str) -> dict:

        if not email_text.strip():
            return {
                "score": 0,
                "risk_level": "Not Enough Information",
                "findings": ["No email content was provided."],
                "urls": []
            }

        email_text = email_text.lower()

        score = 0
        findings = []

        # Check urgency phrases
        if any(
            phrase in email_text
            for phrase in self.URGENCY_PHRASES
        ):
            score += 1
            findings.append(
                "Urgent or threatening language detected."
            )

        # Check credential requests
        if any(
            phrase in email_text
            for phrase in self.CREDENTIAL_PHRASES
        ):
            score += 2
            findings.append(
                "Suspicious password or OTP request detected."
            )

        # Check financial requests
        if any(
            phrase in email_text
            for phrase in self.FINANCIAL_PHRASES
        ):
            score += 2
            findings.append(
                "Potentially suspicious financial request detected."
            )

        # Extract and analyze URLs
        urls = self.extract_urls(email_text)

        url_score, url_findings = self.analyze_urls(urls)

        score += url_score
        findings.extend(url_findings)

        # Classify email risk
        if score >= 5:
            risk_level = "HIGH RISK - Likely Phishing"

        elif score >= 2:
            risk_level = "MEDIUM RISK - Suspicious Email"

        else:
            risk_level = "LOW RISK - No Obvious Indicators"

        return {
            "score": score,
            "risk_level": risk_level,
            "findings": findings,
            "urls": urls
        }


# MAIN PROGRAM
def main():

    print("=" * 50)
    print("         PHISHING EMAIL DETECTOR")
    print("=" * 50)

    print("\nPaste your email content below.")
    print("Type END on a new line when finished.\n")

    email_lines = []

    while True:

        try:
            line = input()

        except EOFError:
            break

        if line.strip().upper() == "END":
            break

        email_lines.append(line)

    email_text = "\n".join(email_lines)

    # Create detector object
    detector = PhishingEmailDetector()

    # Analyze email
    result = detector.analyze(email_text)

    # Display report
    print("\n" + "=" * 50)
    print("             SECURITY REPORT")
    print("=" * 50)

    print("\nRisk Level:", result["risk_level"])
    print("Risk Score:", result["score"])

    print("\nDetection Findings:")

    for finding in result["findings"]:
        print("-", finding)

    if result["urls"]:
        print("\nURLs Found:")

        for url in result["urls"]:
            print("-", url)

    print("\n" + "=" * 50)
    print("         EMAIL ANALYSIS COMPLETED")
    print("=" * 50)


if __name__ == "__main__":
    main()