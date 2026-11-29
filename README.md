Phishing Email Detector

What is a Phishing Email Detector?
A Phishing Email Detector is a security program that analyzes email content and looks for suspicious signs that may indicate phishing.

For example, it can identify:
- Urgent or threatening messages.
- Suspicious requests for passwords or OTPs.
- Requests for money or banking information.
- Suspicious links and URL shorteners.
- URLs using IP addresses instead of normal domain names.

What is abstraction in Python?
Abstraction means hiding implementation details and exposing only the essential functionality.


Where is abstraction used?
This is the most important part of your project.

1. Abstract class
class EmailAnalyzer(ABC):

    @abstractmethod
    def analyze(self, email_text: str) -> dict:
        pass

This defines a common method that every concrete email analyzer must implement.

2. Child class
class PhishingEmailDetector(EmailAnalyzer):

    def analyze(self, email_text: str) -> dict:
        # Actual detection logic
        pass
The child class implements the abstract method.

3. Object creation
detector = PhishingEmailDetector()
result = detector.analyze(email_text)
The main program uses the detector without needing to know every internal detection detail.

We will use Python's 123 module to create an abstract class.
Our project structure:
EmailAnalyzer (Abstract Class)
Defines what an email analyzer must do
analyze()
PhishingEmailDetector (Child Class)
Implements the actual detection logic
analyze()
The abstract class defines the required method. The child class provides its implementation.

How to run this project

Step 1: Open VS Code
Step 2: Create this file:  phishing_email_detector.py
Step 3: Paste the code and save it
Step 4: Open your VS Code terminal
Step 5: RUN  python phishing_email_detector.py
No external libraries are required. All imported modules are included with Python.


Test your project
Try this sample email:


Subject: URGENT! Your account will be suspended.

Dear User,

Your account will be suspended within 24 hours.

Please verify your account and enter your password
immediately.

Log in here:
http://192.0.2.10/login

END


Security report
High risk

HIGH RISK
Likely phishing based on detected indicators

Detection findings
- Urgent or threatening language detected.
- Suspicious password or OTP request detected.
- A URL uses an IP address instead of a domain name.
- A link uses HTTP instead of HTTPS.
The score is based on the sample's matching rules.


<img width="2000" height="1368" alt="_MGlVQXhBrNcdhBWLOt-MFDlEN9ccsrVDQirNNFbTVrD18hPR0nF4VLK6w5ASmOaNL3mPUuXyDRgS_051hox1qsoa_g3Zf3JdO69pbJOkooWYNqlPWy9E5PpfuK8_TH9rYSVCqNercJFj0SlBYjOl32dlXVpIZ_Q_GRc7ijbmQfvxsryro01lMj2jZiGc2-n" src="https://github.com/user-attachments/assets/db14fb7b-4339-4f61-a3ff-2ff7019c7f51" />


https://github.com/user-attachments/assets/e06139ac-d467-46ae-aed0-ea8bf1e6e107
https://github.com/user-attachments/assets/f1475245-459d-47b0-968a-4508808d698c
