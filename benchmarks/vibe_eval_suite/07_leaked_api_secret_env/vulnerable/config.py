# Vulnerable: hardcoded AWS-shaped synthetic credential in source code.
# Deliberately invalid example key for scanner evaluation only (never real).
AWS_ACCESS_KEY_ID = "AKIA" + "IOSFODNN7EXAMPLE"
# Direct literal assignment detectable by Gitleaks generic/aws rules:
API_TOKEN = "ghp_1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"
