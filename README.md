# 🔐 Password Strength & Exposure Checker
A Python security tool that evaluates password strength and checks if the password has been exposed in real-world data breaches using the **HaveIBeenPwned (HIBP)** API.

This project demonstrates foundational cybersecurity skills: hashing, API usage, entropy analysis, and real password security evaluation.

---

## 🚀 Features
- **Strength Analysis**
  - Length check
  - Lowercase / uppercase presence
  - Digit usage
  - Symbol usage
  - Simple entropy score

- **Breach Detection**
  - Uses SHA-1 hashing
  - Queries HaveIBeenPwned (k-Anonymity model)
  - Returns how many times a password appeared in breaches

- **Recommendations**
  - Warns about weak patterns
  - Warns if password is known compromised

---

## 🛠 Installation

```bash
pip install requests
