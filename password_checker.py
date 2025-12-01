import hashlib
import requests
import string

def check_strength(password: str)-> dict:
    """returns a strng analysis"""
    length = len(password)
    categories = {
        "lower": any(c.islower() for c in password),
        "upper": any(c.isupper() for c in password),
        "digits": any(c.isdigit() for c in password),
        "symbols": any(c in string.punctuation for c in password),
    }

    pool = 0
    if categories["lower"]: pool +=26
    if categories["upper"]: pool +=26
    if categories["digits"]: pool +=10
    if categories["symbols"]: pool += len(string.punctuation)

    entropy = length * (pool.bit_length())

    return {
        "length": length,
        "categories": categories,
        "entropy": entropy,
    }

def check_pwned(password: str) -> int:
    """
    Uses the HaveIBeenPwned Pwned Passwords API (k-Anonymity model).
    Returns number of times the password appears in breaches.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    res = requests.get(url)

    if res.status_code != 200:
        raise RuntimeError("Error fetching from HIBP API")

    hashes = (line.split(":") for line in res.text.splitlines())
    for h, count in hashes:
        if h == suffix:
            return int(count)

    return 0


def analyze(password: str):
    strength = check_strength(password)
    pwned_count = check_pwned(password)

    print("\n=== Password Analysis Report ===")
    print(f"Length: {strength['length']} characters")
    print("Character Sets:")
    for key, value in strength["categories"].items():
        print(f"  - {key}: {'✔️' if value else '❌'}")

    print(f"Entropy Score: {strength['entropy']}")
    print(f"HIBP Exposure: {pwned_count} breaches")

    print("\nRecommendations:")
    if strength["length"] < 12:
        print("- Increase length to at least 12–16 characters.")
    if not strength["categories"]["symbols"]:
        print("- Add symbols (!,@,#,$, etc.) to increase complexity.")
    if pwned_count > 0:
        print("- This password has been leaked. DO NOT USE IT.")
    if pwned_count == 0 and strength["entropy"] > 50:
        print("- Password meets strong security standards.")

    print("\nDone.\n")


if __name__ == "__main__":
    pwd = input("Enter a password to analyze: ")
    analyze(pwd)