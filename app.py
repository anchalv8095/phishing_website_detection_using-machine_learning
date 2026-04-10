from flask import Flask, render_template, request
from urllib.parse import urlparse
import re

#  NEW: for typo detection
from Levenshtein import distance

app = Flask(__name__)

# LOAD LISTS

def load_list(file):
    try:
        with open(file, "r") as f:
            return [line.strip().lower() for line in f]
    except:
        return []

WHITELIST = load_list("whitelist.txt")
BLACKLIST = load_list("blacklist.txt")


# CLEAN DOMAIN

def get_domain(url):
    if not url.startswith("http"):
        url = "http://" + url

    domain = urlparse(url).netloc.lower()

    if domain.startswith("www."):
        domain = domain[4:]

    return domain


# TYPO DETECTION

def is_similar(domain, whitelist, threshold=2):
    for legit in whitelist:
        if distance(domain, legit) <= threshold:
            return True, legit
    return False, None


# SMART ANALYSIS

def analyze_url(url):
    score = 0
    reasons = []

    if url.startswith("https"):
        score += 1

    if len(url) > 75:
        score -= 1
        reasons.append("Long URL")

    if "@" in url:
        score -= 3
        reasons.append("@ symbol")

    if any(word in url.lower() for word in ["login", "verify", "bank", "secure"]):
        score -= 2
        reasons.append("Suspicious keywords")

    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        score -= 3
        reasons.append("IP address used")

    return score, reasons

# ROUTES

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/predict", methods=["POST"])
def predict():
    url = request.form["url"]
    domain = get_domain(url)

    print("Domain:", domain)

    #  BLACKLIST
    if domain in BLACKLIST:
        return render_template("index.html",
                               prediction=" Phishing (Blacklisted)",
                               color="red")

    #  TYPO DETECTION
    similar, legit = is_similar(domain, WHITELIST)
    if similar and domain != legit:
        return render_template("index.html",
                               prediction=f" Phishing (Looks like {legit})",
                               color="red")

    #  WHITELIST
    if domain in WHITELIST:
        return render_template("index.html",
                               prediction=" Legitimate (Whitelisted)",
                               color="green")

    #  ANALYSIS
    score, reasons = analyze_url(url)

    if score >= 0:
        result = "Legitimate Website "
        color = "green"
    else:
        result = "Phishing Website "
        color = "red"

    return render_template("index.html",
                           prediction=result,
                           color=color,
                           reasons=", ".join(reasons))


# RUN

if __name__ == "__main__":
    app.run(debug=True)