from urllib.parse import urlparse
import re

def extract_features(url):
    features = []

    # Length of URL
    features.append(len(url))

    # Count of dots
    features.append(url.count('.'))

    # Count of '@'
    features.append(url.count('@'))

    # Count of hyphens
    features.append(url.count('-'))

    # Count of 'https'
    features.append(url.lower().count('https'))

    # Count of 'http'
    features.append(url.lower().count('http'))

    # Count of '//'
    features.append(url.count('//'))

    # Uses IP instead of domain
    match = re.search(r"http[s]?://(\d{1,3}\.){3}\d{1,3}", url)
    features.append(1 if match else 0)

    # Count of subdomains
    domain = urlparse(url).netloc
    features.append(domain.count('.'))

    # Presence of suspicious words
    suspicious_words = ['secure', 'account', 'webscr', 'login', 'ebayisapi', 'signin', 'banking', 'verify', 'update']
    features.append(sum(word in url.lower() for word in suspicious_words))

    return features
