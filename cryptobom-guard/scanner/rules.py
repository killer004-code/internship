import re

RULES = [
    {"algorithm": "RSA-1024", "category": "asymmetric", "severity": "critical", "quantum": True, "score": 98, "pattern": r"rsa.{0,20}(1024)|RSA_(1024)"},
    {"algorithm": "RSA", "category": "asymmetric", "severity": "high", "quantum": True, "score": 82, "pattern": r"\bRSA\b|rsa\.generate|KeyPairGenerator\.getInstance\(\"RSA"},
    {"algorithm": "ECC", "category": "asymmetric", "severity": "high", "quantum": True, "score": 78, "pattern": r"\b(ECC|ECDSA|ECDH|secp256r1|P-256)\b"},
    {"algorithm": "DSA", "category": "asymmetric", "severity": "critical", "quantum": True, "score": 90, "pattern": r"(?<!ML-)(?<!SLH-)(?<!EC)\bDSA\b|dsa\.generate_private_key|KeyPairGenerator\.getInstance\([\"']DSA"},
    {"algorithm": "DH", "category": "asymmetric", "severity": "high", "quantum": True, "score": 78, "pattern": r"\b(DiffieHellman|DHE_|DH_anon|dh\.generate_parameters)\b"},
    {"algorithm": "SHA-1", "category": "hash", "severity": "high", "quantum": False, "score": 70, "pattern": r"\b(SHA[-_]?1|sha1|sha\.Sha1)\b"},
    {"algorithm": "MD5", "category": "hash", "severity": "critical", "quantum": False, "score": 90, "pattern": r"\b(MD5|md5)\b"},
    {"algorithm": "RC4", "category": "symmetric", "severity": "critical", "quantum": False, "score": 94, "pattern": r"\b(RC4|ARC4|ARCFOUR)\b"},
    {"algorithm": "3DES", "category": "symmetric", "severity": "high", "quantum": False, "score": 72, "pattern": r"3DES|DESede|TripleDES"},
    {"algorithm": "DES", "category": "symmetric", "severity": "critical", "quantum": False, "score": 92, "pattern": r"\b(DES|DESede)\b"},
    {"algorithm": "AES-ECB", "category": "symmetric", "severity": "high", "quantum": False, "score": 80, "pattern": r"AES[/\-_.]ECB|MODE_ECB|Cipher\.getInstance\([\"']AES/ECB"},
    {"algorithm": "AES", "category": "symmetric", "severity": "low", "quantum": False, "score": 25, "pattern": r"\b(AES|aes\.NewCipher)\b"},
    {"algorithm": "TLS-1.0/1.1", "category": "protocol", "severity": "critical", "quantum": False, "score": 95, "pattern": r"TLSv1\.[01]|TLS_1_[01]"},
    {"algorithm": "ML-KEM", "category": "pqc", "severity": "low", "quantum": False, "score": 10, "pattern": r"\b(ML[-_]?KEM(?:[-_]?(?:512|768|1024))?|Kyber(?:512|768|1024)?)\b"},
    {"algorithm": "ML-DSA", "category": "pqc", "severity": "low", "quantum": False, "score": 10, "pattern": r"\b(ML[-_]?DSA(?:[-_]?(?:44|65|87))?|Dilithium[235]?)\b"},
    {"algorithm": "SLH-DSA", "category": "pqc", "severity": "low", "quantum": False, "score": 10, "pattern": r"\b(SLH[-_]?DSA|SPHINCS\+?)\b"},
]

COMPILED_RULES = [(rule, re.compile(rule["pattern"], re.IGNORECASE)) for rule in RULES]


def recommendation(algorithm):
    if algorithm in {"RSA", "RSA-1024", "ECC", "DSA", "DH"}:
        return "Plan migration to hybrid X25519 + ML-KEM-768 for key establishment and ML-DSA for signatures."
    if algorithm in {"SHA-1", "MD5"}:
        return "Replace with SHA-256 or SHA-3 and review signature compatibility."
    if algorithm == "AES-ECB":
        return "Replace ECB mode with authenticated encryption such as AES-256-GCM or ChaCha20-Poly1305."
    if algorithm in {"DES", "3DES", "RC4"}:
        return "Replace with AES-256-GCM or ChaCha20-Poly1305."
    if algorithm == "TLS-1.0/1.1":
        return "Require TLS 1.2 or TLS 1.3 with a modern cipher policy."
    if algorithm in {"ML-KEM", "ML-DSA", "SLH-DSA"}:
        return "Verify NIST FIPS 203/204/205 parameter sets and keep hybrid fallback policy documented."
    return "Review usage and document the approved cryptographic profile."
