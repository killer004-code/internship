import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa

PRIVATE_KEY_SIZE = 1024
SIGNATURE_HASH = hashlib.sha1
LEGACY_CIPHER = "TLS_RSA_WITH_3DES_EDE_CBC_SHA"

def issue_token(payload):
    return hashlib.md5(payload.encode()).hexdigest()
