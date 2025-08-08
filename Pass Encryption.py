from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import os, json, base64

# Derive a secure AES key from a password
def derive_key(password: str, salt: bytes):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # AES-256
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(password.encode())

# AES Encrypt Function
def encrypt_data(data: dict, password: str):
    salt = os.urandom(16)
    key = derive_key(password, salt)
    iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    json_data = json.dumps(data).encode()
    padded_data = padder.update(json_data) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    encrypted = encryptor.update(padded_data) + encryptor.finalize()

    return base64.b64encode(salt + iv + encrypted).decode()

# AES Decrypt Function
def decrypt_data(enc_data_b64: str, password: str):
    raw = base64.b64decode(enc_data_b64)
    salt = raw[:16]
    iv = raw[16:32]
    encrypted_data = raw[32:]

    key = derive_key(password, salt)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    decrypted_padded = decryptor.update(encrypted_data) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    decrypted = unpadder.update(decrypted_padded) + unpadder.finalize()

    return json.loads(decrypted.decode())

# Sample password database (as dictionary)
password_db = {
    "gmail": "mypassword123",
    "facebook": "fbpass456",
    "twitter": "tw!ttrpass789"
}

# Encrypt
password = "mysecurekey"
encrypted_db = encrypt_data(password_db, password)
print("Encrypted Database:\n", encrypted_db)

# Decrypt
decrypted_db = decrypt_data(encrypted_db, password)
print("\nDecrypted Database:\n", decrypted_db)
