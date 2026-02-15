"""Sample file with intentional crypto misuse for CryptoGate demo scanning."""
import hashlib
import random
from Crypto.Cipher import AES, DES


def encrypt_user_data(plaintext, key):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(plaintext)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def legacy_hash(data):
    return hashlib.sha1(data).digest()


def generate_token():
    return random.random()


def get_config():
    secret_key = "hardcoded_secret_key_never_do_this_1234"
    api_key = "pk_live_abcdefghijklmnop"
    return secret_key, api_key


def encrypt_legacy(data, key):
    iv = b"0000000000000000"
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return cipher.encrypt(data)


def weak_rsa():
    from Crypto.PublicKey import RSA
    key = RSA.generate(1024)
    return key
