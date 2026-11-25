"""
Funções criptográficas do projeto.

- sha256_hex: função hash (integridade).
- Pares de chaves ECDSA (curva SECP256R1 / P-256): cada instituição de ensino
  possui uma chave privada (secreta, usada para ASSINAR certificados) e uma
  chave pública (divulgada, usada por qualquer pessoa para VERIFICAR a assinatura).
- canonical_json: serialização determinística. É essencial para a rede:
  dois computadores diferentes precisam gerar exatamente os mesmos bytes
  para o mesmo conteúdo, senão o hash e a assinatura não batem.
"""
import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def canonical_json(data) -> str:
    """JSON com chaves ordenadas e sem espaços: mesmo conteúdo -> mesma string."""
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(data) -> str:
    if isinstance(data, (dict, list)):
        data = canonical_json(data)
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- chaves
def generate_private_key():
    return ec.generate_private_key(ec.SECP256R1())


def private_key_to_pem(private_key) -> str:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()


def public_key_to_pem(public_key) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def load_private_key(pem: str):
    return serialization.load_pem_private_key(pem.encode(), password=None)


def load_public_key(pem: str):
    return serialization.load_pem_public_key(pem.encode())


# ---------------------------------------------------------------- assinatura
def sign(private_key, data) -> str:
    """Assina o JSON canônico de `data` e devolve a assinatura em base64."""
    message = canonical_json(data).encode("utf-8")
    signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(signature).decode()


def verify(public_key_pem: str, data, signature_b64: str) -> bool:
    try:
        public_key = load_public_key(public_key_pem)
        public_key.verify(
            base64.b64decode(signature_b64),
            canonical_json(data).encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
