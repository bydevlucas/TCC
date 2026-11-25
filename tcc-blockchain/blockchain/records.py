"""
Registros (as "transações" desta blockchain).

Cada registro é assinado digitalmente pela instituição que o emitiu.
Existem dois tipos:
  - "emissao":   registra um certificado/diploma/histórico novo.
  - "revogacao": invalida um certificado emitido anteriormente (a blockchain
                 é imutável, então uma correção é um NOVO registro, nunca uma edição).

A lista de instituições autorizadas (com suas chaves públicas) fica em
`instituicoes.json`. Isso torna a rede PERMISSIONADA (consórcio), como no
Hyperledger dos trabalhos correlatos: qualquer um pode ler e verificar,
mas só instituições credenciadas podem emitir.
"""
import json
import uuid
from datetime import datetime, timezone

from . import crypto

RECORD_TYPES = ("emissao", "revogacao")
REQUIRED_CERT_FIELDS = ("certificado", "instituicao", "curso", "ano", "titular")


class InstitutionRegistry:
    def __init__(self, institutions: dict):
        # {"ifg-formosa": {"nome": "...", "chave_publica": "-----BEGIN PUBLIC KEY..."}}
        self.institutions = institutions

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    def public_key(self, institution_id):
        inst = self.institutions.get(institution_id)
        return inst["chave_publica"] if inst else None

    def name(self, institution_id):
        inst = self.institutions.get(institution_id)
        return inst["nome"] if inst else None


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def signable_part(record: dict) -> dict:
    """Tudo o que é coberto pela assinatura (o registro sem o campo 'assinatura')."""
    return {k: v for k, v in record.items() if k != "assinatura"}


def create_record(private_key, institution_id, record_type, dados) -> dict:
    record = {
        "id": str(uuid.uuid4()),
        "tipo": record_type,
        "instituicao_id": institution_id,
        "dados": dados,
        "emitido_em": now_iso(),
    }
    record["assinatura"] = crypto.sign(private_key, record)
    return record


def validate_record(record: dict, registry: InstitutionRegistry):
    """Retorna (True, None) ou (False, motivo)."""
    if not isinstance(record, dict):
        return False, "registro não é um objeto JSON"
    for field in ("id", "tipo", "instituicao_id", "dados", "emitido_em", "assinatura"):
        if field not in record:
            return False, f"campo obrigatório ausente: {field}"
    if record["tipo"] not in RECORD_TYPES:
        return False, f"tipo inválido: {record['tipo']}"

    public_key = registry.public_key(record["instituicao_id"])
    if public_key is None:
        return False, f"instituição não autorizada: {record['instituicao_id']}"
    if not crypto.verify(public_key, signable_part(record), record["assinatura"]):
        return False, "assinatura digital inválida"

    dados = record["dados"]
    if record["tipo"] == "emissao":
        missing = [f for f in REQUIRED_CERT_FIELDS if not dados.get(f)]
        if missing:
            return False, f"dados do certificado incompletos: {missing}"
    else:  # revogacao
        if not dados.get("certificado_id"):
            return False, "revogação sem certificado_id"
    return True, None
