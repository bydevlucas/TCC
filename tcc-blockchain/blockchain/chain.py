"""
Classes Block e Blockchain.

Evolução do notebook original. Principais correções:
 1. Hash determinístico (JSON canônico + timestamp como texto ISO-8601 UTC),
    para que todos os nós calculem o mesmo hash para o mesmo bloco.
 2. Bloco gênese FIXO (mesmo timestamp em todos os computadores). Antes cada
    máquina criava um gênese diferente e as cadeias nunca seriam compatíveis.
 3. A prova de trabalho agora é de fato aplicada e o nonce é GUARDADO no bloco
    (antes ele voltava a 0 e a prova se perdia).
 4. validate_chain verifica o ENCADEAMENTO (previous_hash == hash do anterior),
    a dificuldade, as assinaturas e as regras de negócio. A versão antiga só
    recalculava hashes; um atacante que recalculasse o hash do bloco adulterado
    passaria pela validação.
 5. Consenso por PROVA DE AUTORIDADE (PoA), padrão: cada bloco é selado
    (assinado) por uma instituição autorizada. A prova de trabalho (PoW) continua
    disponível (consenso="pow") para comparação no capítulo de avaliação.

Por que PoA? Numa rede permissionada com poucos nós, a PoW não impede o
"ataque de omissão": um nó qualquer monta uma cadeia mais longa só com
registros verdadeiros, mas sem uma revogação, e a regra da cadeia mais longa a
adota. Com PoA, criar um bloco exige a chave privada de uma instituição.
"""
import copy
import json
import os
import threading
from datetime import datetime, timedelta, timezone

from . import crypto
from .records import InstitutionRegistry, validate_record

GENESIS_TIMESTAMP = "2024-01-01T00:00:00+00:00"
DEFAULT_DIFFICULTY = 4          # PoW: nº de zeros hexadecimais no início do hash
CONSENSUS_MODES = ("poa", "pow")
DEFAULT_CONSENSUS = "poa"
MAX_RECORDS_PER_BLOCK = 50
MAX_FUTURE_DRIFT = timedelta(minutes=5)


class Block:
    def __init__(self, index, records, previous_hash, timestamp=None, nonce=0,
                 difficulty=None, block_hash=None,
                 consensus=DEFAULT_CONSENSUS, author=None, block_signature=None):
        self.index = index
        self.consensus = consensus          # "poa" ou "pow"
        self.author = author                # PoA: id da instituição que selou o bloco
        self.block_signature = block_signature  # PoA: assinatura do hash do bloco
        self.records = records              # lista de registros assinados
        self.previous_hash = previous_hash
        self.timestamp = timestamp or datetime.now(timezone.utc).isoformat(timespec="microseconds")
        self.nonce = nonce
        if difficulty is None:  # PoA não usa dificuldade
            difficulty = DEFAULT_DIFFICULTY if consensus == "pow" else 0
        self.difficulty = difficulty
        self.hash = block_hash or self.generate_hash()

    def header(self):
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "records": self.records,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
            "difficulty": self.difficulty,
            "consenso": self.consensus,
            "autor": self.author,
        }

    def generate_hash(self):
        return crypto.sha256_hex(self.header())

    def proof_of_work(self):
        """Incrementa o nonce até o hash começar com `difficulty` zeros."""
        target = "0" * self.difficulty
        self.hash = self.generate_hash()
        while not self.hash.startswith(target):
            self.nonce += 1
            self.hash = self.generate_hash()
        return self.hash

    def seal(self, institution_id, private_key):
        """PoA: a instituição se identifica como autora e assina o hash do bloco."""
        self.author = institution_id
        self.hash = self.generate_hash()           # o hash já cobre o campo "autor"
        self.block_signature = crypto.sign(private_key, self.hash)
        return self.hash

    def to_dict(self):
        d = copy.deepcopy(self.header())   # cópia: ninguém altera o bloco por fora
        d["hash"] = self.hash
        d["assinatura_bloco"] = self.block_signature
        return d

    @classmethod
    def from_dict(cls, d):
        d = copy.deepcopy(d)
        return cls(d["index"], d["records"], d["previous_hash"], d["timestamp"],
                   d["nonce"], d["difficulty"], d["hash"],
                   d.get("consenso", DEFAULT_CONSENSUS), d.get("autor"), d.get("assinatura_bloco"))

    def print_content(self):
        print(json.dumps(self.to_dict(), indent=2, ensure_ascii=False))


def make_genesis(consensus=DEFAULT_CONSENSUS, difficulty=DEFAULT_DIFFICULTY):
    """Gênese fixo. Nós com consensos diferentes têm gêneses diferentes e não se misturam."""
    return Block(0, [], "0", GENESIS_TIMESTAMP, 0,
                 difficulty if consensus == "pow" else 0, consensus=consensus)


class Blockchain:
    def __init__(self, registry: InstitutionRegistry, difficulty=DEFAULT_DIFFICULTY,
                 storage_path=None, consensus=DEFAULT_CONSENSUS):
        if consensus not in CONSENSUS_MODES:
            raise ValueError(f"consenso deve ser um de {CONSENSUS_MODES}")
        self.registry = registry
        self.consensus = consensus
        self.difficulty = difficulty if consensus == "pow" else 0
        self.storage_path = storage_path
        self.lock = threading.RLock()
        self.chain = [make_genesis(consensus, difficulty)]
        self.pending = []                   # registros aguardando mineração
        if storage_path and os.path.exists(storage_path):
            self._load()

    # ---------------------------------------------------------- consultas
    @property
    def last_block(self):
        return self.chain[-1]

    def summary(self):
        with self.lock:
            return {"altura": len(self.chain), "ultimo_hash": self.last_block.hash,
                    "pendentes": len(self.pending), "consenso": self.consensus,
                    "dificuldade": self.difficulty}

    def to_list(self):
        with self.lock:
            return [b.to_dict() for b in self.chain]

    def find_certificate(self, cert_id=None, document_hash=None):
        """Procura uma emissão e informa se foi revogada depois."""
        with self.lock:
            found, revocation = None, None
            for block in self.chain:
                for rec in block.records:
                    if rec["tipo"] == "emissao":
                        if (cert_id and rec["id"] == cert_id) or (
                                document_hash and rec["dados"].get("hash_documento") == document_hash):
                            found = {"registro": rec, "bloco": block.index,
                                     "hash_bloco": block.hash, "minerado_em": block.timestamp,
                                     "bloco_selado_por": self.registry.name(block.author) if block.author else None}
                    elif found and rec["dados"].get("certificado_id") == found["registro"]["id"]:
                        revocation = {"registro": rec, "bloco": block.index}
            if not found:
                return None
            found["status"] = "REVOGADO" if revocation else "VÁLIDO"
            found["revogacao"] = revocation
            found["instituicao_nome"] = self.registry.name(found["registro"]["instituicao_id"])
            found["confirmacoes"] = len(self.chain) - found["bloco"]
            return found

    # ---------------------------------------------------------- validação
    def _check_record_rules(self, record, issued, revoked, seen_ids):
        """Regras de negócio além da assinatura. `issued`: id -> instituicao_id."""
        ok, reason = validate_record(record, self.registry)
        if not ok:
            return False, reason
        if record["id"] in seen_ids:
            return False, f"registro duplicado: {record['id']}"
        if record["tipo"] == "revogacao":
            target = record["dados"]["certificado_id"]
            if target not in issued:
                return False, "revogação de certificado inexistente"
            if issued[target] != record["instituicao_id"]:
                return False, "só a instituição emissora pode revogar o certificado"
            if target in revoked:
                return False, "certificado já revogado"
        return True, None

    @staticmethod
    def _apply_record(record, issued, revoked, seen_ids):
        seen_ids.add(record["id"])
        if record["tipo"] == "emissao":
            issued[record["id"]] = record["instituicao_id"]
        else:
            revoked.add(record["dados"]["certificado_id"])

    def _check_block(self, block, previous, state):
        if block.index != previous.index + 1:
            return False, f"bloco {block.index}: índice fora de sequência"
        if block.previous_hash != previous.hash:
            return False, f"bloco {block.index}: previous_hash não corresponde ao hash do bloco anterior"
        if block.hash != block.generate_hash():
            return False, f"bloco {block.index}: hash armazenado difere do hash recalculado (conteúdo adulterado)"
        if block.consensus != self.consensus:
            return False, f"bloco {block.index}: consenso '{block.consensus}' diferente do da rede"
        if self.consensus == "pow":
            if block.difficulty != self.difficulty or not block.hash.startswith("0" * self.difficulty):
                return False, f"bloco {block.index}: prova de trabalho inválida"
        else:  # poa
            if block.difficulty != 0:
                return False, f"bloco {block.index}: dificuldade deve ser 0 em PoA"
            public_key = self.registry.public_key(block.author) if block.author else None
            if public_key is None:
                return False, f"bloco {block.index}: autor do bloco não é uma instituição autorizada"
            if not block.block_signature or not crypto.verify(public_key, block.hash, block.block_signature):
                return False, f"bloco {block.index}: assinatura de autoridade do bloco inválida"
        if not block.records or len(block.records) > MAX_RECORDS_PER_BLOCK:
            return False, f"bloco {block.index}: quantidade de registros inválida"
        try:
            ts = datetime.fromisoformat(block.timestamp)
        except (TypeError, ValueError):
            return False, f"bloco {block.index}: timestamp inválido"
        if ts > datetime.now(timezone.utc) + MAX_FUTURE_DRIFT:
            return False, f"bloco {block.index}: timestamp no futuro"
        if ts.tzinfo is None or ts < datetime.fromisoformat(previous.timestamp):
            return False, f"bloco {block.index}: timestamp anterior ao bloco anterior"
        issued, revoked, seen = state
        for rec in block.records:
            ok, reason = self._check_record_rules(rec, issued, revoked, seen)
            if not ok:
                return False, f"bloco {block.index}: {reason}"
            self._apply_record(rec, issued, revoked, seen)
        return True, None

    def validate_blocks(self, blocks):
        """Valida uma cadeia inteira (lista de Block). Retorna (bool, motivo)."""
        if not blocks:
            return False, "cadeia vazia"
        genesis = make_genesis(self.consensus, self.difficulty)
        if blocks[0].to_dict() != genesis.to_dict():
            return False, "bloco gênese diferente"
        state = (dict(), set(), set())
        for i in range(1, len(blocks)):
            ok, reason = self._check_block(blocks[i], blocks[i - 1], state)
            if not ok:
                return False, reason
        return True, None

    def validate_chain(self):
        with self.lock:
            return self.validate_blocks(self.chain)

    def _current_state(self):
        state = (dict(), set(), set())
        for block in self.chain:
            for rec in block.records:
                self._apply_record(rec, *state)
        return state

    # ---------------------------------------------------------- escrita
    def add_pending_record(self, record):
        """Valida e coloca na fila (mempool). Retorna (bool, motivo)."""
        with self.lock:
            issued, revoked, seen = self._current_state()
            for rec in self.pending:
                self._apply_record(rec, issued, revoked, seen)
            ok, reason = self._check_record_rules(record, issued, revoked, seen)
            if not ok:
                return False, reason
            self.pending.append(record)
            return True, None

    def mine_pending(self, signer=None):
        """
        Cria um bloco com os registros pendentes e o anexa.
          PoA: `signer` = (id_da_instituicao, chave_privada); o bloco é selado (assinado).
          PoW: faz a prova de trabalho; `signer` é ignorado.
        """
        with self.lock:
            if not self.pending:
                return None
            if self.consensus == "poa" and signer is None:
                raise PermissionError("em PoA só um nó com chave de instituição autorizada cria blocos")
            records = self.pending[:MAX_RECORDS_PER_BLOCK]
            block = Block(self.last_block.index + 1, records, self.last_block.hash,
                          difficulty=self.difficulty, consensus=self.consensus)
            if self.consensus == "pow":
                block.proof_of_work()
            else:
                block.seal(*signer)
            ok, reason = self._check_block(block, self.last_block, self._current_state())
            if not ok:  # não deveria acontecer; protege contra registros que ficaram inválidos
                raise RuntimeError(reason)
            self.chain.append(block)
            self.pending = self.pending[len(records):]
            self._save()
            return block

    def try_add_block(self, block: Block):
        """Recebe um bloco de outro nó. Retorna (bool, motivo)."""
        with self.lock:
            ok, reason = self._check_block(block, self.last_block, self._current_state())
            if not ok:
                return False, reason
            self.chain.append(block)
            self._drop_confirmed_pending()
            self._save()
            return True, None

    def replace_chain(self, candidate_blocks, force_if_local_invalid=True):
        """
        Regra de consenso: adota a cadeia VÁLIDA mais longa.
        Se a cadeia local estiver corrompida, aceita uma válida de mesmo tamanho.
        """
        with self.lock:
            ok, reason = self.validate_blocks(candidate_blocks)
            if not ok:
                return False, reason
            local_ok, _ = self.validate_blocks(self.chain)
            longer = len(candidate_blocks) > len(self.chain)
            repair = force_if_local_invalid and not local_ok and len(candidate_blocks) >= len(self.chain)
            if not (longer or repair):
                return False, "cadeia candidata não é mais longa"
            self.chain = candidate_blocks
            self._drop_confirmed_pending()
            self._save()
            return True, "reparada" if repair and not longer else "substituída"

    def _drop_confirmed_pending(self):
        """Remove da fila o que já entrou na cadeia ou ficou inválido."""
        issued, revoked, seen = self._current_state()
        still_valid = []
        for rec in self.pending:
            ok, _ = self._check_record_rules(rec, issued, revoked, seen)
            if ok:
                self._apply_record(rec, issued, revoked, seen)
                still_valid.append(rec)
        self.pending = still_valid

    # ---------------------------------------------------------- persistência
    def _save(self):
        if not self.storage_path:
            return
        tmp = self.storage_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.to_list(), f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.storage_path)  # escrita atômica

    def _load(self):
        with open(self.storage_path, encoding="utf-8") as f:
            blocks = [Block.from_dict(d) for d in json.load(f)]
        ok, reason = self.validate_blocks(blocks)
        if ok:
            self.chain = blocks
        else:
            print(f"[aviso] cadeia salva em disco é inválida ({reason}); iniciando só com o gênese.")

    # ---------------------------------------------------------- demonstração
    def tamper(self, index, field, value):
        """APENAS PARA DEMONSTRAÇÃO: altera um bloco local sem recalcular nada."""
        with self.lock:
            block = self.chain[index]
            block.records[0]["dados"][field] = value
