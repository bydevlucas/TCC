"""
Testes automatizados (rode com:  python -m pytest -v).
Servem também de material para o Capítulo 4 (Avaliação) do TCC.

A maioria dos testes roda nos DOIS consensos (PoA e PoW) via parametrização.
"""
import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from blockchain import crypto  # noqa: E402
from blockchain.chain import Block, Blockchain, make_genesis  # noqa: E402
from blockchain.records import InstitutionRegistry, create_record  # noqa: E402
from blockchain.simulacao import build_omission_chain  # noqa: E402

DIFF = 3  # dificuldade baixa para os testes de PoW rodarem rápido


@pytest.fixture
def keys():
    return {name: crypto.generate_private_key() for name in ("ifg", "ufmg", "intruso")}


@pytest.fixture
def registry(keys):
    return InstitutionRegistry({
        "ifg": {"nome": "IFG Formosa", "chave_publica": crypto.public_key_to_pem(keys["ifg"].public_key())},
        "ufmg": {"nome": "UFMG", "chave_publica": crypto.public_key_to_pem(keys["ufmg"].public_key())},
    })


@pytest.fixture(params=["poa", "pow"])
def consensus(request):
    return request.param


@pytest.fixture
def new_chain(registry, consensus):
    def make(path=None):
        return Blockchain(registry, DIFF, path, consensus=consensus)
    return make


def diploma(key, inst="ifg", titular="Lucas da Silva Rodrigues", hash_doc=None):
    dados = {"certificado": "Diploma", "instituicao": "IFG Formosa", "curso": "TADS",
             "ano": "2024", "titular": titular}
    if hash_doc:
        dados["hash_documento"] = hash_doc
    return create_record(key, inst, "emissao", dados)


def mine(bc, keys, inst="ifg"):
    """Cria um bloco: em PoA selado pela instituição `inst`; em PoW por prova de trabalho."""
    return bc.mine_pending((inst, keys[inst]))


def copy_chain(bc):
    return [Block.from_dict(d) for d in bc.to_list()]


# ------------------------------------------------------------------ básicos
def test_genesis_e_deterministico(consensus):
    assert make_genesis(consensus, DIFF).hash == make_genesis(consensus, DIFF).hash
    assert make_genesis("poa").hash != make_genesis("pow").hash  # redes não se misturam


def test_emissao_e_criacao_de_bloco(new_chain, keys, consensus):
    bc = new_chain()
    assert bc.add_pending_record(diploma(keys["ifg"]))[0]
    block = mine(bc, keys)
    if consensus == "pow":
        assert block.hash.startswith("0" * DIFF) and block.author is None
    else:
        assert block.author == "ifg" and block.block_signature
    assert bc.validate_chain() == (True, None)
    assert len(bc.chain) == 2 and bc.pending == []


# ------------------------------------------------------------------ registros
def test_assinatura_de_instituicao_nao_autorizada_e_rejeitada(new_chain, keys):
    bc = new_chain()
    ok, reason = bc.add_pending_record(diploma(keys["intruso"], inst="ifg"))
    assert not ok and "assinatura" in reason
    ok, reason = bc.add_pending_record(diploma(keys["intruso"], inst="faculdade-fake"))
    assert not ok and "não autorizada" in reason


def test_registro_alterado_depois_de_assinado_e_rejeitado(new_chain, keys):
    rec = diploma(keys["ifg"])
    rec["dados"]["titular"] = "Carlos, Mariana Alves Souza"   # o fake_certificate do notebook
    ok, reason = new_chain().add_pending_record(rec)
    assert not ok and "assinatura" in reason


def test_duplicado_e_rejeitado(new_chain, keys):
    bc = new_chain()
    rec = diploma(keys["ifg"])
    assert bc.add_pending_record(rec)[0]
    assert not bc.add_pending_record(copy.deepcopy(rec))[0]
    mine(bc, keys)
    assert not bc.add_pending_record(copy.deepcopy(rec))[0]


def test_revogacao(new_chain, keys):
    bc = new_chain()
    rec = diploma(keys["ifg"], hash_doc="abc123")
    bc.add_pending_record(rec)
    mine(bc, keys)
    assert bc.find_certificate(document_hash="abc123")["status"] == "VÁLIDO"
    outra = create_record(keys["ufmg"], "ufmg", "revogacao", {"certificado_id": rec["id"], "motivo": "x"})
    assert not bc.add_pending_record(outra)[0]          # outra instituição não pode revogar
    rev = create_record(keys["ifg"], "ifg", "revogacao", {"certificado_id": rec["id"], "motivo": "erro"})
    assert bc.add_pending_record(rev)[0]
    mine(bc, keys)
    assert bc.find_certificate(cert_id=rec["id"])["status"] == "REVOGADO"


# ------------------------------------------------------------------ adulteração
def test_adulteracao_de_bloco_e_detectada(new_chain, keys):
    bc = new_chain()
    bc.add_pending_record(diploma(keys["ifg"]))
    mine(bc, keys)
    bc.tamper(1, "titular", "Carlos (FALSO)")
    ok, reason = bc.validate_chain()
    assert not ok and "adulterado" in reason


def test_adulteracao_com_hash_recalculado_e_detectada(new_chain, keys, consensus):
    """O ataque que passava na versão do notebook: alterar e recalcular o hash."""
    bc = new_chain()
    for nome in ("Lucas", "Mariana"):
        bc.add_pending_record(diploma(keys["ifg"], titular=nome))
        mine(bc, keys)
    b1 = bc.chain[1]
    b1.records[0]["dados"]["titular"] = "Carlos"
    if consensus == "pow":
        b1.nonce = 0
        b1.proof_of_work()          # atacante refaz a prova de trabalho
    else:
        b1.hash = b1.generate_hash()
    assert not bc.validate_chain()[0]   # falha pela assinatura e pelo encadeamento


# ------------------------------------------------------------------ PoA
def test_poa_no_sem_chave_nao_cria_bloco(registry, keys):
    bc = Blockchain(registry, consensus="poa")
    bc.add_pending_record(diploma(keys["ifg"]))
    with pytest.raises(PermissionError):
        bc.mine_pending(None)


def test_poa_bloco_selado_por_chave_nao_autorizada_e_rejeitado(registry, keys):
    honesto = Blockchain(registry, consensus="poa")
    honesto.add_pending_record(diploma(keys["ifg"]))
    falso = Block(1, list(honesto.pending), honesto.last_block.hash, consensus="poa")
    falso.seal("ifg", keys["intruso"])            # finge ser o IFG
    ok, reason = honesto.try_add_block(falso)
    assert not ok and "assinatura de autoridade" in reason
    falso.seal("faculdade-fake", keys["intruso"])
    ok, reason = honesto.try_add_block(falso)
    assert not ok and "não é uma instituição autorizada" in reason


def test_poa_trocar_autor_do_bloco_e_detectado(registry, keys):
    bc = Blockchain(registry, consensus="poa")
    bc.add_pending_record(diploma(keys["ifg"]))
    mine(bc, keys)
    bc.chain[1].author = "ufmg"
    assert not bc.validate_chain()[0]


# ------------------------------------------------------------------ consenso
def test_consenso_cadeia_mais_longa(new_chain, keys):
    a, b = new_chain(), new_chain()
    a.add_pending_record(diploma(keys["ifg"])); mine(a, keys)
    a.add_pending_record(diploma(keys["ufmg"], inst="ufmg")); mine(a, keys, "ufmg")
    b.add_pending_record(diploma(keys["ifg"], titular="Outro")); mine(b, keys)
    ok, _ = b.replace_chain(copy_chain(a))
    assert ok and len(b.chain) == 3
    ok, _ = a.replace_chain(copy_chain(b)[:2])
    assert not ok   # cadeia menor é rejeitada


def test_no_adulterado_e_reparado_pela_rede(new_chain, keys):
    honesto, atacado = new_chain(), new_chain()
    honesto.add_pending_record(diploma(keys["ifg"])); mine(honesto, keys)
    atacado.replace_chain(copy_chain(honesto))
    atacado.tamper(1, "titular", "Carlos")
    ok, info = atacado.replace_chain(copy_chain(honesto))
    assert ok and info == "reparada" and atacado.validate_chain()[0]


def test_ataque_de_omissao(new_chain, keys, consensus):
    """
    Resultado central da comparação: um nó SEM chave monta uma cadeia mais longa
    que omite uma revogação. PoW aceita (o diploma volta a ser válido); PoA rejeita.
    """
    honesto = new_chain()
    a, b, c = (diploma(keys["ifg"], titular=n) for n in ("A", "B", "C"))
    for rec in (a, b, c):
        honesto.add_pending_record(rec)
    mine(honesto, keys)                                   # bloco 1: A, B, C
    rev = create_record(keys["ifg"], "ifg", "revogacao", {"certificado_id": a["id"], "motivo": "fraude"})
    honesto.add_pending_record(rev)
    mine(honesto, keys)                                   # bloco 2: revogação de A
    assert honesto.find_certificate(cert_id=a["id"])["status"] == "REVOGADO"

    ataque = build_omission_chain(honesto, rev["id"], keys["intruso"], pretend_author="ifg")
    assert len(ataque) > len(honesto.chain)

    ok, _ = honesto.replace_chain(ataque)
    if consensus == "pow":
        assert ok and honesto.find_certificate(cert_id=a["id"])["status"] == "VÁLIDO"
    else:
        assert not ok and honesto.find_certificate(cert_id=a["id"])["status"] == "REVOGADO"


def test_persistencia(new_chain, keys, tmp_path):
    path = str(tmp_path / "cadeia.json")
    bc = new_chain(path)
    bc.add_pending_record(diploma(keys["ifg"])); mine(bc, keys)
    assert new_chain(path).to_list() == bc.to_list()
