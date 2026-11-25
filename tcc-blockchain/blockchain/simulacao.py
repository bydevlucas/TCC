"""
Simulação do ATAQUE DE OMISSÃO (para testes e para o Capítulo 4).

Cenário: a cadeia honesta tem um certificado revogado. O atacante NÃO tem a chave
de nenhuma instituição, então não consegue criar registros falsos. Mas ele pode
pegar os registros verdadeiros (todos públicos), DEIXAR DE FORA a revogação e
espalhar os registros restantes em mais blocos, um por bloco. A cadeia dele fica
mais longa que a honesta e, pela regra da cadeia mais longa, seria adotada:
o diploma revogado volta a aparecer como VÁLIDO.

  - Em PoW, o atacante só precisa gastar processamento -> o ataque funciona.
  - Em PoA, cada bloco precisa ser assinado por uma instituição autorizada; o
    atacante assina com uma chave própria fingindo ser o IFG -> a rede rejeita.
"""
from . import crypto
from .chain import Block


def build_omission_chain(honest, omit_record_id, attacker_key=None, pretend_author=None):
    """
    Monta a cadeia do atacante a partir da cadeia honesta (objeto Blockchain).
    Retorna a lista de blocos (não altera a cadeia honesta).
    """
    records = [rec for b in honest.chain[1:] for rec in b.records if rec["id"] != omit_record_id]
    attack = [Block.from_dict(honest.chain[0].to_dict())]  # mesmo gênese
    attacker_key = attacker_key or crypto.generate_private_key()
    for rec in records:  # um registro por bloco -> cadeia mais longa
        block = Block(attack[-1].index + 1, [rec], attack[-1].hash,
                      difficulty=honest.difficulty, consensus=honest.consensus)
        if honest.consensus == "pow":
            block.proof_of_work()
        else:
            block.seal(pretend_author, attacker_key)  # assinatura com chave errada
        attack.append(block)
    return attack
