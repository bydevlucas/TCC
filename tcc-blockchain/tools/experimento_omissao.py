"""
Experimento do Capítulo 4: ataque de omissão contra PoW e PoA.

Para cada configuração (PoA; PoW com dificuldade 3, 4 e 5), repete N vezes:
  1. a cadeia honesta registra 3 diplomas (bloco 1) e revoga o primeiro (bloco 2);
  2. um atacante SEM chave de instituição monta uma cadeia mais longa omitindo a
     revogação (blockchain/simulacao.py);
  3. a cadeia honesta aplica a regra de consenso a essa cadeia.

Mede: tempo médio para criar um bloco honesto, tempo do atacante para montar a
cadeia falsa, e se o ataque foi aceito (o diploma revogado voltou a ser VÁLIDO).

Uso:  python tools/experimento_omissao.py --repeticoes 10
Rode no mesmo computador para todas as configurações (os tempos dependem da CPU).
"""
import argparse
import os
import platform
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from blockchain import crypto  # noqa: E402
from blockchain.chain import Blockchain  # noqa: E402
from blockchain.records import InstitutionRegistry, create_record  # noqa: E402
from blockchain.simulacao import build_omission_chain  # noqa: E402


def run_once(consensus, difficulty):
    ifg, intruso = crypto.generate_private_key(), crypto.generate_private_key()
    registry = InstitutionRegistry({"ifg": {"nome": "IFG",
                                            "chave_publica": crypto.public_key_to_pem(ifg.public_key())}})
    bc = Blockchain(registry, difficulty, consensus=consensus)
    dados = lambda n: {"certificado": "Diploma", "instituicao": "IFG", "curso": "TADS",  # noqa: E731
                       "ano": "2024", "titular": n}
    recs = [create_record(ifg, "ifg", "emissao", dados(n)) for n in ("A", "B", "C")]
    for r in recs:
        bc.add_pending_record(r)

    t0 = time.perf_counter()
    bc.mine_pending(("ifg", ifg))
    honest_block_time = time.perf_counter() - t0

    rev = create_record(ifg, "ifg", "revogacao", {"certificado_id": recs[0]["id"], "motivo": "fraude"})
    bc.add_pending_record(rev)
    bc.mine_pending(("ifg", ifg))

    t0 = time.perf_counter()
    attack = build_omission_chain(bc, rev["id"], intruso, pretend_author="ifg")
    attack_time = time.perf_counter() - t0

    accepted, reason = bc.replace_chain(attack)
    revived = bc.find_certificate(cert_id=recs[0]["id"])["status"] == "VÁLIDO"
    return honest_block_time, attack_time, accepted and revived, reason


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--repeticoes", type=int, default=10)
    p.add_argument("--dificuldades", default="3,4,5")
    a = p.parse_args()

    configs = [("poa", 0)] + [("pow", int(d)) for d in a.dificuldades.split(",")]
    print(f"Máquina: {platform.processor() or platform.machine()} · Python {platform.python_version()}"
          f" · {a.repeticoes} repetições por configuração\n")
    print("| Consenso | Tempo médio p/ criar 1 bloco honesto | Tempo médio do atacante (3 blocos) "
          "| Ataque aceito | Motivo da rejeição |")
    print("| --- | --- | --- | --- | --- |")
    for consensus, diff in configs:
        honest, attack, wins, reasons = [], [], 0, set()
        for _ in range(a.repeticoes):
            h, t, ok, reason = run_once(consensus, diff)
            honest.append(h); attack.append(t); wins += ok
            if not ok:
                reasons.add(reason)
        label = "PoA" if consensus == "poa" else f"PoW (dificuldade {diff})"
        print(f"| {label} | {statistics.mean(honest) * 1000:.1f} ms | {statistics.mean(attack) * 1000:.1f} ms "
              f"| {wins}/{a.repeticoes} | {'; '.join(sorted(reasons)) or '—'} |", flush=True)


if __name__ == "__main__":
    main()
