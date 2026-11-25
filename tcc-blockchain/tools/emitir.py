"""
Cliente de linha de comando da instituição: assina o certificado LOCALMENTE
(a chave privada nunca sai do computador da instituição) e envia o registro
assinado para qualquer nó da rede.

Exemplos:
  # emitir, anexando o hash do PDF do diploma
  python tools/emitir.py --no http://IP-DA-AWS:5000 --inst ifg-formosa \\
      --titular "Lucas da Silva Rodrigues" --curso "Tecnologia em ADS" \\
      --ano 2024 --certificado Diploma --pdf diploma_lucas.pdf --minerar

  # revogar
  python tools/emitir.py --no http://IP-DA-AWS:5000 --inst ifg-formosa \\
      --revogar <ID-DO-CERTIFICADO> --motivo "Emitido com erro" --minerar
"""
import argparse
import hashlib
import json
import os
import sys

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from blockchain import crypto  # noqa: E402
from blockchain.records import create_record  # noqa: E402


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--no", required=True, help="URL de um nó, ex.: http://1.2.3.4:5000")
    p.add_argument("--inst", required=True, help="id da instituição (nome do arquivo em chaves/)")
    p.add_argument("--chave", help="caminho da chave privada (padrão: chaves/<inst>.pem)")
    p.add_argument("--certificado", default="Diploma")
    p.add_argument("--instituicao", help="nome por extenso (padrão: o do instituicoes.json)")
    p.add_argument("--curso")
    p.add_argument("--ano")
    p.add_argument("--titular")
    p.add_argument("--pdf", help="arquivo do documento; só o HASH vai para a blockchain")
    p.add_argument("--revogar", metavar="CERT_ID")
    p.add_argument("--motivo", default="")
    p.add_argument("--minerar", action="store_true", help="pede ao nó para criar o bloco logo em seguida (em PoA o nó precisa ter chave de instituição)")
    a = p.parse_args()

    key_path = a.chave or os.path.join(ROOT, "chaves", f"{a.inst}.pem")
    with open(key_path) as f:
        private_key = crypto.load_private_key(f.read())

    if a.revogar:
        record = create_record(private_key, a.inst, "revogacao",
                               {"certificado_id": a.revogar, "motivo": a.motivo})
    else:
        nome = a.instituicao
        if not nome:
            with open(os.path.join(ROOT, "instituicoes.json"), encoding="utf-8") as f:
                nome = json.load(f)[a.inst]["nome"]
        dados = {"certificado": a.certificado, "instituicao": nome, "curso": a.curso,
                 "ano": str(a.ano), "titular": a.titular}
        if a.pdf:
            dados["hash_documento"] = file_sha256(a.pdf)
        record = create_record(private_key, a.inst, "emissao", dados)

    r = requests.post(f"{a.no.rstrip('/')}/registros", json=record, timeout=10)
    print(r.status_code, json.dumps(r.json(), indent=2, ensure_ascii=False))
    if r.ok and a.minerar:
        r = requests.post(f"{a.no.rstrip('/')}/minerar", timeout=60)
        print(r.status_code, json.dumps(r.json(), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
