"""
Gera o par de chaves de uma instituição e a registra em instituicoes.json.

Uso:
    python tools/gerar_chaves.py ifg-formosa "Instituto Federal de Goiás - Câmpus Formosa"

Cria:
    chaves/ifg-formosa.pem   -> chave PRIVADA (secreta! nunca vai para o Git)
    instituicoes.json        -> adiciona a chave PÚBLICA (todos os nós precisam deste arquivo)
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from blockchain import crypto  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    inst_id, nome = sys.argv[1], sys.argv[2]
    keys_dir = os.path.join(ROOT, "chaves")
    os.makedirs(keys_dir, exist_ok=True)
    key_path = os.path.join(keys_dir, f"{inst_id}.pem")
    if os.path.exists(key_path):
        print(f"Já existe {key_path}; apague-o se quiser gerar outro.")
        sys.exit(1)

    private_key = crypto.generate_private_key()
    with open(key_path, "w") as f:
        f.write(crypto.private_key_to_pem(private_key))
    os.chmod(key_path, 0o600)

    reg_path = os.path.join(ROOT, "instituicoes.json")
    registry = {}
    if os.path.exists(reg_path):
        with open(reg_path, encoding="utf-8") as f:
            registry = json.load(f)
    registry[inst_id] = {"nome": nome,
                         "chave_publica": crypto.public_key_to_pem(private_key.public_key())}
    with open(reg_path, "w", encoding="utf-8") as f:
        json.dump(registry, f, ensure_ascii=False, indent=2)

    print(f"Chave privada: {key_path}")
    print(f"Chave pública adicionada em: {reg_path}")
    print("Lembre-se: copie o instituicoes.json atualizado para TODOS os nós.")


if __name__ == "__main__":
    main()
