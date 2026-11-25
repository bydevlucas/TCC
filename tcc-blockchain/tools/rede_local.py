"""
Sobe uma rede de 3 nós no seu computador (Windows, Linux ou macOS), sem Docker.
Uso:  python tools/rede_local.py
Abra http://127.0.0.1:5000, :5001 e :5002 no navegador. Ctrl+C encerra tudo.
Token administrativo dos nós: "teste123".
"""
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN = "teste123"
NODES = [
    ["--porta", "5000", "--nome", "Nó IFG Formosa", "--inst", "ifg-formosa", "--demo"],
    ["--porta", "5001", "--nome", "Nó UFMG", "--inst", "ufmg", "--peers", "http://127.0.0.1:5000"],
    ["--porta", "5002", "--nome", "Nó Verificador", "--peers", "http://127.0.0.1:5000"],
]


def main():
    if not os.path.exists(os.path.join(ROOT, "instituicoes.json")):
        print("Gere as chaves primeiro:")
        print('  python tools/gerar_chaves.py ifg-formosa "Instituto Federal de Goiás - Câmpus Formosa"')
        print('  python tools/gerar_chaves.py ufmg "Universidade Federal de Minas Gerais"')
        sys.exit(1)
    procs = []
    for args in NODES:
        port = args[1]
        cmd = [sys.executable, "node.py", *args, "--token", TOKEN,
               "--url-publica", f"http://127.0.0.1:{port}", "--sync-intervalo", "10"]
        procs.append(subprocess.Popen(cmd, cwd=ROOT))
        time.sleep(0.5)
    print("\nRede no ar: http://127.0.0.1:5000  http://127.0.0.1:5001  http://127.0.0.1:5002")
    print(f"Token administrativo: {TOKEN}   (Ctrl+C para encerrar)\n")
    try:
        for p in procs:
            p.wait()
    except KeyboardInterrupt:
        for p in procs:
            p.terminate()


if __name__ == "__main__":
    main()
