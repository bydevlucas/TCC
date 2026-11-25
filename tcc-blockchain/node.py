"""
Nó da rede blockchain de certificados acadêmicos.

Cada computador (a instância da AWS, o seu notebook, o da orientadora...) roda
um nó. Os nós conversam por HTTP/JSON:
  - quando um registro assinado chega, o nó valida e repassa aos vizinhos;
  - quando um bloco é criado (selado por uma instituição, em PoA), ele é enviado aos vizinhos;
  - a cada N segundos o nó pergunta aos vizinhos se há uma cadeia válida mais
    longa (consenso "cadeia válida mais longa"). Isso também permite que nós atrás
    de NAT (seu notebook em casa) acompanhem a rede só "puxando" dados.

Exemplo (3 nós na mesma máquina):
  python node.py --porta 5000 --nome "Nó IFG" --inst ifg-formosa --token segredo
  python node.py --porta 5001 --nome "Nó UFMG" --inst ufmg --token segredo --peers http://127.0.0.1:5000
  python node.py --porta 5002 --nome "Nó Verificador" --peers http://127.0.0.1:5000
"""
import argparse
import hashlib
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, render_template, request

from blockchain import crypto
from blockchain.chain import DEFAULT_DIFFICULTY, Block, Blockchain
from blockchain.records import InstitutionRegistry, create_record

ROOT = os.path.dirname(os.path.abspath(__file__))
HTTP_TIMEOUT = 4
MAX_PEERS = 20


# ======================================================================
# Estado do nó
# ======================================================================
class Node:
    def __init__(self, args):
        self.name = args.nome
        self.public_url = (args.url_publica or "").rstrip("/") or None
        self.admin_token = args.token
        self.demo = args.demo
        self.sync_interval = args.sync_intervalo
        self.auto_mine = args.auto_minerar

        self.registry = InstitutionRegistry.from_file(args.instituicoes)
        os.makedirs(args.dados, exist_ok=True)
        storage = os.path.join(args.dados, f"cadeia_{args.porta}_{args.consenso}.json")
        self.blockchain = Blockchain(self.registry, args.dificuldade, storage, consensus=args.consenso)

        # chave privada da instituição dona deste nó (opcional: nó só verificador não tem)
        self.institution_id, self.private_key = None, None
        if args.inst:
            key_path = args.chave or os.path.join(ROOT, "chaves", f"{args.inst}.pem")
            with open(key_path) as f:
                self.private_key = crypto.load_private_key(f.read())
            self.institution_id = args.inst
            if self.registry.public_key(args.inst) is None:
                raise SystemExit(f"'{args.inst}' não está em {args.instituicoes}")

        self.peers = set()
        self.peers_lock = threading.Lock()
        for p in (args.peers or "").split(","):
            self.add_peer(p)
        self.pool = ThreadPoolExecutor(max_workers=8)
        self.log_lines = []

    # ------------------------------------------------------------ log
    def log(self, msg):
        line = f"{time.strftime('%H:%M:%S')}  {msg}"
        print(f"[{self.name}] {line}", flush=True)
        self.log_lines = (self.log_lines + [line])[-60:]

    # ------------------------------------------------------------ peers
    @staticmethod
    def normalize(url):
        url = (url or "").strip().rstrip("/")
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return None
        return url

    def add_peer(self, url):
        url = self.normalize(url)
        if not url or url == self.public_url:
            return False
        with self.peers_lock:
            if url in self.peers or len(self.peers) >= MAX_PEERS:
                return False
            self.peers.add(url)
        return True

    def peer_list(self):
        with self.peers_lock:
            return sorted(self.peers)

    def announce(self):
        """Apresenta-se aos peers conhecidos e aprende os peers deles."""
        for peer in self.peer_list():
            try:
                if self.public_url:
                    requests.post(f"{peer}/peers", json={"url": self.public_url}, timeout=HTTP_TIMEOUT)
                r = requests.get(f"{peer}/peers", timeout=HTTP_TIMEOUT)
                for p in r.json().get("peers", []):
                    if self.add_peer(p):
                        self.log(f"novo peer descoberto: {p}")
            except requests.RequestException:
                pass

    # ------------------------------------------------------------ difusão
    def broadcast(self, path, payload):
        def send(peer):
            try:
                requests.post(f"{peer}{path}", json=payload, timeout=HTTP_TIMEOUT)
            except requests.RequestException:
                pass  # peer offline ou atrás de NAT: ele vai sincronizar sozinho depois
        for peer in self.peer_list():
            self.pool.submit(send, peer)

    def receive_record(self, record, propagate=True):
        ok, reason = self.blockchain.add_pending_record(record)
        if ok:
            self.log(f"registro {record['id'][:8]}… ({record['tipo']}) aceito na fila")
            if propagate:
                self.broadcast("/registros", record)
        return ok, reason

    def can_create_blocks(self):
        """PoA: só quem tem chave de instituição. PoW: qualquer nó."""
        return self.blockchain.consensus == "pow" or self.private_key is not None

    def mine(self):
        signer = (self.institution_id, self.private_key) if self.private_key else None
        block = self.blockchain.mine_pending(signer)   # PermissionError se PoA sem chave
        if not block:
            return None
        if block.consensus == "poa":
            self.log(f"bloco #{block.index} selado por {block.author} (hash={block.hash[:12]}…)")
        else:
            self.log(f"bloco #{block.index} minerado (nonce={block.nonce}, hash={block.hash[:12]}…)")
        self.broadcast("/blocos", {"bloco": block.to_dict(), "origem": self.public_url})
        return block

    # ------------------------------------------------------------ consenso
    def resolve_conflicts(self):
        """Busca nos peers uma cadeia válida mais longa (ou repara a local se corrompida)."""
        local_valid, _ = self.blockchain.validate_chain()
        my_height = len(self.blockchain.chain)
        best_peer, best_height = None, my_height if local_valid else 0
        for peer in self.peer_list():
            try:
                h = requests.get(f"{peer}/cadeia/resumo", timeout=HTTP_TIMEOUT).json()["altura"]
                if h > best_height or (not local_valid and h >= best_height):
                    best_peer, best_height = peer, h
            except (requests.RequestException, ValueError, KeyError):
                continue
        if not best_peer:
            return False
        try:
            data = requests.get(f"{best_peer}/cadeia", timeout=15).json()["cadeia"]
            candidate = [Block.from_dict(d) for d in data]
        except (requests.RequestException, ValueError, KeyError, TypeError):
            return False
        ok, info = self.blockchain.replace_chain(candidate)
        if ok:
            self.log(f"cadeia {info} a partir de {best_peer} (altura {len(candidate)})")
        elif "mais longa" not in info:  # corrida normal: o bloco já chegou por outro caminho
            self.log(f"cadeia de {best_peer} rejeitada: {info}")
        return ok

    def pull_pending(self):
        """Puxa registros pendentes dos peers (útil para nós atrás de NAT)."""
        for peer in self.peer_list():
            try:
                for rec in requests.get(f"{peer}/pendentes", timeout=HTTP_TIMEOUT).json()["pendentes"]:
                    self.receive_record(rec, propagate=False)
            except (requests.RequestException, ValueError, KeyError):
                continue

    def sync_loop(self):
        while True:
            time.sleep(self.sync_interval)
            try:
                self.announce()
                self.resolve_conflicts()
                self.pull_pending()
                if self.auto_mine and self.can_create_blocks() and self.blockchain.pending:
                    self.mine()
            except Exception as exc:  # o loop nunca pode morrer
                self.log(f"erro na sincronização: {exc}")


# ======================================================================
# API HTTP
# ======================================================================
def create_app(node: Node):
    app = Flask(__name__, template_folder=os.path.join(ROOT, "templates"))
    app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB (upload de PDF)
    app.json.ensure_ascii = False
    app.json.sort_keys = False

    def require_admin():
        token = request.headers.get("X-Admin-Token", "")
        if not node.admin_token or token != node.admin_token:
            return jsonify(erro="token administrativo inválido"), 401
        return None

    # ---------------------------------------------------------- interface
    @app.get("/")
    def index():
        return render_template("index.html", nome=node.name,
                               instituicao=node.registry.name(node.institution_id) if node.institution_id else None,
                               demo=node.demo)

    # ---------------------------------------------------------- leitura
    @app.get("/status")
    def status():
        valid, reason = node.blockchain.validate_chain()
        return jsonify(nome=node.name, url_publica=node.public_url,
                       instituicao_id=node.institution_id,
                       pode_emitir=node.private_key is not None,
                       pode_criar_blocos=node.can_create_blocks(),
                       cadeia_valida=valid, motivo_invalidez=reason,
                       peers=node.peer_list(), log=node.log_lines[-25:],
                       **node.blockchain.summary())

    @app.get("/cadeia")
    def full_chain():
        return jsonify(cadeia=node.blockchain.to_list())

    @app.get("/cadeia/resumo")
    def chain_summary():
        return jsonify(node.blockchain.summary())

    @app.get("/pendentes")
    def pending():
        with node.blockchain.lock:
            return jsonify(pendentes=list(node.blockchain.pending))

    @app.get("/instituicoes")
    def institutions():
        return jsonify({k: v["nome"] for k, v in node.registry.institutions.items()})

    @app.get("/verificar")
    def verify():
        cert_id = request.args.get("id", "").strip() or None
        doc_hash = request.args.get("hash", "").strip().lower() or None
        if not cert_id and not doc_hash:
            return jsonify(erro="informe ?id= ou ?hash="), 400
        result = node.blockchain.find_certificate(cert_id, doc_hash)
        if not result:
            return jsonify(encontrado=False, status="NÃO ENCONTRADO"), 404
        return jsonify(encontrado=True, **result)

    @app.post("/verificar/arquivo")
    def verify_file():
        f = request.files.get("arquivo")
        if not f:
            return jsonify(erro="envie o arquivo no campo 'arquivo'"), 400
        doc_hash = hashlib.sha256(f.read()).hexdigest()
        result = node.blockchain.find_certificate(document_hash=doc_hash)
        if not result:
            return jsonify(encontrado=False, status="NÃO ENCONTRADO", hash_documento=doc_hash), 404
        return jsonify(encontrado=True, hash_documento=doc_hash, **result)

    # ---------------------------------------------------------- rede (nó <-> nó)
    @app.get("/peers")
    def get_peers():
        return jsonify(peers=node.peer_list())

    @app.post("/peers")
    def register_peer():
        url = (request.get_json(silent=True) or {}).get("url")
        if node.add_peer(url):
            node.log(f"peer registrado: {url}")
        return jsonify(peers=node.peer_list())

    @app.post("/registros")
    def receive_record():
        record = request.get_json(silent=True)
        ok, reason = node.receive_record(record)
        if not ok:
            # "duplicado" é normal na difusão (o registro voltou por outro caminho)
            code = 200 if reason and "duplicado" in reason else 400
            return jsonify(aceito=False, motivo=reason), code
        return jsonify(aceito=True, id=record["id"]), 201

    @app.post("/blocos")
    def receive_block():
        body = request.get_json(silent=True) or {}
        try:
            block = Block.from_dict(body["bloco"])
        except (KeyError, TypeError):
            return jsonify(erro="bloco malformado"), 400
        ok, reason = node.blockchain.try_add_block(block)
        if ok:
            node.log(f"bloco #{block.index} recebido e anexado")
            node.broadcast("/blocos", {"bloco": block.to_dict(), "origem": node.public_url})
            return jsonify(aceito=True), 201
        if block.index > node.blockchain.last_block.index:
            # estamos atrasados ou houve bifurcação: aplicar consenso
            if body.get("origem"):
                node.add_peer(body["origem"])
            node.pool.submit(node.resolve_conflicts)
        return jsonify(aceito=False, motivo=reason), 409

    @app.post("/consenso")
    def consensus():
        changed = node.resolve_conflicts()
        return jsonify(substituida=changed, **node.blockchain.summary())

    @app.post("/minerar")
    def mine():
        try:
            block = node.mine()
        except PermissionError as exc:
            return jsonify(minerado=False, motivo=str(exc)), 403
        if not block:
            return jsonify(minerado=False, motivo="nenhum registro pendente"), 200
        return jsonify(minerado=True, bloco=block.to_dict()), 201

    # ---------------------------------------------------------- ações da instituição dona do nó
    @app.post("/certificados")
    def issue():
        denied = require_admin()
        if denied:
            return denied
        if not node.private_key:
            return jsonify(erro="este nó não possui chave de instituição"), 400
        form = request.form if request.form else (request.get_json(silent=True) or {})
        dados = {
            "certificado": form.get("certificado", "Diploma"),
            "instituicao": node.registry.name(node.institution_id),
            "curso": form.get("curso", ""),
            "ano": str(form.get("ano", "")),
            "titular": form.get("titular", ""),
        }
        f = request.files.get("arquivo")
        if f:
            dados["hash_documento"] = hashlib.sha256(f.read()).hexdigest()
        record = create_record(node.private_key, node.institution_id, "emissao", dados)
        ok, reason = node.receive_record(record)
        if not ok:
            return jsonify(aceito=False, motivo=reason), 400
        return jsonify(aceito=True, registro=record), 201

    @app.post("/revogar")
    def revoke():
        denied = require_admin()
        if denied:
            return denied
        if not node.private_key:
            return jsonify(erro="este nó não possui chave de instituição"), 400
        body = request.get_json(silent=True) or {}
        record = create_record(node.private_key, node.institution_id, "revogacao",
                               {"certificado_id": body.get("certificado_id", ""),
                                "motivo": body.get("motivo", "")})
        ok, reason = node.receive_record(record)
        if not ok:
            return jsonify(aceito=False, motivo=reason), 400
        return jsonify(aceito=True, registro=record), 201

    # ---------------------------------------------------------- demonstração de ataque
    @app.post("/demo/adulterar")
    def tamper():
        if not node.demo:
            return jsonify(erro="modo demonstração desligado (--demo)"), 403
        denied = require_admin()
        if denied:
            return denied
        body = request.get_json(silent=True) or {}
        index = int(body.get("bloco", 1))
        if index < 1 or index >= len(node.blockchain.chain):
            return jsonify(erro="bloco inexistente"), 400
        node.blockchain.tamper(index, body.get("campo", "titular"), body.get("valor", "Carlos (FALSO)"))
        valid, reason = node.blockchain.validate_chain()
        node.log(f"⚠ bloco #{index} ADULTERADO manualmente (demo)")
        return jsonify(cadeia_valida=valid, motivo=reason)

    return app


def parse_args():
    env = os.environ.get
    p = argparse.ArgumentParser(description="Nó da blockchain de certificados acadêmicos")
    p.add_argument("--host", default=env("HOST", "0.0.0.0"))
    p.add_argument("--porta", type=int, default=int(env("PORTA", "5000")))
    p.add_argument("--nome", default=env("NOME_NO", "Nó"))
    p.add_argument("--url-publica", default=env("URL_PUBLICA"),
                   help="como os outros nós alcançam este (ex.: http://3.90.1.2:5000)")
    p.add_argument("--peers", default=env("PEERS", ""), help="URLs separadas por vírgula")
    p.add_argument("--inst", default=env("INSTITUICAO"), help="id da instituição dona do nó")
    p.add_argument("--chave", default=env("CHAVE"), help="caminho da chave privada")
    p.add_argument("--token", default=env("ADMIN_TOKEN"), help="token para emitir/revogar pela interface")
    p.add_argument("--instituicoes", default=env("INSTITUICOES", os.path.join(ROOT, "instituicoes.json")))
    p.add_argument("--dados", default=env("DADOS", os.path.join(ROOT, "data")))
    p.add_argument("--consenso", choices=["poa", "pow"], default=env("CONSENSO", "poa"),
                   help="poa = Prova de Autoridade (padrão); pow = Prova de Trabalho (comparação)")
    p.add_argument("--dificuldade", type=int, default=int(env("DIFICULDADE", DEFAULT_DIFFICULTY)),
                   help="só para --consenso pow")
    p.add_argument("--sync-intervalo", type=float, default=float(env("SYNC_INTERVALO", "10")))
    p.add_argument("--auto-minerar", action="store_true", default=env("AUTO_MINERAR") == "1")
    p.add_argument("--demo", action="store_true", default=env("DEMO") == "1",
                   help="habilita o endpoint de adulteração para a apresentação")
    return p.parse_args()


def main():
    args = parse_args()
    node = Node(args)
    app = create_app(node)
    node.log(f"iniciado na porta {args.porta}; altura da cadeia = {len(node.blockchain.chain)}")
    threading.Thread(target=node.announce, daemon=True).start()
    threading.Thread(target=node.sync_loop, daemon=True).start()
    try:
        from waitress import serve  # servidor de produção (1 processo, várias threads)
        serve(app, host=args.host, port=args.porta, threads=8)
    except ImportError:
        app.run(host=args.host, port=args.porta, threaded=True)


if __name__ == "__main__":
    main()
