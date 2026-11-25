# Blockchain de Certificados Acadêmicos (TCC — IFG Formosa)

Rede blockchain permissionada para emitir, revogar e verificar diplomas e históricos.
Instituições credenciadas assinam registros com ECDSA; qualquer pessoa verifica.

**Consenso:** Prova de Autoridade (PoA) por padrão — cada bloco é selado (assinado)
por uma instituição autorizada; nós sem chave validam, repassam e verificam, mas não
criam blocos. A Prova de Trabalho (PoW) continua disponível com `--consenso pow`
para a comparação do Capítulo 4.

## Estrutura

```
blockchain/crypto.py    hash SHA-256, chaves ECDSA, assinatura/verificação
blockchain/records.py   registros (emissão/revogação) e instituições autorizadas
blockchain/chain.py     classes Block e Blockchain (PoA/PoW, validação, consenso, persistência)
blockchain/simulacao.py ataque de omissão (usado nos testes e no experimento)
node.py                 nó da rede: API HTTP (Flask), peers, sincronização, interface web
templates/index.html    interface web (verificar, emitir, blocos, rede)
tools/gerar_chaves.py   cria o par de chaves de uma instituição
tools/emitir.py         cliente da instituição: assina localmente e envia a um nó
tools/rede_local.py     sobe 3 nós no seu PC
tools/experimento_omissao.py  experimento PoA x PoW (tabela para o Cap. 4)
tests/                  testes automatizados (pytest)
Dockerfile, docker-compose.yml, deploy/setup_ec2.sh   implantação na AWS
```

## 1. Rodar no seu computador

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

python tools/gerar_chaves.py ifg-formosa "Instituto Federal de Goiás - Câmpus Formosa"
python tools/gerar_chaves.py ufmg "Universidade Federal de Minas Gerais"

python -m pytest -v            # 27 testes devem passar
python tools/experimento_omissao.py   # tabela PoA x PoW (leva ~5 min com dificuldade 5)
python tools/rede_local.py     # abre 3 nós: http://127.0.0.1:5000 / 5001 / 5002 (token: teste123)
```

## 2. Subir na AWS (EC2)

1. Crie uma instância **Ubuntu 24.04, t3.micro**, com um par de chaves SSH.
2. No *Security Group*, libere entrada TCP **22** (só o seu IP) e **5000-5002** (0.0.0.0/0).
3. (Recomendado) Associe um **Elastic IP** para o endereço não mudar quando reiniciar a instância.
4. Do seu PC, envie o projeto (com `instituicoes.json` e `chaves/`):
   ```bash
   scp -i minha-chave.pem -r tcc-blockchain ubuntu@IP:/home/ubuntu/
   ```
5. Na EC2:
   ```bash
   ssh -i minha-chave.pem ubuntu@IP
   cd tcc-blockchain && bash deploy/setup_ec2.sh "uma-senha-forte"
   ```
6. Acesse `http://IP:5000`.

## 3. Conectar o seu notebook à rede da AWS

```bash
python node.py --porta 5005 --nome "Notebook do Lucas" --peers http://IP:5000
```
Mesmo atrás do roteador de casa (NAT), o notebook baixa a cadeia a cada 10 s,
recebe e repassa registros e verifica documentos. Para ele também criar blocos (PoA),
inicie-o com a chave de uma instituição: `--inst ifg-formosa`.

Emitir pelo terminal, assinando localmente:
```bash
python tools/emitir.py --no http://IP:5000 --inst ifg-formosa --titular "Fulano" \
   --curso "TADS" --ano 2024 --pdf diploma.pdf --minerar
```

## API

| Método | Rota | Uso |
|---|---|---|
| GET | `/status`, `/cadeia`, `/cadeia/resumo`, `/pendentes`, `/peers` | leitura |
| GET | `/verificar?id=…` ou `?hash=…` | verifica certificado |
| POST | `/verificar/arquivo` (multipart `arquivo`) | verifica pelo PDF |
| POST | `/registros` | recebe registro já assinado |
| POST | `/blocos` | recebe bloco de outro nó |
| POST | `/minerar`, `/consenso` | cria bloco com os pendentes (PoA: só nó com chave) / força consenso |
| POST | `/certificados`, `/revogar` | emite/revoga com a chave do nó (header `X-Admin-Token`) |
| POST | `/demo/adulterar` | só com `--demo`: simula ataque |
