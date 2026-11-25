#!/usr/bin/env bash
# Prepara uma instância EC2 Ubuntu 24.04 e sobe os 3 nós com Docker.
# Uso (dentro da EC2, na pasta do projeto):
#   bash deploy/setup_ec2.sh "minha-senha-admin"
set -euo pipefail

TOKEN="${1:?informe o token administrativo: bash deploy/setup_ec2.sh SENHA}"

echo ">> Instalando Docker…"
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER"
fi

echo ">> Descobrindo o IP público (IMDSv2)…"
IMDS_TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
IP=$(curl -s -H "X-aws-ec2-metadata-token: $IMDS_TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4)
echo "   IP público: $IP"

printf "IP_PUBLICO=%s\nADMIN_TOKEN=%s\n" "$IP" "$TOKEN" > .env
mkdir -p data

if [ ! -f instituicoes.json ] || [ ! -d chaves ]; then
  echo "!! Faltam instituicoes.json e/ou a pasta chaves/. Copie-os do seu PC (scp) e rode de novo."
  exit 1
fi

echo ">> Subindo os nós…"
sudo docker compose up -d --build
sudo docker compose ps
echo
echo "Pronto! Abra no navegador:"
echo "  http://$IP:5000  (Nó IFG)"
echo "  http://$IP:5001  (Nó UFMG)"
echo "  http://$IP:5002  (Nó Verificador)"
