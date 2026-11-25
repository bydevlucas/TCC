FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY blockchain/ blockchain/
COPY templates/ templates/
COPY tools/ tools/
COPY node.py .
# instituicoes.json e chaves/ são montados como volume (não ficam dentro da imagem)
ENV PYTHONUNBUFFERED=1 DADOS=/app/data
EXPOSE 5000
CMD ["python", "node.py"]
