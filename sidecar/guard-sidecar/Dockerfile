FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt /app/requirements.txt

RUN pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu "torch>=2.4.0,<2.7.0" && \
    pip install --no-cache-dir -r /app/requirements.txt

COPY app/ /app/app

ENV OMP_NUM_THREADS=4 \
    MKL_NUM_THREADS=4 \
    OPENBLAS_NUM_THREADS=4 \
    OMP_WAIT_POLICY=PASSIVE \
    GOMP_SPINCOUNT=0 \
    MALLOC_ARENA_MAX=2 \
    TOKENIZERS_PARALLELISM=false \
    HF_HOME=/tmp/hf \
    PYTHONUNBUFFERED=1

EXPOSE 18081

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "18081", "--workers", "1", "--no-access-log"]
