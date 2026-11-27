"""Catch typosquatted and AI-hallucinated packages in requirements files.

AI coding assistants sometimes invent package names that don't exist.
Attackers register those names with malware ("slopsquatting"), and also
names one typo away from popular packages ("typosquatting").

This check is offline: it compares names against a bundled list of popular
packages. A flagged name isn't proof of malware - it means "look before you
install".
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Union

POPULAR = """
aiohttp alembic anthropic anyio apache-airflow argon2-cffi arrow attrs autopep8 bcrypt
beautifulsoup4 black bleach boto3 botocore cachetools celery certifi cffi chardet
charset-normalizer chromadb click colorama coverage cryptography cython dash dask
datasets decorator deepspeed diffusers distlib django djangorestframework docker
docutils dotenv einops elasticsearch email-validator faiss-cpu fastapi filelock flake8
flask flask-cors fsspec gensim gevent gitpython google-api-python-client
google-generativeai gradio greenlet grpcio gunicorn h11 h5py httpcore httpx
huggingface-hub hypothesis idna imageio importlib-metadata iniconfig ipykernel ipython
isort itsdangerous jax jinja2 jmespath joblib jsonschema jupyter jupyterlab keras
langchain langchain-community langchain-core langchain-openai langgraph lightgbm
llama-index lxml markdown markupsafe matplotlib mistralai more-itertools motor mypy
networkx nltk numba numpy oauthlib ollama onnx onnxruntime openai opencv-python
openpyxl orjson packaging pandas paramiko pathspec peft pillow pinecone-client pip
platformdirs plotly pluggy polars poetry psutil psycopg2 psycopg2-binary pyarrow
pyasn1 pycparser pydantic pydantic-core pygments pyjwt pylint pymongo pymysql pyopenssl
pyparsing pypdf pytest pytest-cov python-dateutil python-dotenv python-multipart pytorch
pytz pyyaml pyzmq qdrant-client ray redis regex requests requests-oauthlib rich rsa
ruff s3transfer safetensors scikit-image scikit-learn scipy scrapy seaborn selenium
sentence-transformers sentencepiece setuptools shapely simplejson six sniffio spacy
sqlalchemy starlette statsmodels streamlit sympy tabulate tenacity tensorboard
tensorflow tiktoken tokenizers toml tomli torch torchaudio torchvision tornado tqdm
transformers twine typer typing-extensions tzdata ujson urllib3 uvicorn virtualenv
weaviate-client websockets werkzeug wheel wrapt xgboost xlrd yarl zipp
""".split()
POPULAR_SET = set(POPULAR)


def canonical(name: str) -> str:
    """PEP 503 normalisation: Requests_OAuthlib -> requests-oauthlib."""
    return re.sub(r"[-_.]+", "-", name).lower()


def edit_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein distance (a swap of two neighbours counts as 1)."""
    prev2: List[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)")


def parse_requirements(text: str) -> List[str]:
    names = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = _REQ_NAME_RE.match(line)
        if m:
            names.append(canonical(m.group(1)))
    return names


def check_package(name: str) -> List[dict]:
    """Return warnings for one package name (empty list = looks fine)."""
    n = canonical(name)
    if n in POPULAR_SET:
        return []
    warnings = []
    limit = 1 if len(n) <= 7 else 2
    close = [p for p in POPULAR if abs(len(p) - len(n)) <= limit and edit_distance(n, p) <= limit]
    if close:
        warnings.append({"package": n, "issue": "typosquat",
                         "message": f"'{n}' is one or two typos away from popular "
                                    f"package(s): {', '.join(close[:3])}.",
                         "similar_to": close[:3]})
    for p in POPULAR:
        stripped = n
        for affix in ("python-", "py-", "-python", "-py", "-lib", "-sdk", "-api", "lib"):
            stripped = stripped.replace(affix, "")
        if stripped == canonical(p).replace("python-", "") and n != p and not warnings:
            warnings.append({"package": n, "issue": "lookalike",
                             "message": f"'{n}' looks like a renamed copy of '{p}'. "
                                        "AI assistants often invent names like this.",
                             "similar_to": [p]})
            break
    return warnings


def check_requirements(source: Union[str, Path]) -> List[dict]:
    """Check a requirements.txt path, or its text, for suspicious names."""
    text = Path(source).read_text(encoding="utf-8") if Path(str(source)).exists() else str(source)
    out = []
    for name in parse_requirements(text):
        out += check_package(name)
    return out
