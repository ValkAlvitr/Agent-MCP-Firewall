from pathlib import Path

p = Path("Dockerfile")
s = p.read_text()
s = s.replace(
    "WORKDIR /app\n",
    "WORKDIR /app\n\n"
    "ARG PIP_INDEX_URL=https://pypi.org/simple\n"
    "ARG PIP_DEFAULT_TIMEOUT=120\n"
)
s = s.replace(
    "RUN pip install --no-cache-dir --default-timeout=120 --retries=8 --prefer-binary .",
    "RUN pip install --no-cache-dir --default-timeout=${PIP_DEFAULT_TIMEOUT} "
    "--retries=8 --prefer-binary --index-url ${PIP_INDEX_URL} ."
)
p.write_text(s)