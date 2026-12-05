# syntax=docker/dockerfile:1
# Supply an independently reviewed python image by repository digest.
ARG PYTHON_BASE
FROM ${PYTHON_BASE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /study
USER 65534:65534
ENTRYPOINT ["python", "-m", "unittest", "discover", "-s", "research/tests", "-v"]
