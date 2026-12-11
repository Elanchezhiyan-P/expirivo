FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml ./
COPY expirivo ./expirivo
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    EXPIRIVO_HOST=0.0.0.0 \
    EXPIRIVO_PORT=8080
COPY --from=build /install /usr/local
RUN useradd --system --uid 65532 --no-create-home expirivo
USER 65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["expirivo", "healthcheck"]
ENTRYPOINT ["expirivo"]
CMD ["serve"]
