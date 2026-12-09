# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/expirivo ./cmd/expirivo
# The data directory must exist and belong to the non-root user (65532).
RUN mkdir -p /out/data

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/expirivo /usr/local/bin/expirivo
COPY --from=build --chown=65532:65532 /out/data /data
ENV EXPIRIVO_DB=/data/expirivo.db \
    EXPIRIVO_ADDR=:8080
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/expirivo", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/expirivo"]
CMD ["serve"]
