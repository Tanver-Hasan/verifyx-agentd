# verifyx-agentd — customer-network connector image.
# Multi-stage: static Go binary + pinned cloudflared on distroless/nonroot.
#
# Build:  docker build -t verifyx-agentd .
# Enroll (writes state to a mounted volume, run once):
#   docker run --rm -v verifyx-agentd-state:/state \
#     -e VERIFYX_AGENTD_STATE=/state/state.json \
#     verifyx-agentd enroll --token <token> --control-plane https://api.verify.tanver.xyz
# Run:
#   docker run -d --name verifyx-agentd \
#     -v verifyx-agentd-state:/state \
#     -e VERIFYX_AGENTD_STATE=/state/state.json \
#     verifyx-agentd run
# Kubernetes: mount an emptyDir/PVC at /state and pass VERIFYX_AGENTD_STATE.

# The Go stage runs on the build host and cross-compiles for TARGETARCH, so a
# multi-arch build does not compile Go under emulation. VERSION is set by the
# release workflow (.github/workflows/release.yml); local builds keep
# the default in cmd/verifyx-agentd/main.go.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath \
      -ldflags="-s -w ${VERSION:+-X main.version=${VERSION}}" \
      -o /out/verifyx-agentd ./cmd/verifyx-agentd
# Empty state directory, copied into the final image owned by nonroot so a new
# named volume mounted at /state is writable without a separate chown step.
RUN mkdir -p /out/state

# Pinned tunnel transport — Workers VPC requires >= 2025.7.0 (QUIC/UDP 7844).
# Installed under a neutral name/path; agentd masks argv[0] and passes the
# tunnel token via TUNNEL_TOKEN env only, so the upstream binary and its
# credentials are not visible in the process list or logs.
FROM debian:bookworm-slim AS cloudflared
# Declared inside the stage: an ARG placed before FROM here would belong to the
# previous stage and reach this one empty.
ARG CLOUDFLARED_VERSION=2025.7.0
ARG TARGETARCH
ADD https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-${TARGETARCH} /out/verifyx-transport
RUN chmod +x /out/verifyx-transport && /out/verifyx-transport --version

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/verifyx-agentd /usr/local/bin/verifyx-agentd
COPY --from=cloudflared /out/verifyx-transport /usr/local/libexec/verifyx-transport
COPY --from=build --chown=65532:65532 /out/state /state
ENV VERIFYX_CLOUDFLARED=/usr/local/libexec/verifyx-transport
ENV VERIFYX_AGENTD_STATE=/state/state.json
VOLUME ["/state"]
USER nonroot
ENTRYPOINT ["verifyx-agentd"]
