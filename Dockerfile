ARG GO_VERSION=1.17
ARG NODE_VERSION=16.13
ARG ALPINE_VERSION=3.15

FROM node:${NODE_VERSION}-alpine AS node-builder
WORKDIR /app
COPY admin/package.json admin/yarn.lock ./
RUN yarn install --frozen-lockfile
COPY admin/ .
ENV NEXT_TELEMETRY_DISABLED=1
RUN yarn run export

FROM golang:${GO_VERSION}-alpine AS go-builder
ARG HETTY_VERSION=0.0.0
ENV CGO_ENABLED=0
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY pkg ./pkg
COPY --from=node-builder /app/dist ./cmd/hetty/admin
RUN go build -ldflags="-s -w -X main.version=${HETTY_VERSION}" ./cmd/hetty

FROM alpine:${ALPINE_VERSION}
WORKDIR /app
COPY --from=go-builder /app/hetty .

ENTRYPOINT ["./hetty"]
# Hetty listens on 127.0.0.1 by default, which is unreachable from outside a
# container, so the image listens on every interface instead. Hetty refuses to
# do that without a token, so pass one, and publish the port to the host's
# loopback only, for example:
#   docker run -p 127.0.0.1:8080:8080 <image> --addr 0.0.0.0:8080 --auth-token <token>
# (arguments given to docker run replace this default, so keep --addr.)
CMD ["--addr", "0.0.0.0:8080"]

EXPOSE 8080