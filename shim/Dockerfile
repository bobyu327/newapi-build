FROM golang:1.22-alpine AS build

WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/shim .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 app
COPY --from=build /out/shim /usr/local/bin/shim
USER app
EXPOSE 3100
ENTRYPOINT ["/usr/local/bin/shim", "-config", "/opt/newapi-shim/config.json"]
