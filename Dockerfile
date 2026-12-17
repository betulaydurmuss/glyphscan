FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/glyphscan ./cmd/glyphscan

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/glyphscan /usr/local/bin/glyphscan
USER nonroot:nonroot
EXPOSE 8767
ENTRYPOINT ["/usr/local/bin/glyphscan"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8767", "-listen-any"]
