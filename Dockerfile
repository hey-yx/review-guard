FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY web ./web
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /review-guard .

FROM alpine:3.22
RUN adduser -D -H -u 10001 gate
WORKDIR /app
COPY --from=build /review-guard /app/review-guard
RUN mkdir -p /app/data && chown -R gate:gate /app
USER gate
EXPOSE 8090
ENTRYPOINT ["/app/review-guard"]
