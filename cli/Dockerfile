# Multi-stage build: compile the Go CLI, ship a tiny runtime image.
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download || true
COPY . .
RUN CGO_ENABLED=0 go build -o /out/aegis .

FROM alpine:3.20
COPY --from=build /out/aegis /usr/local/bin/aegis
ENV AEGIS_API_URL=http://ai-service:8088
ENTRYPOINT ["aegis"]
CMD ["health"]
