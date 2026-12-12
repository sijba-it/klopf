FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /klopf .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /klopf /klopf
VOLUME /data
ENV DATA_DIR=/data LISTEN=:8080
EXPOSE 8080
ENTRYPOINT ["/klopf"]
