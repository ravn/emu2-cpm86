FROM --platform=linux/amd64 debian:stable-slim
RUN apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    gdb file && \
    rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["gdb"]
