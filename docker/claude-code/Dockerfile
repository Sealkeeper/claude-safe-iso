FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    iproute2 \
    jq \
    locales \
    openssh-client \
    ripgrep \
    tzdata \
    && sed -i 's/# en_US.UTF-8 UTF-8/en_US.UTF-8 UTF-8/' /etc/locale.gen \
    && sed -i 's/# en_GB.UTF-8 UTF-8/en_GB.UTF-8 UTF-8/' /etc/locale.gen \
    && locale-gen \
    && npm install -g @anthropic-ai/claude-code \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*

# 使用非 root 用户运行，隔离账号配置在 /home/claude/.claude
RUN useradd -m -s /bin/bash claude \
    && mkdir -p /home/claude/.claude /workspace \
    && chown -R claude:claude /home/claude /workspace

COPY entrypoint.sh /usr/local/bin/claude-iso-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/claude-iso-entrypoint.sh \
    && chmod +x /usr/local/bin/claude-iso-entrypoint.sh

USER claude
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/claude-iso-entrypoint.sh"]
CMD ["claude"]
