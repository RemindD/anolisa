FROM alibaba-cloud-linux-4-registry.cn-hangzhou.cr.aliyuncs.com/alinux4/alinux4:4.0.5@sha256:87143e49580a7309bbc04c528f35274ead263b47c0c7c66d047e076797b851e9 AS runtime-base
RUN sed -i 's/cloud.aliyuncs/aliyun/g' /etc/yum.repos.d/*.repo && \
    dnf -y install bash ca-certificates python3 bubblewrap gnupg2 systemd nodejs jq elfutils-libelf && \
    dnf clean all

FROM runtime-base
RUN --mount=type=bind,source=repo,target=/tmp/release/v1 \
    /tmp/release/v1/anolisa --install-mode system install sec-core --backend raw --repo file:///tmp/release/v1 --version 1.3.1 && \
    /tmp/release/v1/anolisa --install-mode system install agentsight --backend raw --repo file:///tmp/release/v1 --version 0.17.1
COPY --chmod=0755 entrypoint.sh /usr/local/bin/agentcore-start
ENV AGENT_SEC_DAEMON_SOCKET=/run/agent-sec-core/daemon.sock \
    AGENTSIGHT_ENFORCER_SOCKET=/run/agentsight/enforcer.sock \
    ACTPLANE_PINNED_PROFILE=agent-file-guard
RUN install -d -m 0755 /run/agent-sec-core && \
    install -d -m 0750 /run/agentsight && \
    install -d -m 0700 /var/log/sysak/.agentsight && \
    command -v agentsight-enforcer && agent-sec-daemon --help >/dev/null && \
    agent-sec-cli --help >/dev/null && agent-sec-daemon-health --help >/dev/null && \
    getcap /usr/local/bin/agentsight && \
    /lib64/ld-linux-x86-64.so.2 --list /usr/local/bin/agentsight >/dev/null
LABEL org.opencontainers.image.title="SecCore and AgentSight sidecar" \
    org.opencontainers.image.version="sec-1.3.1-sight-0.17.1" \
    org.opencontainers.image.source="https://github.com/agentic-os-org/ANOLISA"
USER 0:0
EXPOSE 7396
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/agentcore-start"]
CMD ["serve"]
