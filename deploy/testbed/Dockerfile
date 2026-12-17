# Ubuntu 24.04 SSH testbed target for integration testing only.
# Intentionally weak sshd settings so the rules produce FAIL results.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server iproute2 ufw sudo \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/bash -u 1500 audit \
    && echo 'audit:Audit-Passw0rd-123' | chpasswd \
    && echo 'audit ALL=(ALL) NOPASSWD: /usr/bin/id' >> /etc/sudoers.d/90-audit-test \
    && chmod 444 /etc/sudoers.d/90-audit-test \
    && mkdir -p /run/sshd /etc/ssh/sshd_config.d \
    && ssh-keygen -A \
    && printf '%s\n' \
        'Include /etc/ssh/sshd_config.d/*.conf' \
        'PermitRootLogin yes' \
        'PasswordAuthentication yes' \
        'PubkeyAuthentication yes' \
        'PermitEmptyPasswords no' \
        'X11Forwarding yes' \
        'MaxAuthTries 6' \
        'LoginGraceTime 120' \
        'PermitUserEnvironment yes' \
        'UsePAM yes' \
        'Subsystem sftp internal-sftp' \
        > /etc/ssh/sshd_config \
    && chmod 644 /etc/ssh/sshd_config \
    && chmod 600 /etc/ssh/ssh_host_*_key

EXPOSE 22

CMD ["/usr/sbin/sshd", "-D", "-e"]
