# Disposable QA only. No panel installer, no host service, no public listener.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

ENV DEBIAN_FRONTEND=noninteractive

RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
	&& chmod 755 /usr/sbin/policy-rc.d \
	&& apt-get update \
	&& apt-get install -y --no-install-recommends \
		exim4-daemon-heavy \
		dovecot-core \
		dovecot-imapd \
		ca-certificates \
		openssl \
		python3 \
	&& rm -rf /var/lib/apt/lists/* \
	&& useradd --no-create-home --uid 29001 --gid mail --shell /usr/sbin/nologin bapxmaila \
	&& useradd --no-create-home --uid 29002 --gid mail --shell /usr/sbin/nologin bapxmailb \
	&& usermod -a -G mail Debian-exim \
	&& usermod -a -G mail dovecot \
	&& mkdir -p /fixture/source /run/dovecot /var/lib/bapx-mail

COPY install/deb/exim/exim4.conf.4.95.template /fixture/source/
COPY install/common/dovecot/2.4/conf.d/auth-passwdfile.conf.ext /fixture/source/
COPY install/common/dovecot/2.4/conf.d/90-quota.conf /fixture/source/
COPY test/bapx-mail-only.py /fixture/

CMD ["python3", "-B", "/fixture/bapx-mail-only.py", "serve"]
