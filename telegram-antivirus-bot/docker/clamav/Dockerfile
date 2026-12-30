# Official unprivileged ClamAV image plus the on-demand signature updater.
FROM clamav/clamav:1.5-debian-unprivileged
USER root
RUN install -d -o 1000 -g 1000 -m 0700 /control
COPY --chmod=0755 updater.sh /usr/local/bin/signature-updater
USER clamav
