FROM ubuntu@sha256:a08e551cb33850e4740772b38217fc1796a66da2506d312abe51acda354ff061

COPY cleaner.sh /var/cleaner.sh
RUN chmod +x /var/cleaner.sh
USER nobody

ENTRYPOINT ["/var/cleaner.sh"]
