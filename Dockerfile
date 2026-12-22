# Context: bin/release, produced by make release. No toolchain or configuration at runtime.
FROM scratch AS bundle
ARG VERSION
ARG TARGETARCH
ADD authzly-${VERSION}-linux-${TARGETARCH}.tar.gz /

FROM scratch
ARG VERSION
ARG REVISION
LABEL org.opencontainers.image.title="authzly" \
      org.opencontainers.image.source="https://github.com/apus-run/authzly" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=bundle /bin/ /bin/
COPY --from=bundle /migrations/ /migrations/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/bin/authzly"]
CMD ["-c", "/etc/authzly/config.yaml"]
