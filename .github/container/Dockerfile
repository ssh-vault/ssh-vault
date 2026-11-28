FROM scratch

ARG TARGETARCH
COPY --chmod=0555 linux/${TARGETARCH}/ssh-vault /ssh-vault
COPY --chmod=0444 ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV HOME=/home/ssh-vault
USER 65532:65532
ENTRYPOINT ["/ssh-vault"]
