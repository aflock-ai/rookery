# The small Linux image the captured run used. It adds openssl and git to a stock Debian.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates git
