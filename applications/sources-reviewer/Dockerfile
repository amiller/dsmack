FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ADD --chmod=0755 --checksum=sha256:47cca6b24bdcf4c4d65b5f7b8b972535c61710a061261e737688777cfd9a7bfb https://files.pythonhosted.org/packages/ed/4c/d19f91b743c8579b67e3d8b001e095745dec5bb13a9b4b9eadc235a85d9e/pypdf-7.1.0-py3-none-any.whl /opt/reviewer/
COPY --chmod=0755 --from=contract ed25519.py /opt/reviewer/
COPY --chmod=0755 review.py roughtime.py claims.json published.json roughtime-servers.json /opt/reviewer/
