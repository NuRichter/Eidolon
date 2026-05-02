FROM archlinux:latest

RUN pacman -Syu --noconfirm \
    && pacman -S --noconfirm python python-pip nmap whois bind-tools \
    && pacman -Scc --noconfirm

WORKDIR /opt/eidolon

COPY pyproject.toml .
COPY eidolon/ eidolon/
COPY wordlists/ wordlists/

RUN pip install --break-system-packages -e .

ENTRYPOINT ["eidolon"]
CMD ["--help"]
