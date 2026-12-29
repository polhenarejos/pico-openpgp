FROM debian:bookworm

ARG DEBIAN_FRONTEND=noninteractive

RUN apt update && apt upgrade -y
RUN apt install -y apt-utils
RUN apt autoremove -y
RUN rm -rf /var/cache/apt/archives/*
RUN apt install -y libccid \
    libpcsclite-dev \
    git \
    autoconf \
    pkg-config \
    libtool \
    help2man \
    automake \
    gcc \
    make \
    build-essential \
    opensc \
    gnupg \
    ca-certificates \
    curl \
    python3 \
    python3-pip \
    swig \
    cmake \
    vsmartcard-vpcd \
    libgcrypt-dev \
    libssl-dev \
    check \
    gengetopt \
    libtss2-dev \
    tpm2-tools \
    swtpm \
    && rm -rf /var/lib/apt/lists/*
# shortcut: upstream scdaemon is amd64-only; enable other architectures when GnuPG publishes them.
RUN if [ "$(dpkg --print-architecture)" = amd64 ]; then \
    curl -fsSL --output /tmp/gnupg-signing-key.gpg https://repos.gnupg.org/deb/gnupg/bookworm/gnupg-signing-key.gpg \
    && gpg --dearmor --yes --output /usr/share/keyrings/gnupg-keyring.gpg /tmp/gnupg-signing-key.gpg \
    && rm /tmp/gnupg-signing-key.gpg \
    && printf 'Types: deb\nURIs: https://repos.gnupg.org/deb/gnupg/bookworm/\nSuites: bookworm\nComponents: main\nSigned-By: /usr/share/keyrings/gnupg-keyring.gpg\n' > /etc/apt/sources.list.d/gnupg.sources \
    && chmod a+r /usr/share/keyrings/gnupg-keyring.gpg \
    && apt update \
    && apt install -y gnupg gnupg-utils scdaemon \
    && gpg --version | sed -n '1p' | grep -Eq '^gpg \(GnuPG\) 2\.5\.[0-9]+$' \
    && command -v gpg-card \
    && rm -rf /var/lib/apt/lists/*; \
    fi
RUN pip3 install pytest pycvc cryptography pyscard fido2 'yubikey-manager>=5.6,<6' --break-system-packages
RUN pip3 install --break-system-packages git+https://github.com/polhenarejos/pico-vault-enroller.git
RUN git clone https://github.com/Yubico/yubico-piv-tool
WORKDIR /yubico-piv-tool
RUN git checkout tags/yubico-piv-tool-2.5.1
ADD tests/docker/jammy/yubico-piv-tool.patch /yubico-piv-tool/yubico-piv-tool.patch
RUN git apply yubico-piv-tool.patch
RUN mkdir build
WORKDIR /yubico-piv-tool/build
RUN cmake .. -DENABLE_HARDWARE_TESTS=1
RUN make -j`nproc`
RUN make install
WORKDIR /
RUN ldconfig
