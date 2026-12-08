FROM registry.ddbuild.io/images/benchmarking-platform-tools-ubuntu:96b25bf7


ENV VAULT_VERSION=1.20.2
COPY llvm.sh /llvm.sh
ENV VAULT_VERSION_SHA=5846abf08deaf04cc9fdbb7c1eddda3348671590445f81bcdb0a2e0d32396c2e

RUN apt-get update && apt-get install -y gcc-12 g++-12 cmake make lsb-release wget software-properties-common gnupg python3-pip

RUN wget https://releases.hashicorp.com/vault/${VAULT_VERSION}/vault_${VAULT_VERSION}_linux_amd64.zip \
&& echo "${VAULT_VERSION_SHA}  vault_${VAULT_VERSION}_linux_amd64.zip" | sha256sum -c \
&& unzip vault_${VAULT_VERSION}_linux_amd64.zip \
&& mv vault /usr/bin/vault \
&& chmod +x /usr/bin/vault \
&& export PATH=/usr/bin:$PATH

# Install LLVM and BOLT
RUN /llvm.sh 19 all
RUN apt-get install -y bolt-19
RUN ln -s /usr/lib/llvm-19/lib/libbolt_rt_instr.a /usr/lib/libbolt_rt_instr.a
