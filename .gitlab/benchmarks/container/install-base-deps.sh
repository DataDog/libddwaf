#!/usr/bin/env bash

set -ex

if [ -z "$PYENV_ROOT" ]; then
   echo "FAIL! Make sure PYENV_ROOT is set!"
   exit 1
fi

apt-get update && apt-get install -y hwinfo procps git curl software-properties-common build-essential libnss3-dev zlib1g-dev libgdbm-dev libncurses5-dev libssl-dev libffi-dev libreadline-dev libsqlite3-dev libbz2-dev

git clone --depth 1 https://github.com/pyenv/pyenv.git --branch "v2.0.4" --single-branch /pyenv
eval "$(pyenv init -)"
pyenv install 3.9.6 && pyenv global 3.9.6

pip3 install awscli virtualenv setuptools
