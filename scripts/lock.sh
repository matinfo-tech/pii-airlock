#!/bin/sh
# Regenerate the hash-pinned files CI installs from (requirements/*.txt). Run it after a
# change to the dependencies in pyproject.toml; add --upgrade to move every pin to the
# latest release. Needs uv (https://docs.astral.sh/uv/).
#
#   ci.txt       the package's dependencies and the dev extra, for every OS and Python 3.11+,
#                plus hatchling and editables, so the editable install builds without
#                fetching them (pip install --no-build-isolation)
#   models.txt   the spaCy models the eval jobs use
#   gliner.txt   ci.txt plus the gliner extra, for the GLiNER eval job only (Linux,
#                Python 3.14), with PyTorch's CPU build from its own index
#   release.txt  what the publish job builds and checks the release with
set -eu
cd "$(dirname "$0")/.."
compile() { uv pip compile --quiet --universal --python-version 3.11 --generate-hashes "$@"; }

printf 'hatchling\neditables\n' |
  compile pyproject.toml - --extra dev -o requirements/ci.txt "$@"

base=https://github.com/explosion/spacy-models/releases/download
for model in en_core_web_sm fr_core_news_sm de_core_news_sm it_core_news_sm \
             en_core_web_md fr_core_news_md; do
  printf '%s @ %s/%s-3.8.0/%s-3.8.0-py3-none-any.whl\n' "$model" "$base" "$model" "$model"
done | compile - --no-deps -o requirements/models.txt "$@"

printf 'hatchling\neditables\n' |
  uv pip compile --quiet --python-version 3.14 --python-platform x86_64-manylinux_2_28 \
    --generate-hashes --emit-index-url --extra-index-url https://download.pytorch.org/whl/cpu \
    pyproject.toml - --extra dev --extra gliner -o requirements/gliner.txt "$@"

printf 'build\ntwine\nhatchling\n' |
  compile - -o requirements/release.txt "$@"
