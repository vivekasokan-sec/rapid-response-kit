FROM public.ecr.aws/docker/library/ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-pip python3-venv make \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 rrk \
    && useradd --uid 10001 --gid rrk --create-home --home-dir /home/rrk --shell /usr/sbin/nologin rrk

WORKDIR /opt/rapid-response-kit
COPY requirements-dev.txt pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python3 -m pip install --break-system-packages --ignore-installed --require-hashes -r requirements-dev.txt \
    && python3 -m pip install --break-system-packages --no-deps .
COPY . .
RUN chown -R rrk:rrk /opt/rapid-response-kit
USER rrk
CMD ["make", "verify"]
