# Stock Keycloak base + realm import + the Java MFA-setup authenticator. Java authenticators are
# Kiban behavior and ship; theming/Node stays out — no Node stage here.

# The embedded release. The test stack can override it (infra/compose.test.yaml) to run the live
# tests against another release on the support list in docs/operating.md.
ARG KEYCLOAK_IMAGE=quay.io/keycloak/keycloak:26.8.4@sha256:2fb894a2f22d48cecaf538fa7c552e6cbd8958dbd4f39f5c2718fbdf37778b17

FROM maven:3-eclipse-temurin-17@sha256:1e539ad894cb86c5b87a9c81223732a90c6cb7c23e4ac206c2cea892538fd8d7 AS authenticator-builder

WORKDIR /workspace
COPY authenticator/ ./
RUN mvn -q -f pom.xml package

FROM ${KEYCLOAK_IMAGE}

COPY --from=authenticator-builder /workspace/target/kiban-authenticator-*.jar /opt/keycloak/providers/
# --chown: the container runs as the non-root `keycloak` user (uid 1000, gid 0) and
# start.sh renders the template in place at boot — /opt/keycloak/data/import is root:root 755
# by default in the base image, so without this the render's redirect hits Permission denied.
COPY --chown=keycloak:root realm-kiban.json /opt/keycloak/data/import/realm-kiban.json.template
COPY --chmod=755 start.sh /opt/keycloak/bin/kiban-start.sh

RUN /opt/keycloak/bin/kc.sh build

ENTRYPOINT ["/opt/keycloak/bin/kiban-start.sh"]
CMD ["start", "--import-realm"]
