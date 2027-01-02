# syntax=docker/dockerfile:1
# Frozen OWASP Benchmark Java lab: never deployed as a production service.
ARG MAVEN_IMAGE=maven:3.9.11-eclipse-temurin-17@sha256:e4a7ace3dc0d645ed97f8d9ad0b0d3f0b14fa8d150138f27f116d7105a639b82

FROM ${MAVEN_IMAGE} AS build
ARG BENCHMARK_COMMIT=67d02cba2a29c55ad04dc8f721a178b96cc51204
ARG BENCHMARK_REPOSITORY=https://github.com/OWASP-Benchmark/BenchmarkJava.git
ENV MAVEN_OPTS=-Xmx1g \
    DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /tmp/source
RUN git init . \
    && git remote add origin "$BENCHMARK_REPOSITORY" \
    && git fetch --depth 1 origin "$BENCHMARK_COMMIT" \
    && git update-ref refs/remotes/origin/master FETCH_HEAD \
    && git checkout --detach FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "$BENCHMARK_COMMIT"
# Package once and let Cargo fetch the Tomcat version declared by this exact
# source revision. Runtime does not invoke Maven or resolve dependencies.
RUN --mount=type=cache,target=/root/.m2/repository \
    mvn --batch-mode --no-transfer-progress -DskipTests \
        clean package cargo:install -Pdeploy \
    && cp /root/.m2/repository/org/hsqldb/hsqldb/2.7.4/hsqldb-2.7.4.jar \
          /tmp/source/target/hsqldb-2.7.4.jar

FROM build AS identity
ARG BENCHMARK_COMMIT
RUN set -eu; \
    actual=67d02cba2a29c55ad04dc8f721a178b96cc51204; \
    test "$BENCHMARK_COMMIT" = "$actual"; \
    tomcat_dist=/tmp/source/target/cargo/installs/apache-tomcat-9.0.124/apache-tomcat-9.0.124; \
    test -f /tmp/source/target/benchmark.war; \
    test -f "$tomcat_dist/bin/catalina.sh"; \
    mkdir -p /opt/owasp; \
    cp -a "$tomcat_dist" /opt/owasp/tomcat; \
    cp /tmp/source/src/config/local/server.xml /opt/owasp/tomcat/conf/server.xml; \
    cp /tmp/source/src/config/local/context.xml /opt/owasp/tomcat/conf/context.xml; \
    cp /tmp/source/target/benchmark.war /opt/owasp/benchmark.war; \
    cp /tmp/source/target/hsqldb-2.7.4.jar /opt/owasp/hsqldb.jar; \
    cp /tmp/source/target/hsqldb-2.7.4.jar /opt/owasp/tomcat/lib/hsqldb-2.7.4.jar; \
    cp /tmp/source/expectedresults-1.2.csv /opt/owasp/expectedresults-1.2.csv; \
    find /opt/owasp/tomcat/webapps -mindepth 1 -maxdepth 1 -exec rm -rf {} +; \
    cp /tmp/source/target/benchmark.war /opt/owasp/tomcat/webapps/benchmark.war; \
    rm -rf /opt/owasp/tomcat/logs/* /opt/owasp/tomcat/work/* \
           /opt/owasp/tomcat/temp/*; \
    rm -f /opt/owasp/tomcat/conf/catalina.properties.original; \
    chmod 0755 /opt/owasp/tomcat/bin/*.sh; \
    test "$(keytool -list -keystore /tmp/source/.keystore -storepass changeit -alias tomcat >/dev/null 2>&1; echo $?)" -eq 0; \
    java -version 2>&1 | head -3 > /opt/owasp/java-version.txt; \
    mvn --version | head -3 > /opt/owasp/maven-build-version.txt; \
    sha256sum /opt/owasp/benchmark.war > /opt/owasp/benchmark.war.sha256; \
    sha256sum /opt/owasp/hsqldb.jar > /opt/owasp/hsqldb.jar.sha256; \
    sha256sum /opt/owasp/expectedresults-1.2.csv \
        > /opt/owasp/expectedresults-1.2.csv.sha256; \
    find /opt/owasp/tomcat -type f -print0 | sort -z | xargs -0 sha256sum \
        > /opt/owasp/runtime-files.sha256; \
    printf '%s\n' "$BENCHMARK_COMMIT" > /opt/owasp/source-commit.txt

# Same immutable Maven/JDK image is used at runtime, so the exact JDK build,
# Tomcat bytes, WAR, HSQLDB driver, and runtime configuration are in one image.
FROM ${MAVEN_IMAGE} AS runtime
ARG BENCHMARK_COMMIT
LABEL org.opencontainers.image.title="LASR frozen OWASP Benchmark Java lab" \
      org.opencontainers.image.source="https://github.com/OWASP-Benchmark/BenchmarkJava" \
      org.opencontainers.image.revision="$BENCHMARK_COMMIT" \
      org.opencontainers.image.version="1.2-lasr-local-lab" \
      org.owasp.benchmark.commit="$BENCHMARK_COMMIT" \
      org.owasp.benchmark.tomcat="9.0.124" \
      org.owasp.benchmark.hsqldb="2.7.4" \
      org.owasp.benchmark.mode="intentionally-vulnerable-loopback-lab-only"
ENV CATALINA_HOME=/opt/owasp/tomcat \
    CATALINA_BASE=/opt/owasp/tomcat \
    OWASP_DATA=/opt/owasp/data \
    HSQLDB_JAR=/opt/owasp/hsqldb.jar \
    JAVA_OPTS="-Xms128m -Xmx1g -Djava.awt.headless=true"
COPY --from=identity /opt/owasp /opt/owasp
COPY runTomcat.sh /usr/local/bin/runTomcat.sh
RUN chmod 0555 /usr/local/bin/runTomcat.sh \
    && rm -rf /opt/owasp/tomcat/webapps/benchmark \
    && mkdir -p /opt/owasp/data \
    && chmod 0777 /opt/owasp/data /opt/owasp/tomcat/logs \
                  /opt/owasp/tomcat/work /opt/owasp/tomcat/temp
# No HTTPS private key is baked into the final layer. The lab-only localhost
# CA/keypair is mounted at runtime and is the sole target-environment change.
VOLUME ["/opt/owasp/data"]
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/runTomcat.sh"]
