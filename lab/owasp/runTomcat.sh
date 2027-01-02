#!/bin/bash
# Foreground, loopback-only runtime for the frozen OWASP Benchmark lab.
# The WAR and Tomcat distribution are unmodified official build artifacts.
set -eu

: "${CATALINA_HOME:=/opt/owasp/tomcat}"
: "${CATALINA_BASE:=/opt/owasp/tomcat}"
: "${OWASP_DATA:=/opt/owasp/data}"
: "${HSQLDB_JAR:=/opt/owasp/hsqldb.jar}"
export CATALINA_HOME CATALINA_BASE
export JAVA_OPTS="${JAVA_OPTS:--Xms128m -Xmx1g -Djava.awt.headless=true}"

mkdir -p "$OWASP_DATA" "$CATALINA_BASE/logs" "$CATALINA_BASE/temp" "$CATALINA_BASE/work"

cleanup() {
    trap - EXIT INT TERM
    if [ -n "${tomcat_pid:-}" ] && kill -0 "$tomcat_pid" 2>/dev/null; then
        kill -TERM "$tomcat_pid" 2>/dev/null || true
        wait "$tomcat_pid" 2>/dev/null || true
    fi
    if kill -0 "${hsql_pid:-0}" 2>/dev/null; then
        kill -TERM "$hsql_pid" 2>/dev/null || true
        wait "$hsql_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

java -cp "$HSQLDB_JAR" org.hsqldb.Server \
    --address 127.0.0.1 \
    --port 9001 \
    --database.0 "file:$OWASP_DATA/benchmark.db" \
    --dbname.0 benchmarkDataBase &
hsql_pid=$!

# The official JNDI URL uses hsql://localhost/benchmarkDataBase. Do not start
# Catalina until that database's listener is actually accepting connections.
ready=0
attempt=0
while [ "$attempt" -lt 60 ]; do
    if ! kill -0 "$hsql_pid" 2>/dev/null; then
        echo "HSQLDB exited before readiness" >&2
        exit 1
    fi
    if (echo > /dev/tcp/127.0.0.1/9001) 2>/dev/null; then
        ready=1
        break
    fi
    attempt=$((attempt + 1))
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "HSQLDB did not become ready on loopback port 9001" >&2
    exit 1
fi

# catalina.sh is the official launcher. Keep it in the foreground and bounded
# to 1 GiB rather than the upstream profile's unportable -Xmx8G default.
"$CATALINA_HOME/bin/catalina.sh" run &
tomcat_pid=$!
wait "$tomcat_pid"
