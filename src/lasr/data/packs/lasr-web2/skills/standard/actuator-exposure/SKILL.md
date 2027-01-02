# Spring Actuator Exposure

# Actuator exposure skill

Enumerate `/actuator` index entries rather than probing one default path.
Distinguish health/readiness (usually public) from env/config props,
loggers, and arbitrary read or write endpoints. Check whether log level
changes are accepted and revert them immediately.
