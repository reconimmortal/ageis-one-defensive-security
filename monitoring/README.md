# AEGIS ONE — Observability, Health & Reliability (`monitoring/`)

## Responsibility
The `monitoring/` directory provides platform health watchdogs, metrics collection, distributed tracing, and service availability alerting.

## Submodules
- `prometheus/`: Metric scrape configurations, recording rules, and alerting rules for central management and engine workers.
- `grafana/`: Provisioned dashboard templates visualizing platform latency, event throughput, agent fleet connectivity, and memory consumption.
- `watchdogs/`: Autonomous background watchdog scripts monitoring service health endpoints every 5 seconds, triggering graceful restarts on failure.
- `opentelemetry/`: OpenTelemetry Collector configuration for unified distributed trace aggregation across API routes and message brokers.
