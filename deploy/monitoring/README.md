# Monitoring templates

These files describe a private Prometheus, Blackbox Exporter and Alertmanager
stack. They are intentionally separate from the default Compose deployment.
Set the gateway metrics allowlist to only the scraper source CIDR.

Load ../upload-guard/prometheus-alerts.yml after checking its target labels
and validating it with promtool check rules and promtool test rules.
