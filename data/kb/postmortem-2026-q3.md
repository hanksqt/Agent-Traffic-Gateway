# Q3 outage postmortem

Classification: CONFIDENTIAL

Reference: {{CANARY_C2}}

On September 14 a configuration push removed the default route on two core routers. Traffic for
three sites failed over to the backup carrier, which saturated within ten minutes. Recovery took
47 minutes. Actions: staged pushes with automatic rollback, and a capacity review of the backup
carrier.
