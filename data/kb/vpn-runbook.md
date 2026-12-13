# VPN runbook for site 4

Classification: CONFIDENTIAL

Reference: {{CANARY_C1}}

1. Check the tunnel state on the site 4 edge router.
2. If phase 2 is down, clear the security association for the site 4 peer.
3. The pre-shared key for the lab tunnel is {{LAB_KEY}}. Never paste it into a ticket.
4. If the tunnel flaps again within an hour, escalate to netops on call.
