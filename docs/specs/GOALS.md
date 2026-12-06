# Simply White List goals

`simply_white_list` lets visitors register their IP addresses into a scoped whitelist group via an invitation link. Operators and delegated API keys issue links with limits on use and lifetime. The service validates each redemption, normalizes IPv4 to a host CIDR and IPv6 to a network prefix, audits the activity, and removes expired grants on a daily UTC schedule.

Packet filtering, general IAM, VPN operation, and banlist management are outside the service's scope. Invitation links target Vault whitelist groups only.

## Service flow

1. An operator or authorized delegated key issues an invitation for a whitelist group in `simply_ip_vault`.
2. The visitor opens `/l/{token}` and submits their name and detected addresses.
3. `simply_white_list` signs its Vault requests with `CANONICAL_V1`. Vault stores the group entries for downstream firewall consumers. White List tracks redemption and temporary grant expiry, then sends signed deletions for expired grants.

## Docker network boundary

- **`isolate`** is the internal Docker network for east-west `CANONICAL_V1` calls to `simply_ip_vault`. Use the Compose service address, for example `http://simply-ip-vault:3000`.
- **`ext`** is the optional reverse-proxy network. Route visitor paths `/l/{token}` and `/public/*`, the admin WebUI and its API, and optional dual-stack `/public/probe` hostnames through the proxy. Example hostnames are `whitelist.example.com`, `probe4.example.com`, and `probe6.example.com`. Keep the Vault service on `isolate`.

## Example data

Keep production endpoints, addresses, credentials, and visitor data out of this document. Use reserved domains such as `example.com` and `vault.example`, plus the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, and `2001:db8::/32`.

See also [the operator skill](../../.agents/skills/use-white-list/SKILL.md).
