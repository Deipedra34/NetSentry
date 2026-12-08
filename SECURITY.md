# Security Policy

## Supported versions

Only the latest release of NetSentry gets security fixes. If you run an
older version, please update first and check whether the problem is still
there.

| Version | Supported |
|---|---|
| Latest release | Yes |
| Anything older | No |

## Reporting a vulnerability

Please **don't** open a public issue for a security problem. Report it
privately through GitHub instead:

1. Go to the repository's **Security** tab.
2. Choose **Report a vulnerability**
   (<https://github.com/Deipedra34/NetSentry/security/advisories/new>).
3. Describe the problem and how to reproduce it.

Helpful details:

- the NetSentry version (`python main.py --version`), operating system, and
  whether it runs natively or in Docker;
- the affected feature (packet parsing, a detector, the dashboard, login,
  firewall blocking, notifications, SIEM forwarding, ...);
- steps or input that trigger it, and what an attacker could do with it.

Leave real secrets out of the report: webhook URLs, API keys, passwords
and captured traffic from your own network.

## What to expect

NetSentry is maintained in spare time, so there's no formal timeline. The
aim is to acknowledge a report within about a week, keep you posted while
it's looked into, and publish a fix and an advisory when it's confirmed.
You'll be credited in the advisory unless you'd rather not be.

## Responsible use

NetSentry captures and inspects network traffic, and can change firewall
rules. Only run it on networks and machines you own or are explicitly
authorized to monitor. Testing a vulnerability must not involve anyone
else's systems or traffic.
