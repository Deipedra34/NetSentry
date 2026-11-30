"""Chat webhook channels for NetSentry's notifications: Slack and Microsoft
Teams. NotificationDispatcher (src/notifications.py) decides what's sent
and when; this package builds the messages and delivers them.

- urls.py validates webhook URLs (https only, expected hosts, no internal
  addresses) and masks them for logs
- sanitize.py makes untrusted event text safe to show in a chat message
- style.py maps severities to colors and emoji
- slack.py and teams.py build the messages and send them
- http.py posts a message with timeouts and a bounded retry
"""
