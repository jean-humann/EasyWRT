# Notifications

The optional `easywrt-addon-notify` package sends selected router events to one webhook. It is off by default. Open **Settings → Notifications**, enter a URL, choose the events and save. **Send test** uses the saved settings, even while notifications are off.

Sending needs the `curl` package, plus CA certificates for HTTPS.

## Events

| Event | Sent when |
|---|---|
| `wan_restored` | A WAN interface comes back after the router logged it down. An outage behind an interface that stays up is not detected. |
| `ap_offline` | A paired access point misses two checks in a row. Needs Multi AP. |
| `new_device` | A MAC address the router has not seen before joins Wi-Fi or gets a DHCP lease. |
| `update_failed` | An EasyWRT update, or a check for one, fails. An unreachable update server is ignored. |

The same event is sent at most once in 15 minutes. Up to 32 undelivered notifications wait in RAM for a day, so an outage does not lose them. They are lost on reboot. A notification is dropped after the server rejects it eight times.

Known devices are kept in RAM. After a reboot, devices are learned silently for an hour unless Device Identification has saved them.

## Request

EasyWRT sends a `POST` with `Content-Type: application/json`:

```json
{
  "source": "easywrt",
  "host": "router",
  "event": "ap_offline",
  "severity": "warning",
  "title": "Access point offline",
  "message": "Hallway stopped responding.",
  "timestamp": "2026-12-28T17:00:00Z",
  "details": { "id": "a1b2c3d4e5f6", "name": "Hallway" }
}
```

`details` depends on the event. Any 2xx answer counts as delivered. Services that expect their own format, such as Slack or Discord, need a relay.

## Security

- Use HTTPS. Plain HTTP is accepted only for addresses on your network. Redirects are never followed.
- The access token is sent as `Authorization: Bearer …`. It is stored in `/etc/easywrt-notify.secret`, readable only by root, and never shown again.
- The URL is visible to anyone who can open the page. If it contains a key, treat page access accordingly.
- Removing the package keeps the settings and token. Delete `/etc/config/easywrt-notify` and `/etc/easywrt-notify.secret` to erase them.
