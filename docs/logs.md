# Which logs the agent understands

You choose the kind of a log in Ontagio. The agent looks at each line, keeps at most one fact, and forgets the line.

| Kind | For | What it finds |
|---|---|---|
| Sign-ins to the machine | SSH; on Windows also the refused sign-ins to Windows itself | refused and accepted sign-ins, with the address |
| Web server | the access log of nginx, Apache (common or combined form); the JSON logs of Caddy and Traefik | status 401 and 403: refused sign-in, with the address. 5xx: error |
| Asterisk | `messages`, `full`, or the `security` log | refused SIP registrations, with the address |
| Any program | text, or one JSON object per line | refused sign-ins, errors, something that does not start |

## The kind "any program"

It works best with one JSON object per line. These fields are looked at, all others are ignored:

- the event: `event`, `event_type`, `type`, `action`, `msg`, `message` … A text such as `login_failed`, `auth.rejected` or `invalid password` is a refused sign-in
- the address: `src_ip`, `ip`, `client_ip`, `remote_ip`, `remote_addr` …
- the level: `level`, `severity`. `error`, `critical`, `fatal` (or 50 and 60) is an error of the service

From free text no address is taken: whoever signs in could write a false one there.

If your program uses other words for a refused sign-in, add them to that log in `agent.json`, and restart the agent:

```json
{"file": "/var/log/shop/app.log", "parser": "app", "service": "shop", "refused": ["zugang verweigert"]}
```

## Where a log can be

A file (rotation is followed), a Docker container by its name, or on Linux the journal of a systemd unit. On Linux the log of a container
is read from the file that Docker writes; this needs the log driver `json-file` (the usual one).
