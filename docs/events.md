# Send your own security events

Any program can tell Ontagio about something that only the program itself can see: an expensive call, a leaked key, a request for another
user's data. Write **one line of JSON** into a log that is connected as "Any program". That is all: no library, no key, no network.

```json
{"ontagio": 1, "type": "call.expensive", "time": "2026-12-26T10:00:00Z", "severity": "high", "reason": "premium_number", "src_ip": "203.0.113.9"}
```

| Field | Needed | What it is |
|---|---|---|
| `ontagio` | yes | always `1`: this line is for Ontagio |
| `type` | yes | what happened, from the list below, or a type of your own such as `door.forced` |
| `time` | no | when, ISO 8601 with zone. Without it: the time of the log line |
| `severity` | no | `info`, `low`, `medium`, `high` or `critical`. It can make an alert more serious, never less |
| `reason` | no | **one short code word**, such as `premium_number`. Small letters, digits, `_` |
| `src_ip` | no | the address of the other side |
| `count` | no | how many, for `message.sent` and `ai.usage`: one line a minute with a count is enough |

**Never put names, telephone numbers, texts, passwords or keys into a line.** The agent passes on only the fields above. A type or reason that is
a sentence, or has four digits in a row, is thrown away. All other fields are ignored.

Write the line with the JSON function of your language, not by joining texts. The whole line must be the object: such text inside another line counts for nothing.

## Say at the start what you can send

Bad things are rare, so Ontagio cannot know whether a quiet rule works. Write this line once when your program starts; the page of the service
then shows those rules as active:

```json
{"ontagio": 1, "sends": ["call.expensive", "call.spam"]}
```

## Types

| Type | When to write it |
|---|---|
| `signin.refused`, `signin.accepted` | every refused / accepted sign-in, with `src_ip` |
| `access.other_user` | somebody asked for data that belongs to another user |
| `admin.added` | an account got administrator rights |
| `call.login_failed` | a refused sign-in to the call system, with `src_ip` |
| `call.expensive` | an expensive or international call that is not normal for this account |
| `call.join_denied` | somebody tried to join, or joined, a call without permission |
| `call.spam` | spam calls were detected |
| `message.sent` | messages that went out (SMS, chat, e-mail), with `count` |
| `ai.usage` | requests to the AI, with `count` |
| `ai.key_leaked` | the key of an AI provider is known to others |
| `payment.unusual` | a payment that does not look right |
| `payment.refund` | each refund |
| `data.export` | a large export or copy of data |
| `upload.dangerous` | a file of a dangerous kind was uploaded |
| `device.unknown` | a device that is not on your list tried to connect |

Any other type becomes a general alert, "Security warning from the service itself", with your severity (`medium` if there is none). `info` is only stored.
