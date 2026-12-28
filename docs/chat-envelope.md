# Chat envelope: `x0x.msg.v1`

`x0x.msg.v1` is the shared JSON format for chat messages between x0x apps. It
covers text, replies, threads, edits and reactions.

It is an application format. `x0xd` does not read, check or change it. The
daemon carries the payload as opaque bytes, so an app may use another format.

## Where it applies

The envelope is UTF-8 JSON. It is the payload of:

- a direct message (`POST /direct/send`, field `payload`, base64)
- a message on a Space chat topic (`/publish` or `/ws`)
- the plaintext given to `POST /groups/:id/secure/encrypt`

`POST /groups/:id/send` and `POST /groups/:id/secure/send` have their own
record format. Put plain text in `body` there. Do not put an envelope inside it.

## Fields

```json
{
  "schema": "x0x.msg.v1",
  "kind": "text",
  "id": "7d1f0c0e-3f43-4a53-9d0e-0f5b1f1f6b0a",
  "parent_id": "b2a4…",
  "body": "I agree.",
  "sender_id": "hex64…",
  "sender_name": "Alice",
  "ts": 1798329600000,
  "channel": "general"
}
```

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema` | string | yes | Exactly `x0x.msg.v1` |
| `kind` | string | yes | `text`, `edit` or `reaction`. Later kinds may be added |
| `id` | string | yes | Unique message id chosen by the sender. 1 to 128 characters from `A-Z a-z 0-9 _ . : -` |
| `body` | string | yes | Plain text. For an edit, the full new text. For a reaction, the emoji |
| `ts` | number | yes | Send time in milliseconds since the Unix epoch, from the sender's clock |
| `parent_id` | string | for `reaction` | The message that this one replies to or reacts to |
| `replaces_id` | string | for `edit` | The message that this edit replaces |
| `emoji` | string | for `reaction` | The reaction, at most 16 UTF-16 code units |
| `action` | string | no | For a reaction: `add` (the default) or `remove` |
| `sender_id` | string | no | Display hint |
| `sender_name` | string | no | Display hint |
| `channel` | string | no | Channel name in a Space. The topic decides the channel if they differ |

### Sender identity

`sender_id` and `sender_name` are not proof of identity. Any sender can write
any value there. A reader must take the sender from the daemon: `sender` on a
`direct_message` frame, `origin` on a `message` frame, or `author_agent` on a
history row.

A reader must apply an edit only if the verified sender of the edit is also the
verified sender of the message that it replaces.

## Reading a payload

Use the first rule that matches:

1. **`x0x.msg.v1`:** a JSON object whose `schema` is `x0x.msg.v1`.
2. **Unversioned GUI JSON:** any other JSON object with a non-empty string in
   `text`.
3. **Other JSON object:** not a chat message. Ignore it.
4. **Plain text:** any other valid UTF-8, for example from `x0x direct send`.
   Show the text as it is. Ignore daemon protocol frames, which start with a
   prefix such as `X0X-` or `x0x-` or contain control bytes.

For `x0x.msg.v1`:

- If `kind` is missing or unknown, show `body` as text. If `body` is missing or
  empty, ignore the message.
- Ignore unknown fields.
- Escape every field before display.

## Unversioned GUI JSON

GUIs up to v0.71 sent these formats. Readers must still accept them.

| Where | Format |
|---|---|
| Space message | `{ id, text, sender_id, sender_name, timestamp, channel }` |
| Direct message | `{ text, sender_name, ts }` |
| Space edit | `{ type: "edit", msg_id, text, sender_id, timestamp }` |
| Space reaction | `{ type: "reaction", msg_id, emoji, action, sender_id, sender_name, timestamp }` |

## Embedded GUI

### Transition aliases

GUIs up to v0.71 do not know `schema` or `body`. The embedded GUI therefore
also writes the old field names. A reader that supports `x0x.msg.v1` must ignore
them. Other apps may write them so that an old GUI can show their messages.

| Alias | Same value as | Written for |
|---|---|---|
| `text` | `body` | `text`, `edit` |
| `timestamp` | `ts` | all kinds |
| `type` | `kind` | `edit`, `reaction` |
| `msg_id` | `replaces_id` (edit) or `parent_id` (reaction) | `edit`, `reaction` |
| `quote_id`, `quote_text`, `quote_name` | `parent_id`, and the text and name of the parent | inline replies |

### Thread hints

The GUI sends a thread reply on the thread's own topic, with `parent_id` set to
the first message. It adds `thread_root`, equal to `parent_id`, to separate a
thread reply from an inline reply. It adds `broadcast: true` to the copy that it
also sends to the channel. Other apps may ignore both fields.

### Display

- In a Space, an inline reply quotes the GUI's own copy of the parent. If the
  GUI has no copy, or the parent was deleted, it shows "Earlier message".
- In a direct message, a reply always shows "Earlier message".
- In a Space, edits and reactions change the target message when they arrive
  live. Channel history does not replay them.
- In a direct message, an edit is a new line marked "(edited)", and a reaction
  is a line such as "Reacted 👍".
- Delete, pin and typing events in a Space stay unversioned GUI events. They are
  not part of `x0x.msg.v1`.
