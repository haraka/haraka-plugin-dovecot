# haraka-plugin-dovecot

[![Test][ci-img]][ci-url] [![Cover][cov-img]][cov-url] [![Qlty][qlty-img]][qlty-url]

Haraka mail plugin that validates MAIL FROM and RCPT TO addresses against Dovecot's `auth-userdb` service (the same service Postfix uses for recipient validation).

## USAGE

Add plugin name `dovecot` to haraka's `config/plugins` file.

## HOW IT WORKS

For each RCPT TO, the plugin asks Dovecot whether the address is a user. A user is accepted. Any other address is left for the other rcpt plugins, and refused unless one of them accepts it. If Dovecot fails or can't be reached, the recipient is deferred.

A relaying client's recipients aren't looked up: Haraka accepts them unless another plugin refuses one. With `check_outbound`, its MAIL FROM is looked up instead, and a sender that is a Dovecot user is marked `local_sender`, which this and other plugins (such as `queue/smtp_forward`) use. An error looking up the sender is logged, not deferred.

### LMTP delivery

With an LMTP socket set, the plugin also delivers the mail. The domain of each recipient Dovecot finds is marked for LMTP, and a relaying client's recipients are looked up for this too. Only a user Dovecot knows by the full address counts, as with the default `auth_username_format = %Lu`: with `%Ln`, `bob@gmail.com` would be the local `bob`. When every recipient's domain is marked, the plugin queues the message to Haraka's outbound, which delivers it to Dovecot's LMTP socket. A message with any other recipient is left to the other queue plugins. Whenever outbound delivers a message, including a relaying client's, the marked domains go to Dovecot by LMTP and the others to their MX.

Every recipient at a marked domain goes to Dovecot, so another plugin's recipient there that Dovecot doesn't know is bounced. If LMTP is turned off while messages for a marked domain are queued, they wait until it's set up again.

List `dovecot` before the other queue plugins in `config/plugins`. A message another plugin set `queue.wants` for is left to that plugin. Don't also enable `queue/lmtp`, which sends every domain of a message to LMTP.

## CONFIGURE

Copy `dovecot.ini` into Haraka's config directory and edit it.

- `[main] check_outbound`: look up a relaying client's sender. Default `true`.
- `[main] path`: the `auth-userdb` unix socket. Default `/var/run/dovecot/auth-userdb`.
- `[main] host` and `port`: Dovecot's `auth-userdb` TCP listener, used when `path` is not set.
- `[main] timeout`: seconds to wait for Dovecot to answer. Default `30`.
- `[main] lmtp_path`: Dovecot's LMTP unix socket, such as `/var/run/dovecot/lmtp`. Not set by default: LMTP delivery is off.
- `[main] lmtp_host` and `lmtp_port`: Dovecot's LMTP TCP listener, used when `lmtp_path` is not set. Defaults `127.0.0.1` and `24`.
- `[example.com]`: a `path`, or `host` and `port`, and an `lmtp_path`, or `lmtp_host` and `lmtp_port`, for that domain's recipients.

### Dovecot

Haraka asks Dovecot's `auth-userdb` socket, so it must be allowed to read and write it. Set `user` and `group` to the user Haraka runs as:

```
service auth {
  unix_listener auth-userdb {
    mode = 0660
    user = haraka
    group = haraka
  }
}
```

Or, for `host` and `port`, a TCP listener with the same name. It answers every user lookup, so listen on a private address only:

```
service auth {
  inet_listener auth-userdb {
    address = 127.0.0.1
    port = 8998
  }
}
```

For LMTP delivery, add `lmtp` to `protocols` and let Haraka write to the LMTP socket, which is `lmtp` in Dovecot's `base_dir`:

```
protocols = imap lmtp

service lmtp {
  unix_listener lmtp {
    mode = 0660
    user = haraka
    group = haraka
  }
}
```

Or, for `lmtp_host` and `lmtp_port`:

```
service lmtp {
  inet_listener lmtp {
    address = 127.0.0.1
    port = 24
  }
}
```

<!-- leave these buried at the bottom of the document -->

[ci-img]: https://github.com/haraka/haraka-plugin-dovecot/actions/workflows/ci.yml/badge.svg
[ci-url]: https://github.com/haraka/haraka-plugin-dovecot/actions/workflows/ci.yml
[cov-img]: https://codecov.io/github/haraka/haraka-plugin-dovecot/coverage.svg
[cov-url]: https://codecov.io/github/haraka/haraka-plugin-dovecot
[qlty-img]: https://qlty.sh/gh/haraka/projects/haraka-plugin-dovecot/maintainability.svg
[qlty-url]: https://qlty.sh/gh/haraka/projects/haraka-plugin-dovecot
