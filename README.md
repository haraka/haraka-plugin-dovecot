# haraka-plugin-dovecot

[![Test][ci-img]][ci-url] [![Cover][cov-img]][cov-url] [![Qlty][qlty-img]][qlty-url]

Haraka mail plugin that validates MAIL FROM and RCPT TO addresses against Dovecot's `auth-userdb` service (the same service Postfix uses for recipient validation).

## USAGE

Add plugin name `dovecot` to haraka's `config/plugins` file.

## HOW IT WORKS

For each RCPT TO, the plugin asks Dovecot whether the address is a user. A user is accepted. Any other address is left for the other rcpt plugins, and refused unless one of them accepts it. If Dovecot fails or can't be reached, the recipient is deferred.

A relaying client's recipients aren't looked up: Haraka accepts them unless another plugin refuses one. With `check_outbound`, its MAIL FROM is looked up instead, and a sender that is a Dovecot user is marked `local_sender`, which this and other plugins (such as `queue/smtp_forward`) use. An error looking up the sender is logged, not deferred.

### LMTP delivery

With an LMTP socket set, the plugin also delivers the mail. A message with a recipient Dovecot finds is queued to Haraka's outbound, as a relaying client's message is by default. Outbound delivers each domain on its own, and asks the plugin where: a domain with a Dovecot user goes to Dovecot's LMTP socket, and any other to its MX. So a message can mix local recipients, at any number of domains, with remote ones, such as alias targets that forward. The plugin answers outbound's `route` hook, on a Haraka that has one, and its `get_mx` hook on older versions.

A domain has a Dovecot user when Dovecot found one of its recipients at RCPT, or finds one when outbound asks. Only a user Dovecot knows by the full address counts, as with the default `auth_username_format = %Lu`: with `%Ln`, `bob@gmail.com` would be the local `bob`. If Dovecot can't be asked, or LMTP is turned off while messages for a local domain are queued, delivery is retried later, since an MX lookup would find this host.

Every recipient at a domain with a Dovecot user goes to Dovecot, so another plugin's recipient there that Dovecot doesn't know is bounced.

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
