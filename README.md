# haraka-plugin-dovecot

[![Test][ci-img]][ci-url] [![Cover][cov-img]][cov-url] [![Qlty][qlty-img]][qlty-url]

Haraka mail plugin that validates MAIL FROM and RCPT TO addresses against Dovecot's `auth-userdb` service (the same service Postfix uses for recipient validation).

## USAGE

Add plugin name `dovecot` to haraka's `config/plugins` file.

## HOW IT WORKS

For each RCPT TO, the plugin asks Dovecot whether the address is a user. A user is accepted. Any other address is left for the other rcpt plugins, and refused unless one of them accepts it. If Dovecot fails or can't be reached, the recipient is deferred.

A relaying client's recipients aren't looked up: Haraka accepts them unless another plugin refuses one. With `check_outbound`, its MAIL FROM is looked up instead, and a sender that is a Dovecot user is marked `local_sender`, which this and other plugins (such as `queue/smtp_forward`) use. An error looking up the sender is logged, not deferred.

## CONFIGURE

Copy `dovecot.ini` into Haraka's config directory and edit it.

- `[main] check_outbound`: look up a relaying client's sender. Default `true`.
- `[main] path`: the `auth-userdb` unix socket. Default `/var/run/dovecot/auth-userdb`.
- `[main] host` and `port`: Dovecot's `auth-userdb` TCP listener, used when `path` is not set.
- `[main] timeout`: seconds to wait for Dovecot to answer. Default `30`.
- `[example.com]`: a `path`, or `host` and `port`, for that domain's recipients.

The socket is Dovecot's `service auth { unix_listener auth-userdb }`, which Haraka must be allowed to read and write.

<!-- leave these buried at the bottom of the document -->

[ci-img]: https://github.com/haraka/haraka-plugin-dovecot/actions/workflows/ci.yml/badge.svg
[ci-url]: https://github.com/haraka/haraka-plugin-dovecot/actions/workflows/ci.yml
[cov-img]: https://codecov.io/github/haraka/haraka-plugin-dovecot/coverage.svg
[cov-url]: https://codecov.io/github/haraka/haraka-plugin-dovecot
[qlty-img]: https://qlty.sh/gh/haraka/projects/haraka-plugin-dovecot/maintainability.svg
[qlty-url]: https://qlty.sh/gh/haraka/projects/haraka-plugin-dovecot
