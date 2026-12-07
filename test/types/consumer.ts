import * as dovecot from 'haraka-plugin-dovecot'

const hooks: Array<(...args: any[]) => unknown> = [
  dovecot.register,
  dovecot.check_mail_on_dovecot,
  dovecot.check_rcpt_on_dovecot,
]

const found: Promise<boolean> = dovecot.is_dovecot_user.call(
  {},
  {},
  'example.com',
  'user@example.com',
)

const socket: { path?: string; host?: string; port?: number } =
  dovecot.dovecot_socket_options.call({}, 'example.com')

// @ts-expect-error the address is a string
dovecot.is_dovecot_user.call({}, {}, 'example.com', 42)

export { hooks, found, socket }
