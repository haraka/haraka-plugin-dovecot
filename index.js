import net from 'node:net'

import { DENYSOFT, OK } from '@haraka/constants'

// a USER reply is one line of userdb fields
const MAX_LINE = 64 * 1024

export function register() {
  this.load_dovecot_ini()
  this.register_hook('rcpt', 'check_rcpt_on_dovecot')
  this.register_hook('mail', 'check_mail_on_dovecot')
  this.register_hook('queue', 'queue_to_lmtp')
  this.register_hook('route', 'lmtp_route')
  this.register_hook('get_mx', 'lmtp_mx')
}

export function load_dovecot_ini() {
  this.cfg = this.config.get(
    'dovecot.ini',
    { booleans: ['+main.check_outbound'] },
    () => this.load_dovecot_ini(),
  )
  for (const [name, section] of Object.entries(this.cfg)) {
    if (section?.lmtp_port !== undefined && !valid_port(section.lmtp_port)) {
      this.logerror(`[${name}] lmtp_port=${section.lmtp_port} is not a port`)
    }
  }
}

/**
 * @param {unknown} value
 * @returns {boolean}
 */
function valid_port(value) {
  const port = Number(value)
  return Number.isInteger(port) && port > 0 && port < 65536
}

/**
 * With check_outbound, a relaying client's sender is looked up, and a user
 * is marked as notes.local_sender for this and other plugins.
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 * @param {[{ address?: string, host?: string | null } | undefined, ...any[]]} params
 */
export async function check_mail_on_dovecot(next, connection, params) {
  if (!this.cfg.main.check_outbound || !connection.relaying) return next()

  const txn = connection.transaction
  const addr = params?.[0]
  if (!txn || !addr) return next()

  if (!addr.address) {
    txn.results.add(this, { skip: 'mail_from.null', emit: true })
    return next()
  }
  const domain = addr.host?.toLowerCase()
  if (!domain) {
    txn.results.add(this, { skip: 'mail_from.no_domain', emit: true })
    return next()
  }

  let found
  try {
    found = await this.is_dovecot_user(connection, domain, addr.address)
  } catch (err) {
    // Haraka accepts a relaying client's recipients anyway: don't defer
    connection.logerror(this, err.message)
    txn.results.add(this, { err: `mail_from: ${err.message}` })
    return next()
  }

  if (!found) {
    txn.results.add(this, { msg: 'mail_from.notfound' })
    return next()
  }

  txn.results.add(this, { pass: 'mail_from.found' })
  txn.notes.local_sender = true
  next()
}

/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 * @param {[{ address?: string, host?: string | null } | undefined, ...any[]]} params
 */
export async function check_rcpt_on_dovecot(next, connection, params) {
  const txn = connection.transaction
  const rcpt = params?.[0]
  if (!txn || !rcpt) return next()

  const domain = rcpt.host?.toLowerCase()
  if (!domain || !rcpt.address) return next()

  // Haraka accepts a relaying client's recipients when no plugin decides
  if (connection.relaying) {
    if (txn.notes.local_sender) {
      txn.results.add(this, { pass: 'relaying local_sender' })
      return next(OK)
    }
    txn.results.add(this, { skip: 'rcpt.relaying' })
    return next()
  }

  let user
  try {
    user = await this.dovecot_user(connection, domain, rcpt.address)
  } catch (err) {
    connection.logerror(this, err.message)
    txn.results.add(this, { err: `rcpt: ${err.message}` })
    return next(DENYSOFT, 'error validating email address')
  }

  if (user !== undefined) {
    txn.results.add(this, { pass: 'rcpt.found' })
    this.mark_lmtp(txn, domain, rcpt.address, user)
    return next(OK)
  }

  // no need to DENY: unless another rcpt plugin accepts it, Haraka refuses it
  txn.results.add(this, { msg: 'rcpt.notfound' })
  next()
}

/**
 * @param {string} domain
 * @returns {Record<string, any>[]} domain's own section, if any, then [main]
 */
export function config_sections(domain) {
  const own = Object.hasOwn(this.cfg, domain) ? this.cfg[domain] : undefined
  return [own, this.cfg.main].filter(Boolean)
}

/**
 * The auth-userdb socket for domain: its own [domain] section, else [main].
 * @param {string} domain
 * @returns {{ path?: string, host?: string, port?: number }}
 */
export function dovecot_socket_options(domain) {
  for (const src of this.config_sections(domain)) {
    if (src.path) return { path: src.path }
    if (src.host || src.port) {
      const opts = {}
      if (src.host) opts.host = src.host
      if (src.port) opts.port = src.port
      return opts
    }
  }
  return {}
}

/**
 * Dovecot's LMTP socket for domain: its own [domain] section, else [main].
 * @param {string} domain
 * @returns {{ path: string } | { host: string, port: number } | undefined} undefined when LMTP isn't set up
 */
export function lmtp_options(domain) {
  for (const src of this.config_sections(domain)) {
    if (src.lmtp_path) return { path: src.lmtp_path }
    if (src.lmtp_host || src.lmtp_port) {
      if (src.lmtp_port !== undefined && !valid_port(src.lmtp_port)) return
      return {
        host: src.lmtp_host || '127.0.0.1',
        port: src.lmtp_port === undefined ? 24 : Number(src.lmtp_port),
      }
    }
  }
}

/**
 * Marks domain for LMTP when Dovecot knows the user by the full address.
 * With an auth_username_format such as %Ln, bob@gmail.com would be the
 * local bob, and gmail.com mail would be delivered here.
 * @param {any} txn
 * @param {string} domain
 * @param {string} email
 * @param {string} user the user name in Dovecot's reply
 */
export function mark_lmtp(txn, domain, email, user) {
  if (!this.lmtp_options(domain)) return
  if (!is_full_address(user, email)) {
    txn.results.add(this, { msg: `lmtp: Dovecot knows ${email} as ${user}` })
    return
  }
  this.deliver_by_lmtp(txn, domain)
}

/**
 * @param {string} user the user name in Dovecot's reply
 * @param {string} email
 * @returns {boolean}
 */
function is_full_address(user, email) {
  return user.toLowerCase() === email.toLowerCase()
}

/**
 * Marks domain's recipients for delivery to Dovecot by LMTP.
 * @param {any} txn
 * @param {string} domain
 */
export function deliver_by_lmtp(txn, domain) {
  // notes are saved in the outbound queue file, so this is a plain array
  txn.notes.dovecot_lmtp ??= []
  if (!txn.notes.dovecot_lmtp.includes(domain)) {
    txn.notes.dovecot_lmtp.push(domain)
  }
}

/**
 * Queues a message with a Dovecot user as a recipient to outbound, which
 * asks lmtp_mx where to deliver each domain. A message another plugin set
 * queue.wants for is left to that plugin.
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 */
export function queue_to_lmtp(next, connection) {
  const txn = connection?.transaction
  if (!txn?.notes.dovecot_lmtp?.length) return next()
  if (txn.notes.get('queue.wants')) return next()

  this.outbound ??= this.haraka_require('outbound')
  this.outbound.send_trans_email(txn, next)
}

/**
 * Routes a domain with a Dovecot user to its LMTP socket, and lets other
 * domains fall through to an MX lookup. A domain not marked at RCPT, such
 * as a relaying client's or an alias target's added at DATA, is looked up.
 * Asked on every delivery attempt, before get_mx, on a Haraka with the
 * outbound route hook.
 * @param {(code?: number, changes?: object | string) => void} next
 * @param {any} hmail
 * @param {{ domain: string }} route
 */
export function lmtp_route(next, hmail, route) {
  this.find_lmtp(
    (code, value) =>
      code === OK ? next(OK, { relay: value }) : next(code, value),
    hmail,
    route.domain,
  )
}

/**
 * lmtp_route, for a Haraka without the outbound route hook.
 * @param {(code?: number, mx?: object | string) => void} next
 * @param {any} hmail
 * @param {string} domain
 */
export function lmtp_mx(next, hmail, domain) {
  if (hmail?.route) return next() // lmtp_route already answered
  return this.find_lmtp(next, hmail, domain)
}

/**
 * @param {(code?: number, mx?: object | string) => void} next
 * @param {any} hmail
 * @param {string} domain
 */
export async function find_lmtp(next, hmail, domain) {
  const name = domain?.toLowerCase()
  const todo = hmail?.todo
  if (!name || !todo) return next()

  const marked = todo.notes?.dovecot_lmtp?.includes(name)
  const options = this.lmtp_options(name)
  if (!options) {
    // An MX lookup would find this host: wait for LMTP to be set up again
    if (marked) return next(DENYSOFT, `LMTP for ${name} is not set up`)
    return next()
  }

  if (!marked) {
    try {
      if (!(await this.has_dovecot_user(hmail, name, todo.rcpt_to))) {
        return next()
      }
    } catch (err) {
      // An MX lookup may find this host: retry once Dovecot answers
      hmail.logerror(this, err.message)
      return next(DENYSOFT, `Dovecot lookup for ${name} failed`)
    }
  }

  const mx = { using_lmtp: true, priority: 0, exchange: '127.0.0.1', port: 24 }
  if ('path' in options) mx.path = options.path
  else Object.assign(mx, { exchange: options.host, port: options.port })
  next(OK, mx)
}

/**
 * @param {any} logger the hmail, for its log methods
 * @param {string} domain
 * @param {{ address: string }[]} rcpts
 * @returns {Promise<boolean>} whether Dovecot knows a recipient by its full address
 * @throws as dovecot_user does
 */
export async function has_dovecot_user(logger, domain, rcpts) {
  for (const { address } of rcpts ?? []) {
    const user = await this.dovecot_user(logger, domain, address)
    if (user !== undefined && is_full_address(user, address)) return true
  }
  return false
}

/**
 * Asks Dovecot's auth-userdb whether email is a user.
 * @param {any} connection
 * @param {string} domain picks the socket
 * @param {string} email
 * @returns {Promise<boolean>}
 * @throws on a FAIL reply, a connection error, or a timeout
 */
export async function is_dovecot_user(connection, domain, email) {
  return (await this.dovecot_user(connection, domain, email)) !== undefined
}

/**
 * Asks Dovecot's auth-userdb (auth-master protocol) for email's user.
 * @param {any} connection
 * @param {string} domain picks the socket
 * @param {string} email
 * @returns {Promise<string | undefined>} the user name Dovecot replies with, or undefined when email isn't a user
 * @throws on a FAIL reply, a connection error, or a timeout
 */
export function dovecot_user(connection, domain, email) {
  // a TAB or newline would add fields or requests to the USER line
  if (/[\t\r\n]/.test(email)) return Promise.resolve(undefined)

  const options = this.dovecot_socket_options(domain)
  const seconds = Number(this.cfg.main.timeout)
  const timeout = (seconds > 0 ? seconds : 30) * 1000
  connection.logdebug(this, `checking ${email}`)

  return new Promise((resolve, reject) => {
    const socket = net.connect(options)
    socket.setEncoding('utf8')
    const settle = (fn, value) => {
      socket.destroy()
      fn(value)
    }

    socket.setTimeout(timeout, () => {
      settle(
        reject,
        new Error(`Dovecot auth-userdb timeout after ${timeout}ms`),
      )
    })
    socket.on('error', (err) => settle(reject, err))
    socket.on('close', () => {
      settle(reject, new Error('Dovecot auth-userdb closed without a reply'))
    })

    socket.on('connect', () => {
      connection.logprotocol(this, `connect to Dovecot auth-userdb`)
      socket.write(`VERSION\t1\t0\nUSER\t1\t${email}\tservice=smtp\n`)
    })

    // Dovecot greets with VERSION and SPID lines; only a reply to request 1 counts
    let buffer = ''
    socket.on('data', (chunk) => {
      buffer += chunk
      if (buffer.length > MAX_LINE) {
        return settle(reject, new Error('Dovecot auth-userdb line too long'))
      }
      let nl
      while ((nl = buffer.indexOf('\n')) !== -1) {
        const line = buffer.slice(0, nl)
        buffer = buffer.slice(nl + 1)
        connection.logprotocol(this, `< ${line}`)

        const [reply, id, user = ''] = line.split('\t')
        if (id !== '1') continue
        switch (reply) {
          case 'USER':
            return settle(resolve, user)
          case 'NOTFOUND':
            return settle(resolve, undefined)
          case 'FAIL':
            return settle(reject, new Error(`Dovecot auth-userdb: ${line}`))
        }
      }
    })
  })
}
