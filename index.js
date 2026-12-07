import net from 'node:net'

import { DENYSOFT, OK } from '@haraka/constants'

// a USER reply is one line of userdb fields
const MAX_LINE = 64 * 1024

export function register() {
  this.load_dovecot_ini()
  this.register_hook('rcpt', 'check_rcpt_on_dovecot')
  this.register_hook('mail', 'check_mail_on_dovecot')
}

export function load_dovecot_ini() {
  this.cfg = this.config.get(
    'dovecot.ini',
    { booleans: ['+main.check_outbound'] },
    () => this.load_dovecot_ini(),
  )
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

  let found
  try {
    found = await this.is_dovecot_user(connection, domain, rcpt.address)
  } catch (err) {
    connection.logerror(this, err.message)
    txn.results.add(this, { err: `rcpt: ${err.message}` })
    return next(DENYSOFT, 'error validating email address')
  }

  if (found) {
    txn.results.add(this, { pass: 'rcpt.found' })
    return next(OK)
  }

  // no need to DENY: unless another rcpt plugin accepts it, Haraka refuses it
  txn.results.add(this, { msg: 'rcpt.notfound' })
  next()
}

/**
 * The socket for domain: its own [domain] section, else [main].
 * @param {string} domain
 * @returns {{ path?: string, host?: string, port?: number }}
 */
export function dovecot_socket_options(domain) {
  const sources = [this.cfg[domain], this.cfg.main].filter(Boolean)
  for (const src of sources) {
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
 * Asks Dovecot's auth-userdb (auth-master protocol) whether email is a user.
 * @param {any} connection
 * @param {string} domain picks the socket
 * @param {string} email
 * @returns {Promise<boolean>}
 * @throws on a FAIL reply, a connection error, or a timeout
 */
export function is_dovecot_user(connection, domain, email) {
  // a TAB or newline would add fields or requests to the USER line
  if (/[\t\r\n]/.test(email)) return Promise.resolve(false)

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

        const [reply, id] = line.split('\t')
        if (id !== '1') continue
        switch (reply) {
          case 'USER':
            return settle(resolve, true)
          case 'NOTFOUND':
            return settle(resolve, false)
          case 'FAIL':
            return settle(reject, new Error(`Dovecot auth-userdb: ${line}`))
        }
      }
    })
  })
}
