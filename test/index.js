import assert from 'node:assert/strict'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'node:test'

import { DENYSOFT, OK } from '@haraka/constants'
import { callHook, makeConnection, makePlugin } from '@haraka/test-fixtures'

let plugin, connection, servers

// A fake Dovecot auth-userdb: it greets as Dovecot 2.3 and 2.4 do, with
// VERSION and SPID, then calls reply(sock, line) for the first USER line.
function fakeDovecot(reply, { greeting = 'VERSION\t1\t3\nSPID\t4242\n' } = {}) {
  const server = net.createServer((sock) => {
    sock.on('error', () => {})
    server.received = ''
    if (greeting) sock.write(greeting)
    sock.on('data', (chunk) => {
      server.received += chunk
      const user = server.received.split('\n').find((l) => l.startsWith('USER'))
      if (user && !sock.answered) {
        sock.answered = true
        reply(sock, user)
      }
    })
  })
  servers.push(server)
  return server
}

const listenTcp = (server) =>
  new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port))
  })

async function useTcp(reply, opts) {
  const port = await listenTcp(fakeDovecot(reply, opts))
  plugin.cfg = { main: { host: '127.0.0.1', port, check_outbound: true } }
  return servers.at(-1)
}

const answer = (line) => (sock) => sock.write(line)

const lookup = (email = 'user@example.com', domain = 'example.com') =>
  plugin.is_dovecot_user(connection, domain, email)

beforeEach(() => {
  plugin = makePlugin('dovecot', { register: false })
  connection = makeConnection({ withTxn: true })
  servers = []
})

afterEach(() => {
  for (const s of servers) s.close()
})

describe('register', () => {
  it('loads dovecot.ini and hooks mail and rcpt', () => {
    plugin.register()
    assert.equal(plugin.cfg.main.check_outbound, true)
    assert.deepEqual(plugin.hooks, {
      rcpt: ['check_rcpt_on_dovecot'],
      mail: ['check_mail_on_dovecot'],
    })
  })
})

describe('is_dovecot_user', () => {
  it('sends the auth-master handshake and a USER request', async () => {
    const server = await useTcp(answer('USER\t1\tuser@example.com\n'))
    await lookup()
    assert.equal(
      server.received,
      'VERSION\t1\t0\nUSER\t1\tuser@example.com\tservice=smtp\n',
    )
  })

  it('a USER reply is a user, after the VERSION and SPID greeting', async () => {
    await useTcp(answer('USER\t1\tuser@example.com\tuid=1000\n'))
    assert.equal(await lookup(), true)
  })

  it('a NOTFOUND reply is not a user', async () => {
    await useTcp(answer('NOTFOUND\t1\n'))
    assert.equal(await lookup(), false)
  })

  it('rejects on a FAIL reply', async () => {
    await useTcp(answer('FAIL\t1\treason=db down\n'))
    await assert.rejects(
      lookup(),
      /Dovecot auth-userdb: FAIL\t1\treason=db down/,
    )
  })

  it('ignores an SPID of 1, as Dovecot running as PID 1 sends', async () => {
    await useTcp(answer('NOTFOUND\t1\n'), {
      greeting: 'VERSION\t1\t3\nSPID\t1\n',
    })
    assert.equal(await lookup(), false)
  })

  it('reassembles a reply split across chunks', async () => {
    await useTcp((sock) => {
      sock.write('US')
      setTimeout(() => sock.write('ER\t1\tuser@example.com\n'), 10)
    })
    assert.equal(await lookup(), true)
  })

  it('rejects when Dovecot closes without a reply', async () => {
    await useTcp((sock) => sock.end())
    await assert.rejects(lookup(), /closed without a reply/)
  })

  it('rejects when Dovecot never answers', async () => {
    await useTcp(() => {})
    plugin.cfg.main.timeout = 0.05
    await assert.rejects(lookup(), /timeout after 50ms/)
  })

  it('a timeout that is not positive is 30 seconds', async () => {
    await useTcp(answer('NOTFOUND\t1\n'))
    plugin.cfg.main.timeout = -5
    assert.equal(await lookup(), false)
  })

  it('rejects a line that never ends', async () => {
    await useTcp((sock) => sock.write('x'.repeat(70 * 1024)))
    await assert.rejects(lookup(), /line too long/)
  })

  it('rejects when the connection is refused', async () => {
    const server = net.createServer()
    const port = await listenTcp(server)
    await new Promise((resolve) => server.close(resolve))
    plugin.cfg = { main: { host: '127.0.0.1', port } }
    await assert.rejects(lookup(), { code: 'ECONNREFUSED' })
  })

  it('an address with a TAB or newline is not a user, and is not sent', async () => {
    const server = await useTcp(answer('USER\t1\tx\n'))
    for (const email of [
      'a\tmaster=x@example.com',
      'a\nUSER\t2\tb@example.com',
    ]) {
      assert.equal(await lookup(email), false)
    }
    assert.equal(server.received, undefined)
  })

  it(
    'connects to a unix socket',
    { skip: process.platform === 'win32' },
    async () => {
      const sock = path.join(os.tmpdir(), `dovecot-test-${process.pid}.sock`)
      const server = fakeDovecot(answer('USER\t1\tuser@example.com\n'))
      await new Promise((resolve) => server.listen(sock, resolve))
      plugin.cfg = { main: { path: sock } }
      assert.equal(await lookup(), true)
    },
  )
})

describe('dovecot_socket_options', () => {
  it('a [domain] section overrides [main]', () => {
    plugin.cfg = {
      main: { path: '/var/run/dovecot/auth-userdb' },
      'example.com': { host: '192.0.2.5', port: 8998 },
    }
    assert.deepEqual(plugin.dovecot_socket_options('example.com'), {
      host: '192.0.2.5',
      port: 8998,
    })
    assert.deepEqual(plugin.dovecot_socket_options('example.net'), {
      path: '/var/run/dovecot/auth-userdb',
    })
  })

  it('a path wins over a host and port', () => {
    plugin.cfg = { main: { path: '/run/a', host: '192.0.2.5', port: 1 } }
    assert.deepEqual(plugin.dovecot_socket_options('example.com'), {
      path: '/run/a',
    })
  })
})

const run = (hook, params) => callHook(plugin, hook, connection, params)

const addr = (address = 'user@example.com') => [
  { address, host: address.split('@')[1] },
]

describe('check_mail_on_dovecot', () => {
  beforeEach(() => {
    plugin.cfg = { main: { check_outbound: true } }
    connection.relaying = true
  })

  it('skips when check_outbound is off', async () => {
    plugin.cfg.main.check_outbound = false
    plugin.is_dovecot_user = () => assert.fail('looked up')
    assert.deepEqual(await run('check_mail_on_dovecot', addr()), {
      rc: undefined,
      msg: undefined,
    })
  })

  it('skips a client that is not relaying', async () => {
    connection.relaying = false
    plugin.is_dovecot_user = () => assert.fail('looked up')
    const { rc } = await run('check_mail_on_dovecot', addr())
    assert.equal(rc, undefined)
  })

  it('skips the null sender', async () => {
    const { rc } = await run('check_mail_on_dovecot', [
      { address: '', host: null },
    ])
    assert.equal(rc, undefined)
    assert.ok(
      connection.transaction.results.has('dovecot', 'skip', 'mail_from.null'),
    )
  })

  it('marks a local sender', async () => {
    plugin.is_dovecot_user = async () => true
    const { rc } = await run('check_mail_on_dovecot', addr())
    assert.equal(rc, undefined)
    assert.equal(connection.transaction.notes.local_sender, true)
  })

  it('passes a sender that is not local', async () => {
    plugin.is_dovecot_user = async () => false
    const { rc } = await run('check_mail_on_dovecot', addr())
    assert.equal(rc, undefined)
    assert.equal(connection.transaction.notes.local_sender, undefined)
  })

  it('continues on an error, and records it', async () => {
    plugin.is_dovecot_user = async () => {
      throw new Error('connect ENOENT /var/run/dovecot/auth-userdb')
    }
    const { rc } = await run('check_mail_on_dovecot', addr())
    assert.equal(rc, undefined)
    assert.match(
      connection.transaction.results.get('dovecot').err.join(),
      /ENOENT/,
    )
  })

  it('records a sender without a domain', async () => {
    const { rc } = await run('check_mail_on_dovecot', [
      { address: 'postmaster', host: null },
    ])
    assert.equal(rc, undefined)
    assert.ok(
      connection.transaction.results.has(
        'dovecot',
        'skip',
        'mail_from.no_domain',
      ),
    )
  })
})

describe('check_rcpt_on_dovecot', () => {
  beforeEach(() => {
    plugin.cfg = { main: {} }
  })

  it('accepts a user', async () => {
    plugin.is_dovecot_user = async () => true
    const { rc } = await run('check_rcpt_on_dovecot', addr())
    assert.equal(rc, OK)
    assert.ok(
      connection.transaction.results.has('dovecot', 'pass', 'rcpt.found'),
    )
  })

  it('leaves the decision to other plugins for an unknown user', async () => {
    plugin.is_dovecot_user = async () => false
    const { rc } = await run('check_rcpt_on_dovecot', addr())
    assert.equal(rc, undefined)
    assert.ok(
      connection.transaction.results.has('dovecot', 'msg', 'rcpt.notfound'),
    )
  })

  it('accepts any recipient from a relaying local sender, without a lookup', async () => {
    connection.relaying = true
    connection.transaction.notes.local_sender = true
    plugin.is_dovecot_user = () => assert.fail('looked up')
    const { rc } = await run('check_rcpt_on_dovecot', addr('x@remote.example'))
    assert.equal(rc, OK)
  })

  it('leaves a relaying client to Haraka, without a lookup', async () => {
    connection.relaying = true
    plugin.is_dovecot_user = () => assert.fail('looked up')
    const { rc } = await run('check_rcpt_on_dovecot', addr('x@remote.example'))
    assert.equal(rc, undefined)
    assert.ok(
      connection.transaction.results.has('dovecot', 'skip', 'rcpt.relaying'),
    )
  })

  it('defers on an error, without its details', async () => {
    plugin.is_dovecot_user = async () => {
      throw new Error('connect ENOENT /var/run/dovecot/auth-userdb')
    }
    assert.deepEqual(await run('check_rcpt_on_dovecot', addr()), {
      rc: DENYSOFT,
      msg: 'error validating email address',
    })
  })

  for (const [why, params] of [
    ['no params', undefined],
    ['no host', [{ address: 'user' }]],
  ]) {
    it(`passes with ${why}`, async () => {
      const { rc } = await run('check_rcpt_on_dovecot', params)
      assert.equal(rc, undefined)
    })
  }

  it('passes without a transaction', async () => {
    connection.transaction = null
    const { rc } = await run('check_rcpt_on_dovecot', addr())
    assert.equal(rc, undefined)
  })
})

describe('end to end', () => {
  it('a recipient Dovecot knows is accepted', async () => {
    await useTcp(answer('USER\t1\tuser@example.com\n'))
    const { rc } = await run('check_rcpt_on_dovecot', addr())
    assert.equal(rc, OK)
  })
})
