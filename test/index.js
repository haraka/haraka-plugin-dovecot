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
  it('loads dovecot.ini and registers its hooks', () => {
    plugin.register()
    assert.equal(plugin.cfg.main.check_outbound, true)
    assert.equal(plugin.lmtp_options('example.com'), undefined)
    assert.deepEqual(plugin.hooks, {
      rcpt: ['check_rcpt_on_dovecot'],
      mail: ['check_mail_on_dovecot'],
      queue: ['queue_to_lmtp'],
      route: ['lmtp_route'],
      get_mx: ['lmtp_mx'],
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

  it('dovecot_user resolves the user name in the reply', async () => {
    await useTcp(answer('USER\t1\tUser@Example.com\tuid=1000\n'))
    assert.equal(
      await plugin.dovecot_user(connection, 'example.com', 'user@example.com'),
      'User@Example.com',
    )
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

  it('ignores a section named for an Object property', () => {
    plugin.cfg = { main: { path: '/run/a' } }
    assert.deepEqual(plugin.dovecot_socket_options('constructor'), {
      path: '/run/a',
    })
  })
})

describe('lmtp_options', () => {
  it('is undefined when LMTP is not set up', () => {
    plugin.cfg = { main: { path: '/run/auth-userdb' } }
    assert.equal(plugin.lmtp_options('example.com'), undefined)
  })

  it('a path wins over a host and port', () => {
    plugin.cfg = { main: { lmtp_path: '/run/lmtp', lmtp_host: '192.0.2.5' } }
    assert.deepEqual(plugin.lmtp_options('example.com'), { path: '/run/lmtp' })
  })

  it('a host defaults to port 24, and a port to 127.0.0.1', () => {
    plugin.cfg = {
      main: { lmtp_host: '192.0.2.5' },
      'example.net': { lmtp_port: '2424' },
    }
    assert.deepEqual(plugin.lmtp_options('example.com'), {
      host: '192.0.2.5',
      port: 24,
    })
    assert.deepEqual(plugin.lmtp_options('example.net'), {
      host: '127.0.0.1',
      port: 2424,
    })
  })

  it('a port that is not a port turns LMTP off, and is logged', () => {
    for (const lmtp_port of ['24x', '0', '65536', '2.5']) {
      plugin.cfg = { main: { lmtp_port } }
      assert.equal(plugin.lmtp_options('example.com'), undefined, lmtp_port)
    }
    const logged = []
    plugin.logerror = (msg) => logged.push(msg)
    plugin.config.get = () => ({ main: { lmtp_port: '24x' } })
    plugin.load_dovecot_ini()
    assert.deepEqual(logged, ['[main] lmtp_port=24x is not a port'])
  })

  it('is set up for one domain only', () => {
    plugin.cfg = { main: {}, 'example.com': { lmtp_path: '/run/lmtp' } }
    assert.deepEqual(plugin.lmtp_options('example.com'), { path: '/run/lmtp' })
    assert.equal(plugin.lmtp_options('example.net'), undefined)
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
    plugin.dovecot_user = () => assert.fail('looked up')
    assert.deepEqual(await run('check_mail_on_dovecot', addr()), {
      rc: undefined,
      msg: undefined,
    })
  })

  it('skips a client that is not relaying', async () => {
    connection.relaying = false
    plugin.dovecot_user = () => assert.fail('looked up')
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
    plugin.dovecot_user = async (c, d, email) => email
    const { rc } = await run('check_mail_on_dovecot', addr())
    assert.equal(rc, undefined)
    assert.equal(connection.transaction.notes.local_sender, true)
  })

  it('passes a sender that is not local', async () => {
    plugin.dovecot_user = async () => undefined
    const { rc } = await run('check_mail_on_dovecot', addr())
    assert.equal(rc, undefined)
    assert.equal(connection.transaction.notes.local_sender, undefined)
  })

  it('continues on an error, and records it', async () => {
    plugin.dovecot_user = async () => {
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
    plugin.dovecot_user = async (c, d, email) => email
    const { rc } = await run('check_rcpt_on_dovecot', addr())
    assert.equal(rc, OK)
    assert.ok(
      connection.transaction.results.has('dovecot', 'pass', 'rcpt.found'),
    )
  })

  it('leaves the decision to other plugins for an unknown user', async () => {
    plugin.dovecot_user = async () => undefined
    const { rc } = await run('check_rcpt_on_dovecot', addr())
    assert.equal(rc, undefined)
    assert.ok(
      connection.transaction.results.has('dovecot', 'msg', 'rcpt.notfound'),
    )
  })

  it('accepts any recipient from a relaying local sender, without a lookup', async () => {
    connection.relaying = true
    connection.transaction.notes.local_sender = true
    plugin.dovecot_user = () => assert.fail('looked up')
    const { rc } = await run('check_rcpt_on_dovecot', addr('x@remote.example'))
    assert.equal(rc, OK)
  })

  it('leaves a relaying client to Haraka, without a lookup', async () => {
    connection.relaying = true
    plugin.dovecot_user = () => assert.fail('looked up')
    const { rc } = await run('check_rcpt_on_dovecot', addr('x@remote.example'))
    assert.equal(rc, undefined)
    assert.ok(
      connection.transaction.results.has('dovecot', 'skip', 'rcpt.relaying'),
    )
  })

  it('defers on an error, without its details', async () => {
    plugin.dovecot_user = async () => {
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

describe('LMTP delivery', () => {
  const notes = () => connection.transaction.notes

  beforeEach(() => {
    plugin.cfg = { main: { lmtp_path: '/run/dovecot/lmtp' } }
    plugin.dovecot_user = async (c, d, email) => email
  })

  it('marks the domain of each recipient Dovecot finds, once', async () => {
    await run('check_rcpt_on_dovecot', addr('a@Example.com'))
    await run('check_rcpt_on_dovecot', addr('b@example.com'))
    await run('check_rcpt_on_dovecot', addr('c@example.net'))
    assert.deepEqual(notes().dovecot_lmtp, ['example.com', 'example.net'])
    assert.equal(notes().get('queue.wants'), undefined)
  })

  it('marks nothing when Dovecot knows the user by another name', async () => {
    plugin.dovecot_user = async (c, d, email) => email.split('@')[0]
    const { rc } = await run('check_rcpt_on_dovecot', addr('bob@gmail.com'))
    assert.equal(rc, OK)
    assert.equal(notes().dovecot_lmtp, undefined)
    assert.ok(
      connection.transaction.results.has(
        'dovecot',
        'msg',
        'lmtp: Dovecot knows bob@gmail.com as bob',
      ),
    )
  })

  it('marks nothing when LMTP is not set up', async () => {
    plugin.cfg = { main: {} }
    await run('check_rcpt_on_dovecot', addr())
    assert.equal(notes().dovecot_lmtp, undefined)
  })

  it('marks nothing for a recipient Dovecot does not find', async () => {
    plugin.dovecot_user = async () => undefined
    await run('check_rcpt_on_dovecot', addr())
    assert.equal(notes().dovecot_lmtp, undefined)
  })

  it("does not look up a relaying client's recipient at RCPT", async () => {
    connection.relaying = true
    plugin.dovecot_user = () => assert.fail('looked up')
    await run('check_rcpt_on_dovecot', addr())
    assert.equal(notes().dovecot_lmtp, undefined)
  })

  describe('queue_to_lmtp', () => {
    let queued
    beforeEach(() => {
      queued = undefined
      plugin.outbound = {
        send_trans_email(txn, next) {
          queued = txn
          next(OK, 'Message Queued')
        },
      }
    })

    const accept = async (...emails) => {
      for (const email of emails) {
        const [rcpt] = addr(email)
        if ((await run('check_rcpt_on_dovecot', [rcpt])).rc === OK) {
          connection.transaction.rcpt_to.push(rcpt)
        }
      }
    }

    it('hands a message for Dovecot users to outbound', async () => {
      await accept('a@example.com', 'b@example.net')
      assert.deepEqual(await run('queue_to_lmtp'), {
        rc: OK,
        msg: 'Message Queued',
      })
      assert.equal(queued, connection.transaction)
    })

    it('leaves a message without a Dovecot user to other plugins', async () => {
      assert.deepEqual(await run('queue_to_lmtp'), {
        rc: undefined,
        msg: undefined,
      })
      assert.equal(queued, undefined)
    })

    it('hands a message with a remote recipient to outbound too', async () => {
      plugin.cfg = {
        main: {},
        'example.com': { lmtp_path: '/run/dovecot/lmtp' },
      }
      await accept('a@example.com')
      connection.transaction.rcpt_to.push(addr('x@remote.example')[0])
      const { rc } = await run('queue_to_lmtp')
      assert.equal(rc, OK)
      assert.equal(queued, connection.transaction)
    })

    it('leaves a message another plugin wants', async () => {
      await accept('a@example.com')
      notes().set('queue.wants', 'smtp_forward')
      const { rc } = await run('queue_to_lmtp')
      assert.equal(rc, undefined)
      assert.equal(queued, undefined)
    })

    it('passes without a transaction', async () => {
      connection.transaction = null
      const { rc } = await run('queue_to_lmtp')
      assert.equal(rc, undefined)
    })
  })

  describe('lmtp_mx', () => {
    let logged
    const hmail = (domains, rcpts = ['user@example.com']) => ({
      todo: {
        notes: { dovecot_lmtp: domains },
        rcpt_to: rcpts.map((r) => addr(r)[0]),
      },
      logerror: (p, msg) => logged.push(msg),
    })
    const mx = (domains, domain = 'example.com', rcpts) =>
      callHook(plugin, 'lmtp_mx', hmail(domains, rcpts), domain)
    const lmtp = {
      using_lmtp: true,
      priority: 0,
      exchange: '127.0.0.1',
      port: 24,
      path: '/run/dovecot/lmtp',
    }

    beforeEach(() => {
      logged = []
    })

    it('routes a marked domain to the LMTP socket, without a lookup', async () => {
      plugin.dovecot_user = () => assert.fail('looked up')
      assert.deepEqual(await mx(['example.com'], 'EXAMPLE.com'), {
        rc: OK,
        msg: lmtp,
      })
    })

    it('routes to an LMTP host and port', async () => {
      plugin.cfg = { main: { lmtp_host: '192.0.2.5', lmtp_port: 2424 } }
      const { msg } = await mx(['example.com'])
      assert.equal(msg.exchange, '192.0.2.5')
      assert.equal(msg.port, 2424)
      assert.equal(msg.path, undefined)
    })

    it('routes a domain that is not marked when Dovecot finds a recipient', async () => {
      const asked = []
      plugin.dovecot_user = async (c, d, email) => {
        asked.push(email)
        return email.startsWith('b@') ? email : undefined
      }
      const rcpts = ['a@example.org', 'b@example.org', 'c@example.org']
      assert.deepEqual(await mx(undefined, 'example.org', rcpts), {
        rc: OK,
        msg: lmtp,
      })
      assert.deepEqual(asked, ['a@example.org', 'b@example.org'])
    })

    it('leaves a domain without a Dovecot user to an MX lookup', async () => {
      plugin.dovecot_user = async () => undefined
      assert.equal((await mx(['example.com'], 'gmail.com')).rc, undefined)
    })

    it('leaves a domain whose user Dovecot knows by another name', async () => {
      plugin.dovecot_user = async (c, d, email) => email.split('@')[0]
      const { rc } = await mx(undefined, 'gmail.com', ['bob@gmail.com'])
      assert.equal(rc, undefined)
    })

    it('defers when Dovecot fails to answer', async () => {
      plugin.dovecot_user = async () => {
        throw new Error('connect ENOENT')
      }
      assert.deepEqual(await mx(undefined, 'example.org'), {
        rc: DENYSOFT,
        msg: 'Dovecot lookup for example.org failed',
      })
      assert.deepEqual(logged, ['connect ENOENT'])
    })

    it('does not look up a domain when LMTP is not set up', async () => {
      plugin.cfg = { main: {} }
      plugin.dovecot_user = () => assert.fail('looked up')
      assert.equal((await mx(undefined)).rc, undefined)
    })

    it('defers a marked domain once LMTP is off', async () => {
      plugin.cfg = { main: {} }
      assert.deepEqual(await mx(['example.com']), {
        rc: DENYSOFT,
        msg: 'LMTP for example.com is not set up',
      })
    })
  })

  describe('lmtp_route', () => {
    const hmail = (domains, rcpts = ['user@example.com']) => ({
      todo: {
        notes: { dovecot_lmtp: domains },
        rcpt_to: rcpts.map((r) => addr(r)[0]),
      },
      logerror: () => {},
    })
    const route = (domains, domain = 'example.com') =>
      callHook(plugin, 'lmtp_route', hmail(domains), { domain })

    it('relays a marked domain to the LMTP socket', async () => {
      const { rc, msg } = await route(['example.com'])
      assert.equal(rc, OK)
      assert.equal(msg.relay.path, '/run/dovecot/lmtp')
      assert.equal(msg.relay.using_lmtp, true)
    })

    it('leaves a domain without a Dovecot user to get_mx', async () => {
      plugin.dovecot_user = async () => undefined
      assert.equal((await route(['example.com'], 'gmail.com')).rc, undefined)
    })

    it('defers a marked domain once LMTP is off', async () => {
      plugin.cfg = { main: {} }
      assert.deepEqual(await route(['example.com']), {
        rc: DENYSOFT,
        msg: 'LMTP for example.com is not set up',
      })
    })

    it('lmtp_mx leaves the domain to lmtp_route when core has the hook', async () => {
      const h = { ...hmail(['example.com']), route: { domain: 'example.com' } }
      assert.equal(
        (await callHook(plugin, 'lmtp_mx', h, 'example.com')).rc,
        undefined,
      )
    })
  })
})

describe('end to end', () => {
  it('a recipient Dovecot knows is accepted', async () => {
    await useTcp(answer('USER\t1\tuser@example.com\n'))
    const { rc } = await run('check_rcpt_on_dovecot', addr())
    assert.equal(rc, OK)
  })
})
