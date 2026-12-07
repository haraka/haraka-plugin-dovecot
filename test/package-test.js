import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-dovecot')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.check_rcpt_on_dovecot, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-dovecot')
    const esm = await import('haraka-plugin-dovecot')
    assert.equal(plugin.check_rcpt_on_dovecot, esm.check_rcpt_on_dovecot)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-dovecot/config/dovecot.ini'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
