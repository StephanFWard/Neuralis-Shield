'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createSecurityProvider, parsePowerShellJson } = require('./security-status');

test('parses PowerShell JSON and normalizes a single firewall profile', async () => {
  const provider = createSecurityProvider({
    platform: 'win32',
    execute: async (script) => script.includes('Get-MpComputerStatus')
      ? JSON.stringify({ realTimeProtectionEnabled: true })
      : JSON.stringify({ name: 'Public', enabled: true }),
    executeDocker: async () => '27.0.0',
  });

  const status = await provider.getStatus();

  assert.equal(status.defender.realTimeProtectionEnabled, true);
  assert.deepEqual(status.firewall, [{ name: 'Public', enabled: true }]);
  assert.deepEqual(status.docker, { available: true, version: '27.0.0' });
  assert.equal(Number.isNaN(Date.parse(status.checkedAt)), false);
});

test('rejects malformed or empty PowerShell output', () => {
  assert.throws(() => parsePowerShellJson(''), /returned no data/);
  assert.throws(() => parsePowerShellJson('{bad json'), SyntaxError);
});

test('refuses Windows telemetry calls on other platforms', async () => {
  const provider = createSecurityProvider({ platform: 'linux', executeDocker: async () => 'unused' });
  await assert.rejects(provider.getStatus(), /only on Windows/);
  await assert.rejects(provider.runQuickScan(), /only on Windows/);
});

test('uses a distinct explicit quick-scan command', async () => {
  let command;
  const provider = createSecurityProvider({
    platform: 'win32',
    execute: async (script) => {
      command = script;
      return JSON.stringify({ started: true, startedAt: '2026-12-14T00:00:00.000Z' });
    },
  });

  const result = await provider.runQuickScan();

  assert.match(command, /Start-MpScan -ScanType QuickScan/);
  assert.equal(result.started, true);
});

test('reports Docker Engine as unavailable without failing endpoint status', async () => {
  const provider = createSecurityProvider({
    platform: 'win32',
    execute: async (script) => script.includes('Get-MpComputerStatus')
      ? JSON.stringify({ realTimeProtectionEnabled: true })
      : JSON.stringify([{ name: 'Public', enabled: true }]),
    executeDocker: async () => { throw new Error('daemon stopped'); },
  });

  const status = await provider.getStatus();

  assert.deepEqual(status.docker, { available: false, version: null });
});