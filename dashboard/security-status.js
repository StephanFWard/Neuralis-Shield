'use strict';

const { spawn } = require('node:child_process');

const DEFENDER_STATUS_SCRIPT = `$ErrorActionPreference = 'Stop'
$status = Get-MpComputerStatus
[pscustomobject]@{
  amServiceEnabled = [bool]$status.AMServiceEnabled
  antivirusEnabled = [bool]$status.AntivirusEnabled
  realTimeProtectionEnabled = [bool]$status.RealTimeProtectionEnabled
  behaviorMonitorEnabled = [bool]$status.BehaviorMonitorEnabled
  ioavProtectionEnabled = [bool]$status.IoavProtectionEnabled
  antispywareEnabled = [bool]$status.AntispywareEnabled
  antivirusSignatureLastUpdated = $status.AntivirusSignatureLastUpdated.ToString('o')
} | ConvertTo-Json -Compress`;

const FIREWALL_STATUS_SCRIPT = `$ErrorActionPreference = 'Stop'
@(Get-NetFirewallProfile | ForEach-Object {
  [pscustomobject]@{ name = $_.Name; enabled = [bool]$_.Enabled }
}) | ConvertTo-Json -Compress`;

const QUICK_SCAN_SCRIPT = `$ErrorActionPreference = 'Stop'
Start-MpScan -ScanType QuickScan
[pscustomobject]@{ started = $true; startedAt = (Get-Date).ToString('o') } | ConvertTo-Json -Compress`;

function parsePowerShellJson(output) {
  const text = String(output).trim();
  if (!text) throw new Error('Windows security command returned no data');
  return JSON.parse(text);
}

function runPowerShell(script, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const child = spawn('powershell.exe', [
      '-NoLogo',
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      script,
    ], { windowsHide: true });
    let stdout = '';
    let stderr = '';
    let settled = false;

    const finish = (error, output) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(output);
    };

    const timer = setTimeout(() => {
      child.kill();
      finish(new Error('Windows security command timed out'));
    }, timeoutMs);

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
      if (stdout.length > 128 * 1024) {
        child.kill();
        finish(new Error('Windows security command output exceeded its limit'));
      }
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
      if (stderr.length > 16 * 1024) {
        child.kill();
        finish(new Error('Windows security command error output exceeded its limit'));
      }
    });
    child.on('error', () => finish(new Error('Unable to start PowerShell')));
    child.on('close', (code) => {
      if (code !== 0) {
        finish(new Error(stderr.trim() || `PowerShell exited with code ${code}`));
        return;
      }
      finish(null, stdout);
    });
  });
}

function runDockerInfo(timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const child = spawn('docker.exe', ['info', '--format', '{{.ServerVersion}}'], { windowsHide: true });
    let stdout = '';
    let settled = false;
    const finish = (error, output) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(output.trim());
    };
    const timer = setTimeout(() => {
      child.kill();
      finish(new Error('Docker status check timed out'));
    }, timeoutMs);
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
      if (stdout.length > 4096) {
        child.kill();
        finish(new Error('Docker status output exceeded its limit'));
      }
    });
    child.on('error', () => finish(new Error('Docker Engine is unavailable')));
    child.on('close', (code) => {
      if (code !== 0 || !stdout.trim()) {
        finish(new Error('Docker Engine is unavailable'));
        return;
      }
      finish(null, stdout);
    });
  });
}

function createSecurityProvider({ platform = process.platform, execute = runPowerShell, executeDocker = runDockerInfo } = {}) {
  function assertWindows() {
    if (platform !== 'win32') throw new Error('Windows security telemetry is available only on Windows');
  }

  return {
    async getStatus() {
      assertWindows();
      const [defenderOutput, firewallOutput, dockerVersion] = await Promise.all([
        execute(DEFENDER_STATUS_SCRIPT),
        execute(FIREWALL_STATUS_SCRIPT),
        platform === 'win32' ? executeDocker().catch(() => null) : Promise.resolve(null),
      ]);
      const defender = parsePowerShellJson(defenderOutput);
      const firewall = parsePowerShellJson(firewallOutput);
      return {
        checkedAt: new Date().toISOString(),
        defender,
        firewall: Array.isArray(firewall) ? firewall : [firewall],
        docker: { available: Boolean(dockerVersion), version: dockerVersion || null },
      };
    },

    async runQuickScan() {
      assertWindows();
      const output = await execute(QUICK_SCAN_SCRIPT, 30000);
      return parsePowerShellJson(output);
    },
  };
}

module.exports = { createSecurityProvider, parsePowerShellJson };