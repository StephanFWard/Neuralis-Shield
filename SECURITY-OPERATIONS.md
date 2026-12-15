# Neuralis Shield Operations

Neuralis Shield is a local Windows dashboard, not antivirus or EDR. It reads a limited set of Microsoft Defender and Windows Firewall status values. It does not inspect every process, block attacks, change firewall policy, or guarantee that a computer is secure.

## Run the dashboard

Requirements: Windows 10/11, Node.js 20 or newer, and npm.

```powershell
npm install
npm run dashboard
```

The dashboard stays local and does not send telemetry to a server. Its status checks use fixed, read-only PowerShell queries. The only action is Microsoft Defender Quick Scan, which requires an explicit in-app approval. The app does not auto-start with Windows, terminate processes, quarantine files, or change Defender settings.

To build a per-user Windows installer with the Neuralis Shield application icon:

```powershell
npm run dashboard:dist
```

The installer is unsigned unless you sign it with your organization's trusted code-signing certificate. Do not treat an unsigned test build as a production endpoint-security product.

## Defender baseline

Use Windows Security or organization-managed policy to verify that real-time protection, behavior monitoring, security intelligence updates, SmartScreen, and all Windows Firewall profiles are enabled. Review potentially unwanted app blocking and Controlled Folder Access with the device owner or IT administrator; Controlled Folder Access can interrupt legitimate applications and should be tested before broad deployment.

Keep Windows and applications patched, use standard-user accounts for daily work, enable multifactor authentication, and maintain tested offline or versioned backups. For managed devices, deploy and monitor Microsoft Defender for Endpoint or the organization's approved EDR. Neuralis Shield does not replace those controls.

## ARTEX lab boundary

ARTEX is an LLM-driven penetration-testing platform that can execute real security-testing tools. It is not a Windows protection agent and must only be used on systems you own or are explicitly authorized to test.

Use a disposable, dedicated lab and keep ARTEX's required sandbox isolation enabled. Do not expose the control panel to the network, mount personal folders or credentials, grant workers host access, or enable insecure isolation fallbacks. Review the exact approved target scope and enforced egress policy before any lab exercise. Do not use this dashboard to launch ARTEX; it has no ARTEX execution integration.

ARTEX's upstream documentation describes the current deployment and residual risks:

- [ARTEX security policy](https://github.com/BaaRai/ARTEX/blob/main/SECURITY.md)
- [ARTEX sandbox boundary](https://github.com/BaaRai/ARTEX/blob/main/docs/SANDBOX.md)
- [ARTEX architecture and trust boundaries](https://github.com/BaaRai/ARTEX/blob/main/docs/ARCHITECTURE.md)