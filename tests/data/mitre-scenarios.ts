import { event, type TelemetryEvent } from '../../src/edr-api.ts';

/**
 * Detection scenarios as data. An attack that raises no detection is a false negative, a
 * missed attack: the test fails. A benign event that raises one is a false positive, alert
 * fatigue for the analyst: that fails too. Evasion variants are the same technique written
 * the way an attacker would write it to slip past a naive rule.
 */

export interface AttackScenario {
  name: string;
  technique: string;
  ruleId: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  events: TelemetryEvent[];
}

const powershell = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
/** `whoami` encoded as PowerShell's -EncodedCommand expects (UTF-16LE, Base64). */
const ENCODED = Buffer.from('whoami', 'utf16le').toString('base64');

const processStart = (image: string, commandLine: string): TelemetryEvent =>
  event({ type: 'process_start', process: { image, commandLine, pid: 4242 } });

const lsassAccess = (image: string, grantedAccess: string): TelemetryEvent =>
  event({
    type: 'process_access',
    process: { image, pid: 6120 },
    target: { image: 'C:\\Windows\\System32\\lsass.exe', grantedAccess },
  });

export const ATTACKS: AttackScenario[] = [
  {
    name: 'PowerShell runs an encoded command',
    technique: 'T1059.001',
    ruleId: 'R-1001',
    severity: 'high',
    events: [processStart(powershell, `powershell.exe -NoProfile -EncodedCommand ${ENCODED}`)],
  },
  {
    name: 'a tool reads LSASS memory (credential dumping)',
    technique: 'T1003.001',
    ruleId: 'R-1002',
    severity: 'critical',
    events: [lsassAccess('C:\\Users\\Public\\procdump64.exe', '0x1010')],
  },
  {
    name: 'a scheduled task is created for persistence',
    technique: 'T1053.005',
    ruleId: 'R-1003',
    severity: 'medium',
    events: [
      processStart(
        'C:\\Windows\\System32\\schtasks.exe',
        'schtasks /create /tn "Updater" /tr C:\\Users\\Public\\run.exe /sc onlogon',
      ),
    ],
  },
  {
    name: 'a Run key is set for persistence',
    technique: 'T1547.001',
    ruleId: 'R-1004',
    severity: 'medium',
    events: [
      event({
        type: 'registry_set',
        registry: {
          key: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater',
          value: 'C:\\Users\\Public\\run.exe',
        },
      }),
    ],
  },
  {
    name: 'shadow copies are deleted before encryption (ransomware)',
    technique: 'T1490',
    ruleId: 'R-1005',
    severity: 'critical',
    events: [processStart('C:\\Windows\\System32\\vssadmin.exe', 'vssadmin.exe delete shadows /all /quiet')],
  },
];

export const EVASIONS: AttackScenario[] = [
  {
    name: 'the shortest prefix -e',
    technique: 'T1059.001',
    ruleId: 'R-1001',
    severity: 'high',
    events: [processStart(powershell, `powershell -e ${ENCODED}`)],
  },
  {
    name: 'the documented alias -ec',
    technique: 'T1059.001',
    ruleId: 'R-1001',
    severity: 'high',
    events: [processStart(powershell, `powershell -ec ${ENCODED}`)],
  },
  {
    name: 'mixed case and a slash instead of a dash',
    technique: 'T1059.001',
    ruleId: 'R-1001',
    severity: 'high',
    events: [processStart('C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\PowerShell.EXE', `PowerShell.EXE /EnC ${ENCODED}`)],
  },
  {
    name: 'PowerShell 7 (pwsh) instead of Windows PowerShell',
    technique: 'T1059.001',
    ruleId: 'R-1001',
    severity: 'high',
    events: [processStart('C:\\Program Files\\PowerShell\\7\\pwsh.exe', `pwsh -enc ${ENCODED}`)],
  },
  {
    name: 'LSASS read with full access rights',
    technique: 'T1003.001',
    ruleId: 'R-1002',
    severity: 'critical',
    events: [lsassAccess('C:\\Temp\\m.exe', '0x1FFFFF')],
  },
  {
    name: 'shadow copies deleted through WMIC instead of vssadmin',
    technique: 'T1490',
    ruleId: 'R-1005',
    severity: 'critical',
    events: [processStart('C:\\Windows\\System32\\wbem\\WMIC.exe', 'wmic shadowcopy delete /nointeractive')],
  },
  {
    name: 'a RunOnce key in HKLM',
    technique: 'T1547.001',
    ruleId: 'R-1004',
    severity: 'medium',
    events: [
      event({
        type: 'registry_set',
        registry: { key: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\x' },
      }),
    ],
  },
];

/** Everyday activity that looks like the techniques above and must raise nothing. */
export const BENIGN: { name: string; event: TelemetryEvent }[] = [
  { name: 'PowerShell with -ExecutionPolicy (not -EncodedCommand)', event: processStart(powershell, 'powershell -ExecutionPolicy Bypass -File C:\\scripts\\backup.ps1') },
  { name: 'PowerShell running a plain command', event: processStart(powershell, 'powershell -NoProfile -Command Get-Process') },
  { name: 'LSASS queried without reading its memory', event: lsassAccess('C:\\Windows\\System32\\taskmgr.exe', '0x1000') },
  { name: 'listing scheduled tasks', event: processStart('C:\\Windows\\System32\\schtasks.exe', 'schtasks /query /fo LIST') },
  { name: 'listing shadow copies', event: processStart('C:\\Windows\\System32\\vssadmin.exe', 'vssadmin list shadows') },
  {
    name: 'a registry value outside the Run keys',
    event: event({
      type: 'registry_set',
      registry: { key: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\\HideFileExt' },
    }),
  },
];
