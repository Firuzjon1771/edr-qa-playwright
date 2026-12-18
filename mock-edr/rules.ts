/**
 * The mock EDR's detection rules: a stand-in for the real product's rule engine, so the
 * suite has something with real behaviour to test. Each rule maps to a MITRE ATT&CK
 * technique. Matching is case-insensitive, as Windows paths and command lines are.
 */

export const EVENT_TYPES = ['process_start', 'process_access', 'registry_set', 'network_connect'] as const;
export type EventType = (typeof EVENT_TYPES)[number];

export const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

export interface TelemetryEvent {
  type: EventType;
  timestamp: string;
  process?: { image: string; commandLine?: string; pid?: number };
  target?: { image: string; grantedAccess?: string };
  registry?: { key: string; value?: string };
}

export interface Rule {
  id: string;
  name: string;
  technique: string;
  tactic: string;
  severity: Severity;
  enabled: boolean;
}

/** The file name of a Windows or POSIX path, lower-cased. */
const imageName = (path: string | undefined): string =>
  (path ?? '').split(/[\\/]/).pop()?.toLowerCase() ?? '';

/** Whether a PowerShell command line passes -EncodedCommand, by any prefix or alias. */
const encodedCommand = (commandLine: string): boolean =>
  commandLine
    .split(/\s+/)
    .filter((token) => /^[-/]/.test(token))
    .map((token) => token.slice(1).toLowerCase())
    // PowerShell takes any unambiguous prefix of a parameter (-e, -enc, -encodedc...),
    // and -ec is a documented alias of -EncodedCommand.
    .some((flag) => flag === 'ec' || (flag.length > 0 && 'encodedcommand'.startsWith(flag)));

/** PROCESS_VM_READ: the right that lets a process read another's memory. */
const VM_READ = 0x0010;

const LOGIC: Record<string, (event: TelemetryEvent) => boolean> = {
  'R-1001': ({ type, process }) =>
    type === 'process_start' &&
    ['powershell.exe', 'pwsh.exe'].includes(imageName(process?.image)) &&
    encodedCommand(process?.commandLine ?? ''),
  'R-1002': ({ type, target }) =>
    type === 'process_access' &&
    imageName(target?.image) === 'lsass.exe' &&
    (Number.parseInt(target?.grantedAccess ?? '0', 16) & VM_READ) !== 0,
  'R-1003': ({ type, process }) =>
    type === 'process_start' &&
    imageName(process?.image) === 'schtasks.exe' &&
    /(^|\s)\/create(\s|$)/i.test(process?.commandLine ?? ''),
  'R-1004': ({ type, registry }) =>
    type === 'registry_set' &&
    /\\software\\microsoft\\windows\\currentversion\\run(once)?(\\|$)/i.test(registry?.key ?? ''),
  'R-1005': ({ type, process }) => {
    if (type !== 'process_start') return false;
    const name = imageName(process?.image);
    const commandLine = process?.commandLine ?? '';
    return (
      (name === 'vssadmin.exe' && /delete\s+shadows/i.test(commandLine)) ||
      (name === 'wmic.exe' && /shadowcopy\s+delete/i.test(commandLine))
    );
  },
};

/** Every tenant starts with these rules, all enabled. */
export const defaultRules = (): Rule[] => [
  { id: 'R-1001', name: 'Encoded PowerShell command', technique: 'T1059.001', tactic: 'Execution', severity: 'high', enabled: true },
  { id: 'R-1002', name: 'LSASS memory read', technique: 'T1003.001', tactic: 'Credential Access', severity: 'critical', enabled: true },
  { id: 'R-1003', name: 'Scheduled task created', technique: 'T1053.005', tactic: 'Persistence', severity: 'medium', enabled: true },
  { id: 'R-1004', name: 'Run key persistence', technique: 'T1547.001', tactic: 'Persistence', severity: 'medium', enabled: true },
  { id: 'R-1005', name: 'Shadow copies deleted', technique: 'T1490', tactic: 'Impact', severity: 'critical', enabled: true },
];

/** The enabled rules an event matches. */
export const matchingRules = (rules: Rule[], event: TelemetryEvent): Rule[] =>
  rules.filter((rule) => rule.enabled && (LOGIC[rule.id]?.(event) ?? false));
