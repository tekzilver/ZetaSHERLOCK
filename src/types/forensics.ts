export type ArtifactType =
  | 'ipv4'
  | 'ipv6'
  | 'cidr'
  | 'asn'
  | 'hostname'
  | 'url'
  | 'file_path'
  | 'payload'
  | 'user_agent'
  | 'hash';

export type ArtifactOrigin = 'raw_log' | 'http_request' | 'decoded_payload' | 'both';

export type LogFormatType =
  | 'apache_nginx'
  | 'json'
  | 'syslog'
  | 'csv_tsv'
  | 'kv_firewall'
  | 'freeform';

export type RelationshipStrength = 'exact' | 'strong' | 'moderate' | 'weak' | 'unrelated';

export interface ParsedLogEntry {
  id: string;
  lineNumber: number;
  raw: string;
  format: LogFormatType;
  timestamp?: string;
  method?: string;
  path?: string;
  statusCode?: number;
  bytes?: number;
  sourceIp?: string;
  destIp?: string;
  userAgent?: string;
  hostname?: string;
  artifactIds: string[];
  payloadIds?: string[];
}

export interface IPv4Details {
  version: 4;
  normalized: string;
  decimal: number;
  hex: string;
  binaryOctets: string[];
  binaryFull: string;
  ipClass: 'A' | 'B' | 'C' | 'D' | 'E';
  rfcScope: string;
  rfcRef: string;
  isPublic: boolean;
  isSpecialUse: boolean;
  rir: string;
  rirDesignation: string;
  ptr: string;
  defaultMask: string;
  knownPrefix?: {
    cidr: string;
    org: string;
    asn: number;
    category: string;
    notes: string;
    source: string;
  };
}

export interface IPv6Details {
  version: 6;
  normalized: string; // RFC 5952 compressed
  expanded: string;   // Full 8x4 hex
  binaryGroups: string[];
  prefix32: string;
  prefix48: string;
  prefix64: string;
  rfcScope: string;
  rfcRef: string;
  isPublic: boolean;
  isSpecialUse: boolean;
  rir: string;
  ptr: string;
  embeddedIpv4?: string;
  knownPrefix?: {
    cidr: string;
    org: string;
    asn: number;
    category: string;
    notes: string;
    source: string;
  };
}

export interface CIDRDetails {
  raw: string;
  version: 4 | 6;
  networkAddress: string;
  broadcastAddress?: string;
  prefixLength: number;
  netmask?: string;
  wildcardMask?: string;
  firstUsable?: string;
  lastUsable?: string;
  totalAddresses: string;
  usableAddresses: string;
  rir: string;
  rfcScope: string;
}

export interface ASNDetails {
  number: number;
  formatted: string;
  bitSize: '16-bit (2-byte)' | '32-bit (4-byte)';
  ianaBlock: string;
  rir: string;
  isPrivateOrSpecial: boolean;
  rfcRef?: string;
  inLocalCatalog: boolean;
  org?: string;
  category?: string;
  country?: string;
  parentGroup?: string;
  commonServices?: string;
  notes?: string;
  source?: string;
}

export interface HostnameDetails {
  normalized: string;
  tld: string;
  registrableDomain: string;
  subdomain: string;
  labels: string[];
  depth: number;
  isPunycode: boolean;
  hasNonAscii: boolean;
  hasDigitsInRoot: boolean;
  entropy: number;
  entropyAssessment: 'Typical lexical' | 'Moderately mixed' | 'High randomness (DGA-like)';
  suspiciousKeywords: string[];
  isIpLiteral: boolean;
  isLocalInternal: boolean;
  categoryHint?: string;
}

export interface UserAgentDetails {
  raw: string;
  browser: string;
  browserVersion: string;
  engine: string;
  os: string;
  deviceType: 'Desktop' | 'Mobile' | 'Tablet' | 'Bot / Crawler' | 'CLI / Script' | 'Security Scanner' | 'Unknown';
  isAutomated: boolean;
  signatureMatch?: {
    name: string;
    category: string;
    notes: string;
  };
  tokens: string[];
  anomalies: string[];
  riskHint: 'Standard client pattern' | 'Automated / Scripting client' | 'Active reconnaissance / Scanner signature' | 'Anomalous / Potentially spoofed';
}

export interface HashDetails {
  normalized: string;
  algorithm: 'MD5 (128-bit)' | 'SHA-1 (160-bit)' | 'SHA-256 (256-bit)';
  length: number;
  entropy: number;
}

export interface UrlDetails {
  normalized: string;
  defanged: string;
  scheme: string;
  host: string;
  path: string;
}

export interface FilePathDetails {
  path: string;
  role: 'Requested Endpoint' | 'Written / Dropped File' | 'Referenced Path';
  isExecutableWebExt: boolean;
}

export interface PayloadArtifactDetails {
  payloadId: string;
  lineNumber?: number;
  riskLevel: PayloadAnalysisResult['riskLevel'];
  detectedLanguage: string;
  primaryObjective: string;
  intentNarrative: string;
  encodingChain: string[];
  rawSha256: string;
  finalSha256: string;
  findingLabels: string[];
  sourceLabel?: string;
  extractedIocCount: number;
}

export interface ForensicArtifact {
  id: string;
  type: ArtifactType;
  value: string;
  displayLabel: string;
  count: number;
  lineNumbers: number[];
  sourceContext: string[];
  summary: string;
  origin?: ArtifactOrigin;
  originDetail?: string;
  ipv4?: IPv4Details;
  ipv6?: IPv6Details;
  cidr?: CIDRDetails;
  asn?: ASNDetails;
  hostname?: HostnameDetails;
  url?: UrlDetails;
  filePath?: FilePathDetails;
  payload?: PayloadArtifactDetails;
  userAgent?: UserAgentDetails;
  hash?: HashDetails;
  tags: string[];
}

export interface BinaryBitDiff {
  labelA: string;
  labelB: string;
  version: 4 | 6;
  bitsA: string;
  bitsB: string;
  sharedPrefixBits: number;
  supernetCidr: string;
  addressDistance: string;
}

export interface ArtifactRelationship {
  id: string;
  sourceId: string;
  targetId: string;
  sourceValue: string;
  targetValue: string;
  sourceType: ArtifactType;
  targetType: ArtifactType;
  pairKind: string;
  strength: RelationshipStrength;
  verdictTitle: string;
  sameSubnetOrNetwork: boolean;
  sharedPrefixCidr?: string;
  sharedPrefixBits?: number;
  sharedAttributes: string[];
  supportingEvidence: string[];
  caveatsAgainstRelation: string[];
  coOccurrenceLines: number[];
  binaryDiff?: BinaryBitDiff;
  recommendedChecks: string[];
  metricBadge?: string;
}

export interface DecodedLayer {
  step: number;
  method: string;
  details: string;
  inputPreview: string;
  output: string;
  outputLength: number;
  entropyBefore: number;
  entropyAfter: number;
}

export interface PayloadBehaviorFinding {
  category: string;
  severity: 'High' | 'Medium' | 'Info';
  label: string;
  evidence: string;
  explanation: string;
}

export interface ExtractedPayloadIOC {
  type:
    | 'URL'
    | 'IPv4'
    | 'IPv6'
    | 'Domain'
    | 'ASN'
    | 'Email'
    | 'Hash'
    | 'CVE'
    | 'User-Agent'
    | 'File Path'
    | 'Registry Key';
  raw: string;
  defanged: string;
  context?: string;
  whyInvestigate: string;
  suggestedAction: string;
}

export interface PayloadAnalysisResult {
  id: string;
  sourceLabel?: string;
  lineNumber?: number;
  rawInput: string;
  rawLength: number;
  rawSha256: string;
  rawEntropy: number;
  finalOutput: string;
  finalLength: number;
  finalSha256: string;
  finalEntropy: number;
  wasTransformed: boolean;
  truncated: boolean;
  encodingChain: string[];
  layers: DecodedLayer[];
  detectedLanguage: string;
  riskLevel: 'High' | 'Medium' | 'Low' | 'Informational';
  primaryObjective: string;
  intentNarrative: string;
  probableSteps: string[];
  investigationChecklist: string[];
  executiveSummary: string;
  findings: PayloadBehaviorFinding[];
  iocs: ExtractedPayloadIOC[];
  notes: string[];
  analyzedAt: string;
}

export interface AnalysisResult {
  id: string;
  createdAt: string;
  inputPreview: string;
  fileName?: string;
  totalLines: number;
  detectedFormats: LogFormatType[];
  logEntries: ParsedLogEntry[];
  artifacts: ForensicArtifact[];
  relationships: ArtifactRelationship[];
  subnetClusters: {
    cidr: string;
    version: 4 | 6;
    label: string;
    rir: string;
    members: string[];
  }[];
  summaryCounts: Record<ArtifactType, number>;
  decodedPayloads: PayloadAnalysisResult[];
  notes: string;
}

export type ActiveView =
  | 'investigate'
  | 'artifacts'
  | 'correlations'
  | 'payloads'
  | 'subnet-lab'
  | 'report'
  | 'guide';
