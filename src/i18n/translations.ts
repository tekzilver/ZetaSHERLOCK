import type { ArtifactType, LogFormatType } from '../types/forensics';

export type LanguageCode =
  | 'en'
  | 'es'
  | 'fr'
  | 'de'
  | 'pt'
  | 'zh'
  | 'ja'
  | 'hi'
  | 'ar'
  | 'ru';

export interface LanguageMeta {
  code: LanguageCode;
  nativeName: string;
  englishName: string;
  dir: 'ltr' | 'rtl';
}

export const LANGUAGES: LanguageMeta[] = [
  { code: 'en', nativeName: 'English', englishName: 'English', dir: 'ltr' },
  { code: 'es', nativeName: 'Español', englishName: 'Spanish', dir: 'ltr' },
  { code: 'fr', nativeName: 'Français', englishName: 'French', dir: 'ltr' },
  { code: 'de', nativeName: 'Deutsch', englishName: 'German', dir: 'ltr' },
  { code: 'pt', nativeName: 'Português', englishName: 'Portuguese', dir: 'ltr' },
  { code: 'zh', nativeName: '中文', englishName: 'Chinese', dir: 'ltr' },
  { code: 'ja', nativeName: '日本語', englishName: 'Japanese', dir: 'ltr' },
  { code: 'hi', nativeName: 'हिन्दी', englishName: 'Hindi', dir: 'ltr' },
  { code: 'ar', nativeName: 'العربية', englishName: 'Arabic', dir: 'rtl' },
  { code: 'ru', nativeName: 'Русский', englishName: 'Russian', dir: 'ltr' },
];

export interface TranslationDict {
  nav: {
    investigate: string;
    artifacts: string;
    correlations: string;
    payloads: string;
    subnetLab: string;
    report: string;
    guide: string;
  };
  chrome: {
    language: string;
    wipeSession: string;
    lightMode: string;
    darkMode: string;
    zeroPersistence: string;
    printPdf: string;
    printReport: string;
    userGuide: string;
    footerNote: string;
  };
  artifactTypes: Record<ArtifactType, string>;
  logFormats: Record<LogFormatType, string>;
  origin: {
    raw_log: string;
    http_request: string;
    decoded_payload: string;
    both: string;
  };
  common: {
    all: string;
    clear: string;
    copy: string;
    copied: string;
    refresh: string;
    goToInvestigate: string;
    exportCsv: string;
    exportJson: string;
    emailReport: string;
    backToLab: string;
  };
  investigate: {
    heroTitle: string;
    heroSubtitle: string;
    evidenceInput: string;
    inputHint: string;
    uploadFile: string;
    privacyBar: string;
    analyzeOffline: string;
    analyzeLive: string;
    summaryTitle: string;
    inspectArtifacts: string;
    openRelationshipLab: string;
    statUniqueArtifacts: string;
    statDecodedPayloads: string;
    statRelationships: string;
    statSubnetClusters: string;
    notableCorrelations: string;
    viewAll: string;
    inlineDetailsTitle: string;
    inlineDetailsSub: string;
    openFullArtifacts: string;
    emptyArtifacts: string;
    decodedCalloutTitle: string;
    decodedCalloutSub: string;
    openPayloadDecoder: string;
    samplesTitle: string;
    samplesSubtitle: string;
    runSample: string;
    cliHint: string;
    errorEmpty: string;
    errorSize: string;
    errorRead: string;
  };
  artifacts: {
    title: string;
    shownSuffix: string;
    searchPlaceholder: string;
    emptyTitle: string;
    emptyBody: string;
    colType: string;
    colArtifact: string;
    colHits: string;
    noMatches: string;
    sourceLabel: string;
    evidencePreview: string;
    pullLive: string;
  };
  correlations: {
    title: string;
    subtitle: string;
    hideGraph: string;
    showGraph: string;
    graphTitle: string;
    graphLegendLine: string;
    emptyTitle: string;
    emptyBody: string;
    tabAll: string;
    tabStrong: string;
    tabPayloads: string;
    tabUrlsFiles: string;
    tabIp: string;
    tabAsn: string;
    tabHostnames: string;
    tabUa: string;
    tabUnrelated: string;
    evidenceFor: string;
    limitations: string;
    sharedCharacteristics: string;
    offlineChecks: string;
    noPairsMatch: string;
    subnetClusters: string;
    strengthExact: string;
    strengthStrong: string;
    strengthModerate: string;
    strengthWeak: string;
    strengthUnrelated: string;
    uaHeaderNote: string;
  };
  payloads: {
    title: string;
    subtitle: string;
    previewPrint: string;
    printPayloadReport: string;
    safetyTitle: string;
    safetyBody: string;
    encryptionTitle: string;
    encryptionBody: string;
    detectedTitle: string;
    trainingSamples: string;
    emptyTitle: string;
    emptyBody: string;
    decodedHeader: string;
    copyText: string;
    intentHeader: string;
    stepsHeader: string;
    checklistHeader: string;
    findingsHeader: string;
    iocsHeader: string;
    sendToRelationships: string;
    hashesHeader: string;
  };
  subnetLab: {
    title: string;
    subtitle: string;
    pairTitle: string;
    indicatorA: string;
    indicatorB: string;
    cidrTitle: string;
    cidrLabel: string;
    testIpLabel: string;
    canonicalNetwork: string;
    totalAddresses: string;
    subnetMask: string;
    wildcardMask: string;
    usableRange: string;
    broadcast: string;
    rirScope: string;
    invalidCidr: string;
  };
  live: {
    querying: string;
    title: string;
    correlateIp: string;
    bgpTitle: string;
    rdapTitle: string;
    ptrTitle: string;
    dnsTitle: string;
    errorPrefix: string;
  };
  report: {
    title: string;
    subtitle: string;
    printSavePdf: string;
    reportTitle: string;
    caseRef: string;
    analystName: string;
    organization: string;
    analystNotes: string;
    emptyTitle: string;
    emptyBody: string;
    sec1: string;
    sec2: string;
    sec3: string;
    sec4: string;
    sec5: string;
    sec6: string;
    colOrigin: string;
    colValue: string;
    colSummary: string;
    attributionTitle: string;
  };
  email: {
    title: string;
    subtitle: string;
    recipientLabel: string;
    copyBranded: string;
    copiedBranded: string;
    downloadEml: string;
    openGmail: string;
    defaultMailApp: string;
  };
  guide: {
    title: string;
    subtitle: string;
    searchPlaceholder: string;
    englishNotice: string;
  };
}

const en: TranslationDict = {
  nav: {
    investigate: 'Investigate',
    artifacts: 'Artifacts',
    correlations: 'Relationships',
    payloads: 'Payload Decoder',
    subnetLab: 'Subnet Lab',
    report: 'Print Report',
    guide: 'User Guide',
  },
  chrome: {
    language: 'Language',
    wipeSession: 'Wipe Session',
    lightMode: 'Light Appearance',
    darkMode: 'Dark Appearance',
    zeroPersistence: 'Zero persistence · Cleared on close',
    printPdf: 'Print PDF',
    printReport: 'Print Report',
    userGuide: 'User Guide',
    footerNote:
      'ZetaSHERLOCK · No API keys · Opt-in live RDAP/DoH/RIPEstat · Nothing saved (cleared when browser closes) · MIT License · Link & attribute when used',
  },
  artifactTypes: {
    ipv4: 'IPv4 Address',
    ipv6: 'IPv6 Address',
    cidr: 'CIDR Block',
    asn: 'ASN',
    hostname: 'Hostname',
    url: 'URL',
    file_path: 'File Path',
    payload: 'Decoded Payload',
    user_agent: 'User-Agent',
    hash: 'File Hash',
  },
  logFormats: {
    apache_nginx: 'Apache/Nginx Log',
    json: 'JSON / JSONL',
    syslog: 'Syslog',
    csv_tsv: 'CSV / TSV',
    kv_firewall: 'Key=Value Firewall',
    freeform: 'Freeform Indicators',
  },
  origin: {
    raw_log: 'Raw Log',
    http_request: 'HTTP Request',
    decoded_payload: 'Decoded Payload',
    both: 'Raw + Payload',
  },
  common: {
    all: 'All',
    clear: 'Clear',
    copy: 'Copy',
    copied: 'Copied',
    refresh: 'Refresh',
    goToInvestigate: 'Go to Investigate',
    exportCsv: 'Export CSV',
    exportJson: 'Export JSON',
    emailReport: 'Email Report',
    backToLab: 'Back to Lab',
  },
  investigate: {
    heroTitle: 'Inspect and correlate any network or log artifact offline',
    heroSubtitle:
      'Drop a log file or paste domains, IP addresses, CIDR ranges, ASNs, or User-Agent strings. Run instant offline math & correlation, or opt in to live open-source WHOIS (RDAP), DNS-over-HTTPS, and BGP/ASN lookups directly in your browser — no API keys, nothing saved.',
    evidenceInput: 'Evidence Input',
    inputHint: 'Logs, IPs (v4/v6), CIDRs, ASNs, Hostnames, User-Agents',
    uploadFile: 'Upload File',
    privacyBar:
      'Live lookups are opt-in (free DoH, IANA/ARIN RDAP, RIPEstat) · Zero API keys · Volatile RAM only',
    analyzeOffline: 'Analyze Offline',
    analyzeLive: 'Analyze + Live WHOIS / DNS',
    summaryTitle: 'Investigation Summary',
    inspectArtifacts: 'Inspect Artifacts',
    openRelationshipLab: 'Open Relationship Lab',
    statUniqueArtifacts: 'Unique Artifacts',
    statDecodedPayloads: 'Decoded Payloads',
    statRelationships: 'Relationships Evaluated',
    statSubnetClusters: 'Subnet Clusters',
    notableCorrelations: 'Notable Correlations Found',
    viewAll: 'View all',
    inlineDetailsTitle: 'Offline Artifact Details',
    inlineDetailsSub:
      'Extracted immediately using embedded open-source RFC, IANA, RIR, and static rules.',
    openFullArtifacts: 'Open full Artifacts tab',
    emptyArtifacts:
      'No recognizable IPv4, IPv6, CIDR, ASN, hostname, hash, or User-Agent patterns were detected in the input. Try loading one of the sample investigations below.',
    decodedCalloutTitle: 'encoded payload(s) safely decoded statically',
    decodedCalloutSub:
      'Extracted from log entries without executing code. Review decoding chains, SHA-256 hashes, and defanged IOCs.',
    openPayloadDecoder: 'Open Payload Decoder',
    samplesTitle: 'Load a Sample Investigation',
    samplesSubtitle:
      'Explore real parsing, subnet math, ASN correlation, and lookalike hostname detection instantly.',
    runSample: 'Run sample',
    cliHint: 'Prefer terminal lookups? Copy one of these local CLI commands:',
    errorEmpty: 'Paste indicators or drop a log file before running analysis.',
    errorSize: 'File exceeds 5 MB browser limit. Split large logs before dropping.',
    errorRead: 'Could not read the selected file.',
  },
  artifacts: {
    title: 'Artifact Inventory',
    shownSuffix: 'unique artifacts shown',
    searchPlaceholder: 'Filter value, RIR, org, tag...',
    emptyTitle: 'No artifacts analyzed yet',
    emptyBody:
      'Drop a log file or paste IP addresses, ASNs, hostnames, or User-Agent strings on the Investigate screen to populate the artifact inventory.',
    colType: 'Type',
    colArtifact: 'Artifact',
    colHits: 'Hits',
    noMatches: 'No artifacts match your filter.',
    sourceLabel: 'Source',
    evidencePreview: 'Evidence Line Preview',
    pullLive: 'Pull Live WHOIS / DNS / ASN',
  },
  correlations: {
    title: 'Relationship & Similarity Lab',
    subtitle: 'Deterministic comparisons showing why indicators may—or may not—be related.',
    hideGraph: 'Hide Graph',
    showGraph: 'Show Graph',
    graphTitle: 'Correlation Map',
    graphLegendLine: 'Solid: exact or strong causal link · Dashed: moderate or weak metadata',
    emptyTitle: 'Need at least two artifacts to compare',
    emptyBody:
      'Paste two or more IP addresses, ASNs, hostnames, User-Agents, or a multi-line log file on the Investigate screen to compute subnet overlap, similarities, and caveats.',
    tabAll: 'All Pairs',
    tabStrong: 'Exact & Strong',
    tabPayloads: 'Payloads',
    tabUrlsFiles: 'URLs & Files',
    tabIp: 'IP / Subnet',
    tabAsn: 'ASN',
    tabHostnames: 'Hostnames',
    tabUa: 'Headers / UA',
    tabUnrelated: 'Unrelated',
    evidenceFor: 'Evidence for potential relation',
    limitations: 'Limitations / Why they may NOT be related',
    sharedCharacteristics: 'Shared Characteristics',
    offlineChecks: 'Recommended Offline / CLI Verification',
    noPairsMatch: 'No relationship pairs match this filter.',
    subnetClusters: 'Shared Subnet Clusters (/24 IPv4 · /48 IPv6)',
    strengthExact: 'Exact',
    strengthStrong: 'Strong',
    strengthModerate: 'Moderate',
    strengthWeak: 'Weak',
    strengthUnrelated: 'Unrelated',
    uaHeaderNote: 'User-Agent (spoofable header)',
  },
  payloads: {
    title: 'Safe Static Payload Decoder',
    subtitle:
      'Safely unwrap Base64, PowerShell UTF-16LE, double URL-encoding, hex escapes, Unicode, HTML entities, char-code arrays, JWTs, and weak single-byte XOR obfuscation without executing code.',
    previewPrint: 'Preview Print Report',
    printPayloadReport: 'Print Payload Report',
    safetyTitle: 'Zero-Execution Static Analysis',
    safetyBody:
      'All payloads are handled as inert text with bounded length and layer limits. Nothing is evaluated, rendered as HTML, or transmitted over the network.',
    encryptionTitle: 'Encoding vs. True Encryption',
    encryptionBody:
      'Reversible encodings (Base64, Hex, URL, UTF-16LE, ROT13, single-byte XOR) can be decoded safely. Strong encryption (AES, RSA, ChaCha20) cannot be decrypted without the secret key.',
    detectedTitle: 'Encoded Payloads Detected in Active Log',
    trainingSamples: 'Training Samples:',
    emptyTitle: 'Paste an encoded payload or log line above to decode',
    emptyBody:
      'ZetaSHERLOCK never executes scripts. Auto-detected payloads from your active log appear above when available.',
    decodedHeader: 'Decoded Script / Output (Safe Inert Text)',
    copyText: 'Copy Text',
    intentHeader: 'Intent Summary (Plain-Language Static Assessment)',
    stepsHeader: 'What the script appears to do step-by-step',
    checklistHeader: 'Recommended follow-up investigation steps',
    findingsHeader: 'Matched Static Behavior Indicators',
    iocsHeader: 'Artifacts to Investigate',
    sendToRelationships: 'Send Artifacts to Relationships',
    hashesHeader: 'Chain-of-Custody Hashes (SHA-256)',
  },
  subnetLab: {
    title: 'Subnet & Pair Comparator',
    subtitle:
      'Offline bitwise math for IPv4/IPv6 CIDR inspection, membership testing, and quick A-vs-B comparison.',
    pairTitle: 'Quick Pair Comparator (IPv4, IPv6, ASN, or Hostname)',
    indicatorA: 'Indicator A',
    indicatorB: 'Indicator B',
    cidrTitle: 'CIDR Block Calculator & Membership Check',
    cidrLabel: 'CIDR Network (IPv4 or IPv6)',
    testIpLabel: 'Test IP Membership (Optional)',
    canonicalNetwork: 'Canonical Network',
    totalAddresses: 'Total Addresses',
    subnetMask: 'Subnet Mask',
    wildcardMask: 'Wildcard Mask',
    usableRange: 'Usable Host Range',
    broadcast: 'Broadcast',
    rirScope: 'RIR / Scope',
    invalidCidr:
      'Enter a valid IPv4 (e.g. 192.0.2.0/24) or IPv6 (e.g. 2001:db8::/32) CIDR block.',
  },
  live: {
    querying: 'Querying free open-source DNS, RDAP/WHOIS, and RIPEstat BGP records…',
    title: 'Live Open-Source Intelligence',
    correlateIp: 'Correlate resolved IP',
    bgpTitle: 'Live BGP Routing & Origin ASN',
    rdapTitle: 'Live WHOIS / RDAP Registration',
    ptrTitle: 'Live Reverse DNS (PTR)',
    dnsTitle: 'Live DNS Records',
    errorPrefix: 'Lookup error:',
  },
  report: {
    title: 'Printable Investigation Report',
    subtitle:
      'Customize report metadata below, then print to PDF/paper or export structured data.',
    printSavePdf: 'Print / Save PDF',
    reportTitle: 'Report Title',
    caseRef: 'Case Reference',
    analystName: 'Analyst Name',
    organization: 'Organization / Unit',
    analystNotes: 'Analyst Assessment Notes',
    emptyTitle: 'No active investigation to report',
    emptyBody:
      'Analyze a log file or indicator list first, then return here to customize and print a formal forensic report with MIT License attribution.',
    sec1: '1. Executive Overview',
    sec2: '2. Extracted Artifact Inventory',
    sec3: '3. Network & Subnet Groupings',
    sec4: '4. Relationship & Attribution Assessment',
    sec5: '5. Recommended Independent Verification Commands',
    sec6: '6. Static Encoded Payload Analysis (Zero-Execution)',
    colOrigin: 'Origin',
    colValue: 'Value',
    colSummary: 'Open-Source / Static Summary',
    attributionTitle: 'MIT License & Required Attribution (Link Back)',
  },
  email: {
    title: 'Email Z-Branded Report to Yourself (No Third-Party Servers)',
    subtitle:
      'ZetaSHERLOCK intentionally avoids third-party relays to protect sensitive logs, evidence integrity, and confidentiality. Send cleanly from your own Gmail or mail app with zero data touching an intermediary server.',
    recipientLabel: 'Your Email Address (Gmail, Outlook, or Work ID — cleared on close)',
    copyBranded: 'Copy Z-Branded Email (Paste in Gmail)',
    copiedBranded: 'Copied Z-Branded Email',
    downloadEml: 'Download .eml Draft (Full HTML + Z Logo)',
    openGmail: 'Open in Gmail',
    defaultMailApp: 'Default Mail App',
  },
  guide: {
    title: 'User Guide & Forensic Reference',
    subtitle: 'Practical reference covering IP math, RIRs, DNS, User-Agents, and safe static payload analysis.',
    searchPlaceholder: 'Search guide chapters...',
    englishNotice:
      'Interface controls are translated into your selected language. Technical reference chapters below are presented in English to preserve exact RFC, protocol, and legal terminology.',
  },
};

const es: TranslationDict = {
  ...en,
  nav: {
    investigate: 'Investigar',
    artifacts: 'Artefactos',
    correlations: 'Relaciones',
    payloads: 'Decodificador',
    subnetLab: 'Lab de Subredes',
    report: 'Imprimir Informe',
    guide: 'Guía de Usuario',
  },
  chrome: {
    language: 'Idioma',
    wipeSession: 'Borrar Sesión',
    lightMode: 'Tema Claro',
    darkMode: 'Tema Oscuro',
    zeroPersistence: 'Sin persistencia · Se borra al cerrar',
    printPdf: 'Imprimir PDF',
    printReport: 'Imprimir Informe',
    userGuide: 'Guía de Usuario',
    footerNote:
      'ZetaSHERLOCK · Sin claves API · Consultas opcionales RDAP/DoH/RIPEstat · Nada guardado (se borra al cerrar) · Licencia MIT · Atribuir con enlace',
  },
  artifactTypes: {
    ipv4: 'Dirección IPv4',
    ipv6: 'Dirección IPv6',
    cidr: 'Bloque CIDR',
    asn: 'ASN',
    hostname: 'Dominio / Host',
    url: 'URL',
    file_path: 'Ruta de Archivo',
    payload: 'Carga Decodificada',
    user_agent: 'User-Agent',
    hash: 'Hash de Archivo',
  },
  origin: {
    raw_log: 'Registro Original',
    http_request: 'Petición HTTP',
    decoded_payload: 'Carga Decodificada',
    both: 'Original + Carga',
  },
  common: {
    all: 'Todos',
    clear: 'Limpiar',
    copy: 'Copiar',
    copied: 'Copiado',
    refresh: 'Actualizar',
    goToInvestigate: 'Ir a Investigar',
    exportCsv: 'Exportar CSV',
    exportJson: 'Exportar JSON',
    emailReport: 'Enviar por Correo',
    backToLab: 'Volver al Lab',
  },
  investigate: {
    ...en.investigate,
    heroTitle: 'Inspeccione y correlacione artefactos de red o registros',
    heroSubtitle:
      'Arrastre un archivo de registro o pegue dominios, direcciones IP, rangos CIDR, ASN o User-Agent. Realice análisis y correlación instantánea sin conexión, o consulte WHOIS (RDAP), DNS-over-HTTPS y BGP/ASN gratuitos desde el navegador — sin claves API ni almacenamiento.',
    evidenceInput: 'Entrada de Evidencia',
    inputHint: 'Logs, IPs (v4/v6), CIDRs, ASNs, Dominios, User-Agents',
    uploadFile: 'Subir Archivo',
    privacyBar:
      'Consultas en vivo opcionales (DoH, RDAP IANA/ARIN, RIPEstat) · Sin claves API · Solo memoria RAM',
    analyzeOffline: 'Analizar Sin Conexión',
    analyzeLive: 'Analizar + WHOIS / DNS en Vivo',
    summaryTitle: 'Resumen de Investigación',
    inspectArtifacts: 'Ver Artefactos',
    openRelationshipLab: 'Abrir Lab de Relaciones',
    statUniqueArtifacts: 'Artefactos Únicos',
    statDecodedPayloads: 'Cargas Decodificadas',
    statRelationships: 'Relaciones Evaluadas',
    statSubnetClusters: 'Clústeres de Subred',
    notableCorrelations: 'Correlaciones Destacadas',
    viewAll: 'Ver todas',
    inlineDetailsTitle: 'Detalles de Artefactos',
    inlineDetailsSub: 'Extraídos con estándares RFC, IANA, RIR y reglas estáticas integradas.',
    openFullArtifacts: 'Abrir pestaña de Artefactos',
    decodedCalloutTitle: 'carga(s) codificada(s) decodificada(s) estáticamente',
    decodedCalloutSub: 'Extraídas sin ejecutar código. Revise capas, hashes SHA-256 e IOCs neutralizados.',
    openPayloadDecoder: 'Abrir Decodificador',
    samplesTitle: 'Cargar una Investigación de Ejemplo',
    samplesSubtitle: 'Pruebe el análisis de logs, subredes, ASN y detección de dominios similares.',
    runSample: 'Ejecutar ejemplo',
    cliHint: '¿Prefiere la terminal? Copie estos comandos locales:',
    errorEmpty: 'Pegue indicadores o cargue un archivo antes de analizar.',
  },
  artifacts: {
    ...en.artifacts,
    title: 'Inventario de Artefactos',
    shownSuffix: 'artefactos únicos mostrados',
    searchPlaceholder: 'Filtrar valor, RIR, organización...',
    emptyTitle: 'Aún no hay artefactos analizados',
    colType: 'Tipo',
    colArtifact: 'Artefacto',
    colHits: 'Veces',
    noMatches: 'Ningún artefacto coincide con el filtro.',
    sourceLabel: 'Origen',
    evidencePreview: 'Vista previa de línea',
    pullLive: 'Consultar WHOIS / DNS / ASN en Vivo',
  },
  correlations: {
    ...en.correlations,
    title: 'Laboratorio de Relaciones y Similitud',
    subtitle: 'Comparaciones deterministas que explican por qué los indicadores pueden—o no—estar relacionados.',
    hideGraph: 'Ocultar Gráfico',
    showGraph: 'Mostrar Gráfico',
    graphTitle: 'Mapa de Correlación',
    graphLegendLine: 'Sólida: vínculo causal fuerte o exacto · Punteada: metadatos débiles o moderados',
    tabAll: 'Todos',
    tabStrong: 'Exactos y Fuertes',
    tabPayloads: 'Cargas',
    tabUrlsFiles: 'URLs y Archivos',
    tabIp: 'IP / Subred',
    tabHostnames: 'Dominios',
    tabUa: 'Cabeceras / UA',
    tabUnrelated: 'Sin relación',
    evidenceFor: 'Evidencia a favor de la relación',
    limitations: 'Limitaciones / Por qué pueden NO estar relacionados',
    sharedCharacteristics: 'Características Compartidas',
    offlineChecks: 'Verificación Recomendada en Terminal',
    subnetClusters: 'Clústeres de Subred Compartidos (/24 IPv4 · /48 IPv6)',
    strengthExact: 'Exacta',
    strengthStrong: 'Fuerte',
    strengthModerate: 'Moderada',
    strengthWeak: 'Débil',
    strengthUnrelated: 'No relacionada',
    uaHeaderNote: 'User-Agent (cabecera falsificable)',
  },
  payloads: {
    ...en.payloads,
    title: 'Decodificador Estático Seguro',
    subtitle: 'Decodifique Base64, PowerShell UTF-16LE, doble URL-encoding, hex, Unicode, JWT y XOR simple sin ejecutar código.',
    previewPrint: 'Vista Previa',
    printPayloadReport: 'Imprimir Informe',
    safetyTitle: 'Análisis Estático Sin Ejecución',
    safetyBody: 'Todas las cargas se tratan como texto inerte. Nada se ejecuta, renderiza como HTML ni se envía por la red.',
    encryptionTitle: 'Codificación vs. Cifrado Real',
    encryptionBody: 'Las codificaciones reversibles pueden decodificarse. El cifrado fuerte (AES, RSA, ChaCha20) requiere la clave secreta.',
    detectedTitle: 'Cargas Codificadas Detectadas en el Registro',
    trainingSamples: 'Ejemplos de Entrenamiento:',
    emptyTitle: 'Pegue una carga codificada o línea de registro para decodificar',
    decodedHeader: 'Script / Salida Decodificada (Texto Inerte Seguro)',
    copyText: 'Copiar Texto',
    intentHeader: 'Resumen de Intención (Evaluación Estática)',
    stepsHeader: 'Qué parece hacer el script paso a paso',
    checklistHeader: 'Pasos de investigación recomendados',
    iocsHeader: 'Artefactos para Investigar',
    sendToRelationships: 'Enviar a Relaciones',
  },
  subnetLab: {
    ...en.subnetLab,
    title: 'Comparador de Subredes y Pares',
    subtitle: 'Cálculo binario local para IPv4/IPv6 CIDR, pertenencia y comparación directa A vs B.',
    pairTitle: 'Comparador Rápido (IPv4, IPv6, ASN o Dominio)',
    indicatorA: 'Indicador A',
    indicatorB: 'Indicador B',
    cidrTitle: 'Calculadora CIDR y Verificación de Pertenencia',
    cidrLabel: 'Red CIDR (IPv4 o IPv6)',
    testIpLabel: 'Probar IP (Opcional)',
    canonicalNetwork: 'Red Canónica',
    totalAddresses: 'Direcciones Totales',
    subnetMask: 'Máscara de Subred',
    wildcardMask: 'Máscara Wildcard',
    usableRange: 'Rango Utilizable',
    broadcast: 'Broadcast',
    rirScope: 'RIR / Alcance',
  },
  live: {
    querying: 'Consultando DNS, RDAP/WHOIS y BGP RIPEstat de código abierto…',
    title: 'Inteligencia en Vivo de Código Abierto',
    correlateIp: 'Correlacionar IP resuelta',
    bgpTitle: 'Enrutamiento BGP y ASN de Origen',
    rdapTitle: 'Registro WHOIS / RDAP en Vivo',
    ptrTitle: 'DNS Inverso (PTR) en Vivo',
    dnsTitle: 'Registros DNS en Vivo',
    errorPrefix: 'Error de consulta:',
  },
  report: {
    ...en.report,
    title: 'Informe de Investigación Imprimible',
    printSavePdf: 'Imprimir / Guardar PDF',
    reportTitle: 'Título del Informe',
    caseRef: 'Referencia del Caso',
    analystName: 'Analista',
    organization: 'Organización / Unidad',
    analystNotes: 'Notas del Analista',
    sec1: '1. Resumen Ejecutivo',
    sec2: '2. Inventario de Artefactos Extraídos',
    sec3: '3. Agrupaciones de Red y Subred',
    sec4: '4. Evaluación de Relaciones y Atribución',
    sec5: '5. Comandos Recomendados de Verificación',
    sec6: '6. Análisis Estático de Cargas Codificadas',
    colOrigin: 'Origen',
    colValue: 'Valor',
    colSummary: 'Resumen',
    attributionTitle: 'Licencia MIT y Atribución Requerida (Enlace)',
  },
  email: {
    ...en.email,
    title: 'Enviar Informe con Logo Z (Sin Servidores Externos)',
    recipientLabel: 'Su correo electrónico (se borra al cerrar)',
    copyBranded: 'Copiar Correo (Pegar en Gmail)',
    copiedBranded: 'Correo Copiado',
    downloadEml: 'Descargar Borrador .eml',
    openGmail: 'Abrir en Gmail',
    defaultMailApp: 'App de Correo',
  },
  guide: {
    ...en.guide,
    title: 'Guía de Usuario y Referencia Forense',
    searchPlaceholder: 'Buscar capítulos...',
    englishNotice:
      'La interfaz está traducida al español. Los capítulos técnicos de referencia se muestran en inglés para preservar la terminología exacta de RFC y protocolos.',
  },
};

const fr: TranslationDict = {
  ...en,
  nav: {
    investigate: 'Analyser',
    artifacts: 'Artefacts',
    correlations: 'Relations',
    payloads: 'Décodeur',
    subnetLab: 'Lab Sous-réseaux',
    report: 'Rapport PDF',
    guide: 'Guide Utilisateur',
  },
  chrome: {
    language: 'Langue',
    wipeSession: 'Effacer la session',
    lightMode: 'Thème clair',
    darkMode: 'Thème sombre',
    zeroPersistence: 'Aucune sauvegarde · Effacé à la fermeture',
    printPdf: 'Imprimer PDF',
    printReport: 'Imprimer le rapport',
    userGuide: 'Guide Utilisateur',
    footerNote:
      'ZetaSHERLOCK · Sans clé API · RDAP/DoH/RIPEstat optionnel · Rien sauvegardé · Licence MIT · Attribution requise',
  },
  artifactTypes: {
    ipv4: 'Adresse IPv4',
    ipv6: 'Adresse IPv6',
    cidr: 'Bloc CIDR',
    asn: 'ASN',
    hostname: 'Nom d’hôte',
    url: 'URL',
    file_path: 'Chemin de fichier',
    payload: 'Charge décodée',
    user_agent: 'User-Agent',
    hash: 'Empreinte (Hash)',
  },
  origin: {
    raw_log: 'Journal brut',
    http_request: 'Requête HTTP',
    decoded_payload: 'Charge décodée',
    both: 'Brut + Charge',
  },
  common: {
    all: 'Tous',
    clear: 'Effacer',
    copy: 'Copier',
    copied: 'Copié',
    refresh: 'Actualiser',
    goToInvestigate: 'Aller à Analyser',
    exportCsv: 'Exporter CSV',
    exportJson: 'Exporter JSON',
    emailReport: 'Envoyer par e-mail',
    backToLab: 'Retour au Lab',
  },
  investigate: {
    ...en.investigate,
    heroTitle: 'Inspectez et corrélez tout artefact réseau ou journal',
    heroSubtitle:
      'Déposez un fichier journal ou collez des domaines, adresses IP, blocs CIDR, ASN ou User-Agents. Analyse locale instantanée ou requêtes WHOIS (RDAP), DNS-over-HTTPS et BGP/ASN en direct — sans clé API ni sauvegarde.',
    evidenceInput: 'Saisie des preuves',
    uploadFile: 'Importer un fichier',
    analyzeOffline: 'Analyser hors ligne',
    analyzeLive: 'Analyser + WHOIS / DNS en direct',
    summaryTitle: 'Résumé de l’enquête',
    inspectArtifacts: 'Voir les artefacts',
    openRelationshipLab: 'Ouvrir les relations',
    statUniqueArtifacts: 'Artefacts uniques',
    statDecodedPayloads: 'Charges décodées',
    statRelationships: 'Relations évaluées',
    statSubnetClusters: 'Clusters sous-réseau',
    notableCorrelations: 'Corrélations notables',
    viewAll: 'Tout voir',
    openPayloadDecoder: 'Ouvrir le décodeur',
    samplesTitle: 'Charger un cas d’exemple',
    runSample: 'Lancer l’exemple',
  },
  artifacts: {
    ...en.artifacts,
    title: 'Inventaire des artefacts',
    searchPlaceholder: 'Filtrer valeur, RIR, organisation...',
    colType: 'Type',
    colArtifact: 'Artefact',
    colHits: 'Occurrences',
    sourceLabel: 'Source',
    pullLive: 'Interroger WHOIS / DNS / ASN',
  },
  correlations: {
    ...en.correlations,
    title: 'Laboratoire de relations et similarités',
    hideGraph: 'Masquer le graphe',
    showGraph: 'Afficher le graphe',
    graphTitle: 'Carte de corrélation',
    tabAll: 'Toutes',
    tabStrong: 'Exactes et fortes',
    tabPayloads: 'Charges',
    tabUrlsFiles: 'URLs et fichiers',
    tabHostnames: 'Domaines',
    tabUa: 'En-têtes / UA',
    tabUnrelated: 'Sans lien',
    evidenceFor: 'Indices de relation potentielle',
    limitations: 'Limites / Pourquoi ils peuvent ne PAS être liés',
    uaHeaderNote: 'User-Agent (falsifiable)',
  },
  payloads: {
    ...en.payloads,
    title: 'Décodeur statique sécurisé',
    decodedHeader: 'Script / Résultat décodé (texte inerte)',
    copyText: 'Copier le texte',
    intentHeader: 'Résumé d’intention (analyse statique)',
    stepsHeader: 'Étapes probables du script',
    checklistHeader: 'Vérifications recommandées',
    iocsHeader: 'Artefacts à investiguer',
    sendToRelationships: 'Envoyer vers Relations',
  },
  subnetLab: {
    ...en.subnetLab,
    title: 'Comparateur de sous-réseaux',
    indicatorA: 'Indicateur A',
    indicatorB: 'Indicateur B',
    cidrTitle: 'Calculateur CIDR',
    canonicalNetwork: 'Réseau canonique',
    totalAddresses: 'Total d’adresses',
    subnetMask: 'Masque de sous-réseau',
    wildcardMask: 'Masque générique',
    usableRange: 'Plage utilisable',
  },
  report: {
    ...en.report,
    title: 'Rapport d’enquête imprimable',
    printSavePdf: 'Imprimer / Enregistrer PDF',
    reportTitle: 'Titre du rapport',
    caseRef: 'Référence',
    analystName: 'Analyste',
    organization: 'Organisation',
    analystNotes: 'Notes de l’analyste',
    colOrigin: 'Origine',
    colValue: 'Valeur',
    colSummary: 'Résumé',
  },
  email: {
    ...en.email,
    title: 'Envoyer le rapport par e-mail (sans serveur tiers)',
    copyBranded: 'Copier l’e-mail (Coller dans Gmail)',
    downloadEml: 'Télécharger le brouillon .eml',
    openGmail: 'Ouvrir dans Gmail',
  },
  guide: {
    ...en.guide,
    title: 'Guide d’utilisation et référence forensique',
    englishNotice:
      'L’interface est traduite en français. Les chapitres techniques ci-dessous restent en anglais pour préserver la précision des termes RFC et protocoles.',
  },
};

const de: TranslationDict = {
  ...en,
  nav: {
    investigate: 'Untersuchen',
    artifacts: 'Artefakte',
    correlations: 'Beziehungen',
    payloads: 'Payload-Decoder',
    subnetLab: 'Subnetz-Labor',
    report: 'Bericht drucken',
    guide: 'Handbuch',
  },
  chrome: {
    language: 'Sprache',
    wipeSession: 'Sitzung löschen',
    lightMode: 'Helles Design',
    darkMode: 'Dunkles Design',
    zeroPersistence: 'Keine Speicherung · Beim Schließen gelöscht',
    printPdf: 'PDF drucken',
    printReport: 'Bericht drucken',
    userGuide: 'Handbuch',
    footerNote:
      'ZetaSHERLOCK · Keine API-Keys · Optionales RDAP/DoH/RIPEstat · Nichts gespeichert · MIT-Lizenz · Namensnennung mit Link',
  },
  artifactTypes: {
    ipv4: 'IPv4-Adresse',
    ipv6: 'IPv6-Adresse',
    cidr: 'CIDR-Block',
    asn: 'ASN',
    hostname: 'Hostname',
    url: 'URL',
    file_path: 'Dateipfad',
    payload: 'Dekodierte Payload',
    user_agent: 'User-Agent',
    hash: 'Datei-Hash',
  },
  origin: {
    raw_log: 'Roh-Log',
    http_request: 'HTTP-Anfrage',
    decoded_payload: 'Dekodierte Payload',
    both: 'Roh + Payload',
  },
  common: {
    all: 'Alle',
    clear: 'Leeren',
    copy: 'Kopieren',
    copied: 'Kopiert',
    refresh: 'Aktualisieren',
    goToInvestigate: 'Zur Untersuchung',
    exportCsv: 'CSV exportieren',
    exportJson: 'JSON exportieren',
    emailReport: 'Per E-Mail senden',
    backToLab: 'Zurück zum Labor',
  },
  investigate: {
    ...en.investigate,
    heroTitle: 'Netzwerk- und Log-Artefakte sicher analysieren und korrelieren',
    uploadFile: 'Datei hochladen',
    analyzeOffline: 'Offline analysieren',
    analyzeLive: 'Analysieren + Live WHOIS / DNS',
    summaryTitle: 'Untersuchungsübersicht',
    statUniqueArtifacts: 'Eindeutige Artefakte',
    statDecodedPayloads: 'Dekodierte Payloads',
    statRelationships: 'Bewertete Beziehungen',
    statSubnetClusters: 'Subnetz-Cluster',
    samplesTitle: 'Beispieluntersuchung laden',
    runSample: 'Beispiel starten',
  },
  artifacts: {
    ...en.artifacts,
    title: 'Artefakt-Inventar',
    searchPlaceholder: 'Wert, RIR, Organisation filtern...',
    colType: 'Typ',
    colArtifact: 'Artefakt',
    colHits: 'Treffer',
  },
  correlations: {
    ...en.correlations,
    title: 'Beziehungs- & Ähnlichkeitslabor',
    hideGraph: 'Graph ausblenden',
    showGraph: 'Graph anzeigen',
    graphTitle: 'Korrelationskarte',
    evidenceFor: 'Hinweise auf einen Zusammenhang',
    limitations: 'Einschränkungen / Warum KEIN Zusammenhang bestehen muss',
    uaHeaderNote: 'User-Agent (fälschbar)',
  },
  payloads: {
    ...en.payloads,
    title: 'Sicherer statischer Payload-Decoder',
    decodedHeader: 'Dekodiertes Skript / Ausgabe (sicherer Text)',
    copyText: 'Text kopieren',
    intentHeader: 'Absichts-Zusammenfassung (statisch)',
  },
  subnetLab: {
    ...en.subnetLab,
    title: 'Subnetz- & Paar-Vergleich',
    indicatorA: 'Indikator A',
    indicatorB: 'Indikator B',
    cidrTitle: 'CIDR-Rechner & Mitgliedschaftstest',
  },
  report: {
    ...en.report,
    title: 'Druckbarer Untersuchungsbericht',
    printSavePdf: 'Drucken / PDF speichern',
    colOrigin: 'Herkunft',
    colValue: 'Wert',
    colSummary: 'Zusammenfassung',
  },
  guide: {
    ...en.guide,
    title: 'Benutzerhandbuch & Forensik-Referenz',
    englishNotice:
      'Die Benutzeroberfläche ist auf Deutsch verfügbar. Die technischen Referenzkapitel bleiben auf Englisch, um exakte RFC- und Protokollbegriffe zu bewahren.',
  },
};

const pt: TranslationDict = {
  ...en,
  nav: {
    investigate: 'Investigar',
    artifacts: 'Artefatos',
    correlations: 'Relações',
    payloads: 'Decodificador',
    subnetLab: 'Lab de Sub-redes',
    report: 'Imprimir Relatório',
    guide: 'Guia do Usuário',
  },
  chrome: {
    language: 'Idioma',
    wipeSession: 'Limpar Sessão',
    lightMode: 'Tema Claro',
    darkMode: 'Tema Escuro',
    zeroPersistence: 'Sem persistência · Apagado ao fechar',
    printPdf: 'Imprimir PDF',
    printReport: 'Imprimir Relatório',
    userGuide: 'Guia do Usuário',
    footerNote:
      'ZetaSHERLOCK · Sem chaves API · RDAP/DoH/RIPEstat opcional · Nada salvo · Licença MIT · Atribuição com link',
  },
  artifactTypes: {
    ipv4: 'Endereço IPv4',
    ipv6: 'Endereço IPv6',
    cidr: 'Bloco CIDR',
    asn: 'ASN',
    hostname: 'Domínio / Host',
    url: 'URL',
    file_path: 'Caminho de Arquivo',
    payload: 'Payload Decodificado',
    user_agent: 'User-Agent',
    hash: 'Hash de Arquivo',
  },
  origin: {
    raw_log: 'Log Original',
    http_request: 'Requisição HTTP',
    decoded_payload: 'Payload Decodificado',
    both: 'Original + Payload',
  },
  common: {
    all: 'Todos',
    clear: 'Limpar',
    copy: 'Copiar',
    copied: 'Copiado',
    refresh: 'Atualizar',
    goToInvestigate: 'Ir para Investigar',
    exportCsv: 'Exportar CSV',
    exportJson: 'Exportar JSON',
    emailReport: 'Enviar por E-mail',
    backToLab: 'Voltar ao Lab',
  },
  investigate: {
    ...en.investigate,
    heroTitle: 'Inspecione e correlacione artefatos de rede ou logs',
    uploadFile: 'Enviar Arquivo',
    analyzeOffline: 'Analisar Offline',
    analyzeLive: 'Analisar + WHOIS / DNS ao Vivo',
    summaryTitle: 'Resumo da Investigação',
    statUniqueArtifacts: 'Artefatos Únicos',
    statDecodedPayloads: 'Payloads Decodificados',
    statRelationships: 'Relações Avaliadas',
    statSubnetClusters: 'Clusters de Sub-rede',
    samplesTitle: 'Carregar Exemplo',
    runSample: 'Executar exemplo',
  },
  correlations: {
    ...en.correlations,
    title: 'Laboratório de Relações e Similaridade',
    graphTitle: 'Mapa de Correlação',
    evidenceFor: 'Evidências de possível relação',
    limitations: 'Limitações / Por que podem NÃO estar relacionados',
    uaHeaderNote: 'User-Agent (falsificável)',
  },
  payloads: {
    ...en.payloads,
    title: 'Decodificador Estático Seguro',
    decodedHeader: 'Script / Saída Decodificada (Texto Inerte)',
    copyText: 'Copiar Texto',
    intentHeader: 'Resumo de Intenção (Avaliação Estática)',
  },
  report: {
    ...en.report,
    title: 'Relatório de Investigação Imprimível',
    printSavePdf: 'Imprimir / Salvar PDF',
    colOrigin: 'Origem',
    colValue: 'Valor',
    colSummary: 'Resumo',
  },
  guide: {
    ...en.guide,
    title: 'Guia do Usuário e Referência Forense',
    englishNotice:
      'A interface está traduzida para o português. Os capítulos técnicos abaixo permanecem em inglês para preservar a terminologia exata de RFCs e protocolos.',
  },
};

const zh: TranslationDict = {
  ...en,
  nav: {
    investigate: '调查分析',
    artifacts: '证据指标',
    correlations: '关联关系',
    payloads: '载荷解码器',
    subnetLab: '子网实验室',
    report: '打印报告',
    guide: '用户指南',
  },
  chrome: {
    language: '语言',
    wipeSession: '清空会话',
    lightMode: '浅色外观',
    darkMode: '深色外观',
    zeroPersistence: '零持久化 · 关闭即清除',
    printPdf: '打印 PDF',
    printReport: '打印报告',
    userGuide: '用户指南',
    footerNote:
      'ZetaSHERLOCK · 无需 API 密钥 · 可选实时 RDAP/DoH/RIPEstat · 不保存任何数据 · MIT 许可 · 保留链接署名',
  },
  artifactTypes: {
    ipv4: 'IPv4 地址',
    ipv6: 'IPv6 地址',
    cidr: 'CIDR 网段',
    asn: 'ASN',
    hostname: '域名 / 主机名',
    url: 'URL',
    file_path: '文件路径',
    payload: '已解码载荷',
    user_agent: 'User-Agent',
    hash: '文件哈希',
  },
  origin: {
    raw_log: '原始日志',
    http_request: 'HTTP 请求',
    decoded_payload: '解码载荷',
    both: '原始 + 载荷',
  },
  common: {
    all: '全部',
    clear: '清除',
    copy: '复制',
    copied: '已复制',
    refresh: '刷新',
    goToInvestigate: '前往调查分析',
    exportCsv: '导出 CSV',
    exportJson: '导出 JSON',
    emailReport: '邮件报告',
    backToLab: '返回实验室',
  },
  investigate: {
    ...en.investigate,
    heroTitle: '离线检查并关联任意网络或日志指标',
    heroSubtitle:
      '拖入日志文件或粘贴域名、IP 地址、CIDR 网段、ASN 或 User-Agent。立即执行本地分析与关联，或按需启用免费开源的实时 WHOIS (RDAP)、DNS-over-HTTPS 和 BGP/ASN 查询 — 无需 API 密钥，不保存数据。',
    evidenceInput: '证据输入',
    uploadFile: '上传文件',
    analyzeOffline: '离线分析',
    analyzeLive: '分析 + 实时 WHOIS / DNS',
    summaryTitle: '调查摘要',
    inspectArtifacts: '查看指标',
    openRelationshipLab: '打开关联实验室',
    statUniqueArtifacts: '唯一指标',
    statDecodedPayloads: '已解码载荷',
    statRelationships: '已评估关系',
    statSubnetClusters: '子网聚类',
    notableCorrelations: '重点关联发现',
    viewAll: '查看全部',
    openPayloadDecoder: '打开解码器',
    samplesTitle: '加载示例调查',
    runSample: '运行示例',
  },
  artifacts: {
    ...en.artifacts,
    title: '指标清单',
    searchPlaceholder: '搜索值、RIR、组织或标签...',
    colType: '类型',
    colArtifact: '指标',
    colHits: '次数',
    sourceLabel: '来源',
    pullLive: '查询实时 WHOIS / DNS / ASN',
  },
  correlations: {
    ...en.correlations,
    title: '关联与相似度实验室',
    hideGraph: '隐藏图谱',
    showGraph: '显示图谱',
    graphTitle: '关联图谱',
    tabAll: '全部',
    tabStrong: '精确与强关联',
    tabPayloads: '载荷',
    tabUrlsFiles: 'URL 与文件',
    tabHostnames: '域名',
    tabUa: '请求头 / UA',
    tabUnrelated: '无关联',
    evidenceFor: '支持关联的证据',
    limitations: '局限性 / 可能无关的原因',
    uaHeaderNote: 'User-Agent（可伪造请求头）',
  },
  payloads: {
    ...en.payloads,
    title: '安全静态载荷解码器',
    decodedHeader: '解码后的脚本/输出（安全纯文本）',
    copyText: '复制文本',
    intentHeader: '意图摘要（静态评估）',
    stepsHeader: '脚本可能的执行步骤',
    checklistHeader: '建议的后续排查步骤',
    iocsHeader: '待调查指标',
    sendToRelationships: '发送至关联图谱',
  },
  subnetLab: {
    ...en.subnetLab,
    title: '子网与指标对比工具',
    indicatorA: '指标 A',
    indicatorB: '指标 B',
    cidrTitle: 'CIDR 计算器与归属检测',
    canonicalNetwork: '标准网络地址',
    totalAddresses: '地址总数',
    subnetMask: '子网掩码',
    wildcardMask: '反掩码',
    usableRange: '可用主机范围',
  },
  report: {
    ...en.report,
    title: '可打印调查报告',
    printSavePdf: '打印 / 保存 PDF',
    reportTitle: '报告标题',
    caseRef: '案件编号',
    analystName: '分析人员',
    organization: '所属机构',
    analystNotes: '分析备注',
    colOrigin: '来源',
    colValue: '值',
    colSummary: '摘要',
  },
  guide: {
    ...en.guide,
    title: '用户指南与取证参考',
    englishNotice: '界面已切换为中文。下方技术参考章节保留英文，以确保 RFC 与协议术语准确无误。',
  },
};

const ja: TranslationDict = {
  ...en,
  nav: {
    investigate: '調査',
    artifacts: 'アーティファクト',
    correlations: '関連性',
    payloads: 'ペイロード解析',
    subnetLab: 'サブネット比較',
    report: 'レポート印刷',
    guide: 'ユーザーガイド',
  },
  chrome: {
    language: '言語',
    wipeSession: 'セッション消去',
    lightMode: 'ライトモード',
    darkMode: 'ダークモード',
    zeroPersistence: '保存なし · 閉じると消去',
    printPdf: 'PDF 印刷',
    printReport: 'レポート印刷',
    userGuide: 'ユーザーガイド',
    footerNote:
      'ZetaSHERLOCK · APIキー不要 · 任意のリアルタイム RDAP/DoH/RIPEstat · データ非保存 · MITライセンス · リンク帰属表示',
  },
  artifactTypes: {
    ipv4: 'IPv4 アドレス',
    ipv6: 'IPv6 アドレス',
    cidr: 'CIDR ブロック',
    asn: 'ASN',
    hostname: 'ホスト名 / ドメイン',
    url: 'URL',
    file_path: 'ファイルパス',
    payload: 'デコード済みペイロード',
    user_agent: 'User-Agent',
    hash: 'ファイルハッシュ',
  },
  origin: {
    raw_log: '生ログ',
    http_request: 'HTTP リクエスト',
    decoded_payload: 'デコード済み',
    both: '生ログ + ペイロード',
  },
  common: {
    all: 'すべて',
    clear: 'クリア',
    copy: 'コピー',
    copied: 'コピー済み',
    refresh: '更新',
    goToInvestigate: '調査画面へ',
    exportCsv: 'CSV 出力',
    exportJson: 'JSON 出力',
    emailReport: 'メール送信',
    backToLab: '解析画面へ戻る',
  },
  investigate: {
    ...en.investigate,
    heroTitle: 'ネットワークやログの指標を安全に解析・相関分析',
    uploadFile: 'ファイルをアップロード',
    analyzeOffline: 'オフライン解析',
    analyzeLive: '解析 + ライブ WHOIS / DNS',
    summaryTitle: '調査サマリー',
    statUniqueArtifacts: '固有アーティファクト',
    statDecodedPayloads: 'デコード済みペイロード',
    statRelationships: '評価した関連性',
    statSubnetClusters: 'サブネットクラスタ',
    samplesTitle: 'サンプル調査を読み込む',
    runSample: 'サンプル実行',
  },
  correlations: {
    ...en.correlations,
    title: '関連性・類似性ラボ',
    graphTitle: '相関マップ',
    hideGraph: 'グラフを隠す',
    showGraph: 'グラフを表示',
    evidenceFor: '関連を示唆する根拠',
    limitations: '注意点 / 無関係である可能性',
    uaHeaderNote: 'User-Agent（偽装可能）',
  },
  payloads: {
    ...en.payloads,
    title: '安全な静的ペイロードデコーダー',
    decodedHeader: 'デコード済みスクリプト（安全なテキスト）',
    copyText: 'テキストをコピー',
    intentHeader: '意図サマリー（静的評価）',
  },
  report: {
    ...en.report,
    title: '印刷用調査レポート',
    printSavePdf: '印刷 / PDF 保存',
    colOrigin: '由来',
    colValue: '値',
    colSummary: '概要',
  },
  guide: {
    ...en.guide,
    title: 'ユーザーガイド・リファレンス',
    englishNotice:
      'インターフェースは日本語で表示されています。RFCおよびプロトコル用語の正確さを保つため、技術リファレンス本文は英語で記載されています。',
  },
};

const hi: TranslationDict = {
  ...en,
  nav: {
    investigate: 'जाँच करें',
    artifacts: 'आर्टिफैक्ट्स',
    correlations: 'संबंध',
    payloads: 'पेलोड डिकोडर',
    subnetLab: 'सबनेट लैब',
    report: 'रिपोर्ट प्रिंट',
    guide: 'उपयोगकर्ता गाइड',
  },
  chrome: {
    language: 'भाषा',
    wipeSession: 'सत्र मिटाएँ',
    lightMode: 'लाइट थीम',
    darkMode: 'डार्क थीम',
    zeroPersistence: 'कोई डेटा सेव नहीं · बंद करने पर साफ़',
    printPdf: 'PDF प्रिंट करें',
    printReport: 'रिपोर्ट प्रिंट करें',
    userGuide: 'उपयोगकर्ता गाइड',
    footerNote:
      'ZetaSHERLOCK · बिना API कुंजी · वैकल्पिक लाइव RDAP/DoH/RIPEstat · कुछ भी सेव नहीं होता · MIT लाइसेंस · लिंक के साथ श्रेय दें',
  },
  artifactTypes: {
    ipv4: 'IPv4 पता',
    ipv6: 'IPv6 पता',
    cidr: 'CIDR ब्लॉक',
    asn: 'ASN',
    hostname: 'डोमेन / होस्टनाम',
    url: 'URL',
    file_path: 'फ़ाइल पथ',
    payload: 'डिकोड किया गया पेलोड',
    user_agent: 'User-Agent',
    hash: 'फ़ाइल हैश',
  },
  origin: {
    raw_log: 'मूल लॉग',
    http_request: 'HTTP अनुरोध',
    decoded_payload: 'डिकोड पेलोड',
    both: 'मूल + पेलोड',
  },
  common: {
    all: 'सभी',
    clear: 'साफ़ करें',
    copy: 'कॉपी करें',
    copied: 'कॉपी हो गया',
    refresh: 'रीफ़्रेश',
    goToInvestigate: 'जाँच स्क्रीन पर जाएँ',
    exportCsv: 'CSV निर्यात',
    exportJson: 'JSON निर्यात',
    emailReport: 'ईमेल रिपोर्ट',
    backToLab: 'लैब पर लौटें',
  },
  investigate: {
    ...en.investigate,
    heroTitle: 'किसी भी नेटवर्क या लॉग आर्टिफैक्ट की ऑफ़लाइन जाँच और सहसंबंध करें',
    uploadFile: 'फ़ाइल अपलोड करें',
    analyzeOffline: 'ऑफ़लाइन विश्लेषण करें',
    analyzeLive: 'विश्लेषण + लाइव WHOIS / DNS',
    summaryTitle: 'जाँच सारांश',
    statUniqueArtifacts: 'अद्वितीय आर्टिफैक्ट्स',
    statDecodedPayloads: 'डिकोड पेलोड',
    statRelationships: 'मूल्यांकित संबंध',
    statSubnetClusters: 'सबनेट क्लस्टर',
    samplesTitle: 'उदाहरण जाँच लोड करें',
    runSample: 'उदाहरण चलाएँ',
  },
  correlations: {
    ...en.correlations,
    title: 'संबंध और समानता लैब',
    graphTitle: 'सहसंबंध मानचित्र',
    hideGraph: 'ग्राफ़ छिपाएँ',
    showGraph: 'ग्राफ़ दिखाएँ',
    evidenceFor: 'संभावित संबंध के प्रमाण',
    limitations: 'सीमाएँ / वे संबंधित क्यों नहीं हो सकते',
    uaHeaderNote: 'User-Agent (बदला जा सकने वाला हेडर)',
  },
  payloads: {
    ...en.payloads,
    title: 'सुरक्षित स्टैटिक पेलोड डिकोडर',
    decodedHeader: 'डिकोड की गई स्क्रिप्ट (सुरक्षित टेक्स्ट)',
    copyText: 'टेक्स्ट कॉपी करें',
    intentHeader: 'उद्देश्य सारांश (स्टैटिक मूल्यांकन)',
  },
  report: {
    ...en.report,
    title: 'प्रिंट करने योग्य जाँच रिपोर्ट',
    printSavePdf: 'प्रिंट / PDF सहेजें',
    colOrigin: 'स्रोत',
    colValue: 'मान',
    colSummary: 'सारांश',
  },
  guide: {
    ...en.guide,
    title: 'उपयोगकर्ता गाइड और फ़ोरेंसिक संदर्भ',
    englishNotice:
      'इंटरफ़ेस हिन्दी में उपलब्ध है। सटीक RFC और प्रोटोकॉल शब्दावली बनाए रखने के लिए नीचे दिए गए तकनीकी अध्याय अंग्रेज़ी में रखे गए हैं।',
  },
};

const ar: TranslationDict = {
  ...en,
  nav: {
    investigate: 'التحقيق',
    artifacts: 'المؤشرات',
    correlations: 'العلاقات',
    payloads: 'فك التشفير',
    subnetLab: 'مختبر الشبكات',
    report: 'طباعة التقرير',
    guide: 'دليل الاستخدام',
  },
  chrome: {
    language: 'اللغة',
    wipeSession: 'مسح الجلسة',
    lightMode: 'المظهر الفاتح',
    darkMode: 'المظهر الداكن',
    zeroPersistence: 'بلا تخزين · يُمسح عند الإغلاق',
    printPdf: 'طباعة PDF',
    printReport: 'طباعة التقرير',
    userGuide: 'دليل الاستخدام',
    footerNote:
      'ZetaSHERLOCK · بدون مفاتيح API · استعلامات RDAP/DoH/RIPEstat اختيارية · لا يتم حفظ أي بيانات · رخصة MIT · يرجى الإسناد مع الرابط',
  },
  artifactTypes: {
    ipv4: 'عنوان IPv4',
    ipv6: 'عنوان IPv6',
    cidr: 'نطاق CIDR',
    asn: 'ASN',
    hostname: 'نطاق / مضيف',
    url: 'رابط URL',
    file_path: 'مسار ملف',
    payload: 'حمولة مفكوكة',
    user_agent: 'User-Agent',
    hash: 'بصمة ملف (Hash)',
  },
  origin: {
    raw_log: 'السجل الأصلي',
    http_request: 'طلب HTTP',
    decoded_payload: 'حمولة مفكوكة',
    both: 'أصلي + حمولة',
  },
  common: {
    all: 'الكل',
    clear: 'مسح',
    copy: 'نسخ',
    copied: 'تم النسخ',
    refresh: 'تحديث',
    goToInvestigate: 'الانتقال للتحقيق',
    exportCsv: 'تصدير CSV',
    exportJson: 'تصدير JSON',
    emailReport: 'إرسال بالبريد',
    backToLab: 'العودة للمختبر',
  },
  investigate: {
    ...en.investigate,
    heroTitle: 'فحص وربط أي مؤشر شبكي أو سجل دون اتصال',
    uploadFile: 'رفع ملف',
    analyzeOffline: 'تحليل محلي',
    analyzeLive: 'تحليل + WHOIS / DNS مباشر',
    summaryTitle: 'ملخص التحقيق',
    statUniqueArtifacts: 'المؤشرات الفريدة',
    statDecodedPayloads: 'الحمولات المفكوكة',
    statRelationships: 'العلاقات المُقيّمة',
    statSubnetClusters: 'مجموعات الشبكات',
    samplesTitle: 'تحميل تحقيق تجريبي',
    runSample: 'تشغيل المثال',
  },
  correlations: {
    ...en.correlations,
    title: 'مختبر العلاقات والتشابه',
    graphTitle: 'خريطة الارتباط',
    hideGraph: 'إخفاء المخطط',
    showGraph: 'إظهار المخطط',
    evidenceFor: 'أدلة تدعم الارتباط المحتمل',
    limitations: 'القيود / لماذا قد لا يكونان مرتبطين',
    uaHeaderNote: 'User-Agent (ترويسة قابلة للتزوير)',
  },
  payloads: {
    ...en.payloads,
    title: 'محلل وفك ترميز الحمولات الآمن',
    decodedHeader: 'النص البرمجي المفكوك (نص آمن غير منفذ)',
    copyText: 'نسخ النص',
    intentHeader: 'ملخص القصد (تقييم ثابت)',
  },
  report: {
    ...en.report,
    title: 'تقرير تحقيق قابل للطباعة',
    printSavePdf: 'طباعة / حفظ PDF',
    colOrigin: 'المصدر',
    colValue: 'القيمة',
    colSummary: 'الملخص',
  },
  guide: {
    ...en.guide,
    title: 'دليل الاستخدام والمرجع الجنائي الرقمي',
    englishNotice:
      'الواجهة مترجمة إلى العربية وتدعم اتجاه القراءة من اليمين إلى اليسار. تبقى الفصول التقنية أدناه باللغة الإنجليزية للحفاظ على دقة مصطلحات RFC والبروتوكولات.',
  },
};

const ru: TranslationDict = {
  ...en,
  nav: {
    investigate: 'Анализ',
    artifacts: 'Артефакты',
    correlations: 'Связи',
    payloads: 'Декодер',
    subnetLab: 'Лаборатория подсетей',
    report: 'Отчёт PDF',
    guide: 'Справка',
  },
  chrome: {
    language: 'Язык',
    wipeSession: 'Очистить сессию',
    lightMode: 'Светлая тема',
    darkMode: 'Тёмная тема',
    zeroPersistence: 'Без сохранения · Очищается при закрытии',
    printPdf: 'Печать PDF',
    printReport: 'Печать отчёта',
    userGuide: 'Справка',
    footerNote:
      'ZetaSHERLOCK · Без API-ключей · Опциональные RDAP/DoH/RIPEstat · Ничего не сохраняется · Лицензия MIT · Указывайте ссылку',
  },
  artifactTypes: {
    ipv4: 'Адрес IPv4',
    ipv6: 'Адрес IPv6',
    cidr: 'Блок CIDR',
    asn: 'ASN',
    hostname: 'Домен / Хост',
    url: 'URL',
    file_path: 'Путь к файлу',
    payload: 'Декодированная нагрузка',
    user_agent: 'User-Agent',
    hash: 'Хэш файла',
  },
  origin: {
    raw_log: 'Исходный лог',
    http_request: 'HTTP-запрос',
    decoded_payload: 'Декодированная нагрузка',
    both: 'Лог + Нагрузка',
  },
  common: {
    all: 'Все',
    clear: 'Очистить',
    copy: 'Копировать',
    copied: 'Скопировано',
    refresh: 'Обновить',
    goToInvestigate: 'К анализу',
    exportCsv: 'Экспорт CSV',
    exportJson: 'Экспорт JSON',
    emailReport: 'Отчёт на почту',
    backToLab: 'Назад в лабораторию',
  },
  investigate: {
    ...en.investigate,
    heroTitle: 'Безопасный анализ и корреляция сетевых и лог-артефактов',
    uploadFile: 'Загрузить файл',
    analyzeOffline: 'Анализ офлайн',
    analyzeLive: 'Анализ + Live WHOIS / DNS',
    summaryTitle: 'Сводка расследования',
    statUniqueArtifacts: 'Уникальные артефакты',
    statDecodedPayloads: 'Декодированные нагрузки',
    statRelationships: 'Оценённые связи',
    statSubnetClusters: 'Кластеры подсетей',
    samplesTitle: 'Загрузить пример',
    runSample: 'Запустить пример',
  },
  correlations: {
    ...en.correlations,
    title: 'Лаборатория связей и сходства',
    graphTitle: 'Карта корреляции',
    hideGraph: 'Скрыть граф',
    showGraph: 'Показать граф',
    evidenceFor: 'Признаки возможной связи',
    limitations: 'Ограничения / Почему могут быть НЕ связаны',
    uaHeaderNote: 'User-Agent (подделываемый заголовок)',
  },
  payloads: {
    ...en.payloads,
    title: 'Безопасный статический декодер',
    decodedHeader: 'Декодированный скрипт (безопасный текст)',
    copyText: 'Копировать текст',
    intentHeader: 'Сводка намерений (статическая оценка)',
  },
  report: {
    ...en.report,
    title: 'Отчёт для печати',
    printSavePdf: 'Печать / Сохранить PDF',
    colOrigin: 'Источник',
    colValue: 'Значение',
    colSummary: 'Сводка',
  },
  guide: {
    ...en.guide,
    title: 'Руководство пользователя и справочник',
    englishNotice:
      'Интерфейс переведён на русский язык. Технические разделы ниже приведены на английском языке для точного сохранения терминологии RFC и протоколов.',
  },
};

export const TRANSLATIONS: Record<LanguageCode, TranslationDict> = {
  en,
  es,
  fr,
  de,
  pt,
  zh,
  ja,
  hi,
  ar,
  ru,
};
