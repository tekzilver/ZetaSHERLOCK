interface ZetaLogoProps {
  size?: number;
  className?: string;
}

/**
 * ZetaSHERLOCK geometric Z emblem.
 * Depicts forensic correlation: two distinct endpoints linked across a Z-trace
 * diagonal, bisected by an inspection reticle/lens ring representing offline analysis.
 */
export function ZetaLogo({ size = 36, className = '' }: ZetaLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      role="img"
      aria-label="ZetaSHERLOCK Z logo depicting forensic network correlation"
    >
      {/* Clean rounded forensic tile */}
      <rect
        x="1"
        y="1"
        width="46"
        height="46"
        rx="10"
        className="fill-slate-900 dark:fill-slate-100"
      />
      {/* Subtle coordinate crosshair hairlines inside tile */}
      <path
        d="M24 7V41M7 24H41"
        className="stroke-slate-700/60 dark:stroke-slate-300/70"
        strokeWidth="0.75"
        strokeDasharray="2 3"
      />
      {/* Primary Z trace path connecting upper-left & lower-right endpoints */}
      <path
        d="M12.5 13.5H35.5L12.5 34.5H35.5"
        className="stroke-white dark:stroke-slate-900"
        strokeWidth="3.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      {/* Magnifying reticle lens centered on the Z correlation diagonal */}
      <circle
        cx="24"
        cy="24"
        r="7.2"
        className="fill-slate-900 stroke-sky-400 dark:fill-slate-100 dark:stroke-sky-700"
        strokeWidth="2"
      />
      {/* Handle notch suggesting Sherlock magnifying glass along diagonal */}
      <path
        d="M29.2 29.2L32.8 32.8"
        className="stroke-sky-400 dark:stroke-sky-700"
        strokeWidth="2"
        strokeLinecap="round"
      />
      {/* Focal point inside lens */}
      <circle cx="24" cy="24" r="2" className="fill-white dark:fill-slate-900" />
      {/* Network correlation endpoint nodes */}
      <circle
        cx="12.5"
        cy="13.5"
        r="2.9"
        className="fill-sky-400 dark:fill-sky-700"
      />
      <circle
        cx="35.5"
        cy="13.5"
        r="1.9"
        className="fill-slate-300 dark:fill-slate-500"
      />
      <circle
        cx="12.5"
        cy="34.5"
        r="1.9"
        className="fill-slate-300 dark:fill-slate-500"
      />
      <circle
        cx="35.5"
        cy="34.5"
        r="2.9"
        className="fill-sky-400 dark:fill-sky-700"
      />
    </svg>
  );
}
