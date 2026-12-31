/** The pentrail mark: a P whose bowl is a target, on a trail of recorded steps. One red
 *  point, the target's centre; the rest in the text colour, so it sits in both themes. */
export function Logo({ size = 24 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" style={{ flex: "none" }}>
      <g stroke="currentColor" strokeWidth="3.6" strokeLinecap="round" fill="none">
        <path d="M7 4v15" />
        <circle cx="16" cy="11.5" r="7.5" />
      </g>
      <circle cx="7" cy="24.4" r="1.9" fill="currentColor" />
      <circle cx="7" cy="29.6" r="1.9" fill="currentColor" />
      <circle cx="16" cy="11.5" r="2.9" fill="var(--brand)" />
    </svg>
  );
}

/** PeTe's mark: the same target, as a reticle. */
export function PeteMark({ size = 20 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" style={{ flex: "none" }}>
      <g stroke="currentColor" strokeWidth="3" strokeLinecap="round" fill="none">
        <circle cx="16" cy="16" r="8.4" />
        <path d="M16 2.8v5M16 24.2v5M2.8 16h5M24.2 16h5" />
      </g>
      <circle cx="16" cy="16" r="2.9" fill="var(--brand)" />
    </svg>
  );
}

/** The slash between the brand and the breadcrumb, as on GitHub and Vercel. */
export function Slash({ size = 22 }: { size?: number }) {
  return (
    <svg className="slash" width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <path d="M16.88 3.549 7.12 20.451" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" fill="none" />
    </svg>
  );
}
