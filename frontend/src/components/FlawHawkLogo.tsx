export function FlawHawkLogo({
  className = 'w-9 h-9',
  framed = true,
}: {
  className?: string
  framed?: boolean
}) {
  return (
    <svg
      viewBox="0 0 128 128"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="FlawHawk logo"
    >
      <defs>
        <linearGradient id="fh_logo_bg" x1="12" y1="8" x2="116" y2="120" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0B1220" />
          <stop offset="100%" stopColor="#04060C" />
        </linearGradient>
        <linearGradient id="fh_logo_rim" x1="16" y1="12" x2="112" y2="116" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#22D3EE" stopOpacity="0.95" />
          <stop offset="55%" stopColor="#0EA5E9" stopOpacity="0.55" />
          <stop offset="100%" stopColor="#A855F7" stopOpacity="0.75" />
        </linearGradient>
      </defs>
      {framed && (
        <>
          <rect x="4" y="4" width="120" height="120" rx="26" fill="url(#fh_logo_bg)" stroke="url(#fh_logo_rim)" strokeWidth="3.2" />
          <path d="M32 16H96L112 32V96L96 112H32L16 96V32L32 16Z" stroke="#1E293B" strokeWidth="1.5" />
          <path d="M22 36V22H36M92 22H106V36M106 92V106H92M36 106H22V92" stroke="#22D3EE" strokeWidth="2.2" strokeLinecap="round" strokeOpacity="0.7" />
        </>
      )}
      <path d="M32 100H94" stroke="#1E293B" strokeWidth="3" strokeLinecap="round" />
      <path d="M55 90L51 100M69 86L69 100" stroke="#22D3EE" strokeWidth="4.6" strokeLinecap="round" />
      <path d="M38 86L23 100" stroke="#FFFFFF" strokeWidth="5.8" strokeLinecap="round" />
      <path
        d="M34 89C34 73 43 57 57 46C61.5 34 70 25 80 25C85.5 25 89.2 28.2 90.4 33C95.4 33.8 100 36.8 102 41C97.4 42.2 94.2 41.8 91.6 40.6C92.4 55 86 71 72 82C62 89.5 49 92 34 89Z"
        stroke="#FFFFFF"
        strokeWidth="5.4"
        strokeLinecap="round"
        strokeLinejoin="round"
        fill="#09101C"
      />
      <path d="M51 73C58 63 69 57.5 82 57" stroke="#22D3EE" strokeWidth="4.5" strokeLinecap="round" />
      <path d="M58 80C65 73.5 73.5 70 81 69.5" stroke="#38BDF8" strokeWidth="2.8" strokeLinecap="round" strokeOpacity="0.75" />
      <circle cx="82.5" cy="34.5" r="3.6" fill="#22D3EE" />
      <circle cx="83.3" cy="33.8" r="1.2" fill="#FFFFFF" />
    </svg>
  )
}
