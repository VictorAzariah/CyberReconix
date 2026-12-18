export function FlawHawkLogo({ className = 'w-5 h-5 text-white' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="FlawHawk emblem"
    >
      {/* Perched hawk silhouette inspired by the minimal line-art brand mark */}
      <path
        d="M15 47C15 39 20 31 27 25C29.5 18.5 34.5 13 40.5 13C43.5 13 45.5 14.8 46.2 17.5C48.8 18 51.2 19.6 52.2 21.8C49.8 22.3 48.2 22.1 46.8 21.5C47.3 29 44 37.5 36.5 43.2C31.2 47.2 24.5 48.5 15 47Z"
        stroke="currentColor"
        strokeWidth="3.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M19.5 44.5L10.5 52.5"
        stroke="currentColor"
        strokeWidth="3.4"
        strokeLinecap="round"
      />
      <path
        d="M27.5 46.8L25.5 54M35 44.2L35.2 54"
        stroke="currentColor"
        strokeWidth="3.2"
        strokeLinecap="round"
      />
      <path
        d="M25.5 37.5C29.5 32.5 35.5 29.5 42.5 29.2"
        stroke="currentColor"
        strokeWidth="2.8"
        strokeLinecap="round"
      />
      <circle cx="42" cy="18.2" r="2" fill="currentColor" />
    </svg>
  )
}
