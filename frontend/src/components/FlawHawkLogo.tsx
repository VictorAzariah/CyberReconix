export function FlawHawkLogo({
  className = 'w-10 h-10',
  framed = true,
}: {
  className?: string
  framed?: boolean
}) {
  return (
    <img
      src="/flawhawk-logo.png"
      alt="FlawHawk logo"
      className={`${className} object-contain select-none ${framed ? 'rounded-xl' : ''}`}
      draggable={false}
    />
  )
}
