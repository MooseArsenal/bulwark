/* Bulwark's mark: a shield with a check on a terracotta tile. The same
   drawing is the favicon (src/app/icon.svg) and the PDF report cover. The
   colours are fixed brand values, the same in light and dark. */
export function BulwarkMark({ size = 32, className }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      className={className}
      role="img"
      aria-label="Bulwark"
    >
      <rect width="64" height="64" rx="14" fill="#B0472C" />
      <path d="M32 10 14 19v14c0 12 8 22 18 25 10-3 18-13 18-25V19L32 10z" fill="#F7F3EB" />
      <path
        d="m24 33 6 6 10-11"
        fill="none"
        stroke="#B0472C"
        strokeWidth="5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  )
}
