export default function Arrow({ direction = 'right' }) {
  const angle = { right: 0, diagonal: -45, up: -90, left: 180, down: 90 }[direction]
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path transform={`rotate(${angle} 12 12)`} d="M3 12h18m-7-7 7 7-7 7" />
    </svg>
  )
}
