/** Half sun above two lines, with the "PrepCast" wordmark. */
export function Logo({ dark = false, size = 30 }: { dark?: boolean; size?: number }) {
  const line = dark ? "#123F36" : "#FAF6EE";
  return (
    <span className="logo" style={dark ? { color: "#123F36", padding: 0 } : undefined}>
      <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
        <path d="M6 17a10 10 0 0 1 20 0z" fill="#EE7A3A" />
        <rect x="5" y="20" width="22" height="2.4" rx="1.2" fill={line} />
        <rect x="9" y="25" width="14" height="2.4" rx="1.2" fill={line} />
      </svg>
      PrepCast
    </span>
  );
}
